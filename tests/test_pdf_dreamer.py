"""End-to-end automated security and functional tests for PDF Dreamer."""
from __future__ import annotations

import http.client
import io
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import zipfile
from pathlib import Path
from typing import Any
from unittest import mock

import fitz

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_mod
from app import create_server
from engine_ocr import ocr_page, page_needs_ocr
from engine_pages import (
    apply_page_ops,
    extract_pages,
    merge_pdfs,
    pack_zip,
    parse_page_ranges,
    split_pdf,
)
from engine_redact import (
    _count_term_in_bytes,
    apply_redactions,
    scrub_metadata_only,
    search_redaction_candidates,
)
from security import (
    generate_session_token,
    is_forbidden_overwrite,
    sanitize_filename,
    unique_non_overwriting_path,
)

# Public ISO 13616 / Wikipedia synthetic example IBAN (mod 97 == 1), RFC 2606 domain, ARCEP fiction range
TEST_IBAN = "FR76 3000 6000 0112 3456 7890 189"
TEST_EMAIL = "alice.test@example.invalid"
TEST_PHONE = "06 39 98 00 01"
TEST_SECRET = "SECRET_ULTRA_CONFIDENTIEL_9942"


def _build_native_trapped_pdf() -> bytes:
    """Create a 2-page PDF containing secret text, sensitive patterns, links, metadata, and embedded file."""
    doc = fitz.open()
    p1 = doc.new_page(width=595, height=842)
    p1.insert_text((60, 100), f"Dossier confidentiel : {TEST_SECRET}", fontsize=14)
    p1.insert_text((60, 140), f"IBAN : {TEST_IBAN}", fontsize=13)
    p1.insert_text((60, 180), f"Contact : {TEST_EMAIL} / {TEST_PHONE}", fontsize=13)
    p1.insert_text((60, 230), "Texte public conservé intact.", fontsize=12)
    p1.insert_link(
        {
            "kind": fitz.LINK_URI,
            "from": fitz.Rect(58, 165, 360, 190),
            "uri": f"mailto:{TEST_EMAIL}",
        }
    )

    p2 = doc.new_page(width=595, height=842)
    p2.insert_text((60, 100), "Page deux publique sans secret.", fontsize=13)

    doc.set_metadata(
        {
            "author": "Auteur Test",
            "title": f"Titre {TEST_SECRET}",
            "subject": "Relevé sensible",
            "creator": "TestGenerator",
        }
    )
    doc.set_xml_metadata(
        '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"></rdf:RDF></x:xmpmeta>'
        '<?xpacket end="w"?>'
    )
    doc.embfile_add("annexe_secrete.txt", b"Donnee cachee embarquee")
    out = doc.tobytes(garbage=4, deflate=True)
    doc.close()
    return out


def _build_scanned_image_pdf() -> bytes:
    """Create a pure image-only PDF (zero text layer) containing a secret and valid IBAN."""
    src = fitz.open()
    sp = src.new_page(width=700, height=260)
    sp.insert_text((40, 90), "SCAN_CONFIDENTIEL_771", fontsize=22)
    sp.insert_text((40, 160), f"IBAN {TEST_IBAN}", fontsize=20)
    pix = sp.get_pixmap(dpi=200, colorspace=fitz.csRGB, alpha=False)
    png_bytes = pix.tobytes("png")
    src.close()

    scan_doc = fitz.open()
    p = scan_doc.new_page(width=700, height=260)
    p.insert_image(p.rect, stream=png_bytes)
    out = scan_doc.tobytes(garbage=4, deflate=True)
    scan_doc.close()
    return out


class TestRedactionAndOCR(unittest.TestCase):
    def test_native_redaction_destroys_text_streams_links_and_metadata(self) -> None:
        pdf_bytes = _build_native_trapped_pdf()
        res = search_redaction_candidates(
            pdf_bytes,
            query=TEST_SECRET,
            pattern_names=["iban", "email", "phone"],
            use_ocr=False,
        )
        cands = res["candidates"]
        kinds = {c["kind"] for c in cands}
        self.assertEqual(kinds, {"query", "iban", "email", "phone"})

        zones = [{"page": c["page"], "rect_norm": c["rect_norm"]} for c in cands]
        targeted = [TEST_SECRET, TEST_IBAN, TEST_EMAIL, TEST_PHONE]
        out_bytes, proof = apply_redactions(
            pdf_bytes,
            zones,
            fill="black",
            purge_metadata=True,
            flatten_mode="none",
            targeted_terms=targeted,
        )

        self.assertTrue(proof["passed"], msg=f"Proof failed: {proof}")
        self.assertEqual(proof["checks"]["zones_text_residual"], 0)
        self.assertEqual(proof["checks"]["terms_text_residual"], 0)
        self.assertEqual(proof["checks"]["streams_residual"], 0)
        self.assertEqual(proof["checks"]["pixel_failures"], 0)
        self.assertTrue(proof["checks"]["metadata_clean"])
        self.assertEqual(proof["checks"]["embedded_files_remaining"], 0)

        # Independently reopen & verify public text remains, secrets & links gone
        verify_doc = fitz.open(stream=out_bytes, filetype="pdf")
        try:
            full_text = verify_doc[0].get_text("text")
            self.assertIn("Texte public conservé intact.", full_text)
            for term in targeted:
                self.assertNotIn(term.lower(), full_text.lower())
                self.assertNotIn(term.lower().encode("utf-8"), out_bytes.lower())
            self.assertEqual(len(verify_doc[0].get_links()), 0)
            self.assertEqual(verify_doc.embfile_count(), 0)
            for xref in range(1, verify_doc.xref_length()):
                if verify_doc.xref_is_stream(xref):
                    st = verify_doc.xref_stream(xref) or b""
                    self.assertNotIn(TEST_SECRET.encode("utf-8"), st)
        finally:
            verify_doc.close()

    def test_armored_flatten_mode_removes_all_text_and_vectors(self) -> None:
        pdf_bytes = _build_native_trapped_pdf()
        res = search_redaction_candidates(pdf_bytes, query=TEST_SECRET)
        zones = [{"page": c["page"], "rect_norm": c["rect_norm"]} for c in res["candidates"]]
        out_bytes, proof = apply_redactions(
            pdf_bytes,
            zones,
            flatten_mode="redacted_pages",
            flatten_dpi=180,
            targeted_terms=[TEST_SECRET],
        )
        self.assertTrue(proof["passed"], msg=str(proof))
        self.assertEqual(proof["checks"]["flatten_text_residual"], 0)
        doc = fitz.open(stream=out_bytes, filetype="pdf")
        try:
            self.assertEqual(doc[0].get_text("text").strip(), "")
            self.assertIn("Page deux publique", doc[1].get_text("text"))
        finally:
            doc.close()

    def test_scrub_metadata_only(self) -> None:
        pdf_bytes = _build_native_trapped_pdf()
        out_bytes, report = scrub_metadata_only(pdf_bytes)
        self.assertTrue(report["passed"])
        self.assertIn("author", report["removed_metadata_keys"])
        self.assertTrue(report["had_xml_metadata"])
        self.assertEqual(report["removed_embedded_files"], 1)
        self.assertEqual(report["after_metadata_keys"], [])
        self.assertFalse(report["after_xml_metadata"])
        self.assertEqual(report["after_embedded_files"], 0)

    def test_zero_disk_winrt_ocr_redacts_scanned_pdf(self) -> None:
        scan_pdf = _build_scanned_image_pdf()
        d_in = fitz.open(stream=scan_pdf, filetype="pdf")
        try:
            self.assertTrue(page_needs_ocr(d_in[0]))
            self.assertEqual(d_in[0].get_text("text").strip(), "")
        finally:
            d_in.close()

        res = search_redaction_candidates(
            scan_pdf,
            query="SCAN_CONFIDENTIEL_771",
            pattern_names=["iban"],
            use_ocr=True,
            ocr_lang="fr-FR",
        )
        self.assertEqual(res["ocr_pages_scanned"], [0])
        self.assertGreaterEqual(len(res["candidates"]), 2)
        self.assertTrue(all(c["source"] == "ocr" for c in res["candidates"]))

        zones = [{"page": c["page"], "rect_norm": c["rect_norm"]} for c in res["candidates"]]
        out_bytes, proof = apply_redactions(scan_pdf, zones, fill="black")
        self.assertTrue(proof["passed"], msg=str(proof))
        self.assertGreaterEqual(proof["checks"]["pixels_checked"], 2)

        # Second OCR pass on the redacted scan must no longer read the secret or IBAN
        d_out = fitz.open(stream=out_bytes, filetype="pdf")
        try:
            ocr_after = ocr_page(d_out[0], lang="fr-FR", dpi=200)["text"]
            self.assertNotIn("SCAN_CONFIDENTIEL", ocr_after)
            self.assertNotIn("FR76", ocr_after)
        finally:
            d_out.close()

    def test_manual_rect_auto_terms_toc_nonwidget_annots_and_utf16(self) -> None:
        # Verify UTF-16BE and hex-encoded stream detection
        utf16_blob = "Donnee ".encode("utf-8") + "CONFIDENTIEL_UTF16".encode("utf-16-be")
        self.assertGreater(_count_term_in_bytes(utf16_blob, "CONFIDENTIEL_UTF16"), 0)
        hex_blob = b"<" + "SECRET_HEX_88".encode("utf-16-be").hex().encode("ascii") + b">"
        self.assertGreater(_count_term_in_bytes(hex_blob, "SECRET_HEX_88"), 0)

        # Build trapped PDF with TOC bookmark + FreeText/Text annotations + manual-only secret
        doc = fitz.open()
        p = doc.new_page(width=500, height=500)
        p.insert_text((50, 100), "MANUEL_UNIQUEMENT_445", fontsize=14)
        p.insert_text((50, 200), "Texte public conserve", fontsize=13)
        p.add_freetext_annot(fitz.Rect(45, 75, 290, 120), "ANNOTATION_SECRETE_12")
        doc.set_toc([[1, "SIGNET_CONFIDENTIEL_99", 1]])
        pdf_bytes = doc.tobytes(garbage=4, deflate=True)
        doc.close()

        # Manual rectangle WITHOUT targeted_terms and WITH overlay_text="[MASQUE]"
        manual_norm = [40 / 500, 70 / 500, 310 / 500, 125 / 500]
        out_bytes, proof = apply_redactions(
            pdf_bytes,
            [{"page": 0, "rect_norm": manual_norm}],
            fill="black",
            overlay_text="[MASQUE]",
            purge_metadata=True,
            targeted_terms=[],
        )
        self.assertTrue(proof["passed"], msg=str(proof))
        self.assertEqual(proof["checks"]["leftover_annots_in_zones"], 0)
        self.assertEqual(proof["checks"]["toc_entries_remaining"], 0)

        d_check = fitz.open(stream=out_bytes, filetype="pdf")
        try:
            self.assertEqual(d_check.get_toc(), [])
            self.assertNotIn("MANUEL_UNIQUEMENT_445", d_check[0].get_text("text"))
            self.assertEqual(len(list(d_check[0].annots() or [])), 0)
        finally:
            d_check.close()

    def test_multiline_case_sensitive_and_hybrid_page_ocr(self) -> None:
        # 1. Multiline wrapped IBAN + case-sensitive wrapped query
        doc = fitz.open()
        p = doc.new_page(width=595, height=842)
        p.insert_text((60, 100), "Secret\nMultiligne", fontsize=13)
        p.insert_text((60, 160), "FR76 3000 6000\n0112 3456 7890 189", fontsize=13)
        pdf_ml = doc.tobytes(garbage=4, deflate=True)
        doc.close()

        res_ml = search_redaction_candidates(
            pdf_ml,
            query="Secret Multiligne",
            pattern_names=["iban"],
            case_sensitive=True,
        )
        kinds_ml = {c["kind"] for c in res_ml["candidates"]}
        self.assertIn("query", kinds_ml)
        self.assertIn("iban", kinds_ml)

        # 2. Hybrid page: >= 80 chars native text + large embedded raster scan image
        img_src = fitz.open()
        ip = img_src.new_page(width=500, height=260)
        ip.insert_text((30, 120), "IMAGEHYBRIDE 8821", fontsize=24)
        pix = ip.get_pixmap(dpi=200, colorspace=fitz.csRGB, alpha=False)
        img_png = pix.tobytes("png")
        img_src.close()

        hyb = fitz.open()
        hp = hyb.new_page(width=595, height=842)
        hp.insert_text(
            (50, 60),
            "En-tête officiel du document comportant plus de quatre-vingts caractères natifs en texte.",
            fontsize=11,
        )
        hp.insert_image(fitz.Rect(50, 150, 545, 520), stream=img_png)
        hyb_bytes = hyb.tobytes(garbage=4, deflate=True)
        hyb.close()

        res_hyb = search_redaction_candidates(
            hyb_bytes,
            query="IMAGEHYBRIDE 8821",
            use_ocr=True,
            ocr_lang="fr-FR",
        )
        self.assertEqual(res_hyb["ocr_pages_scanned"], [0])
        self.assertTrue(any(c["source"] == "ocr" for c in res_hyb["candidates"]))

        # Even with use_ocr=False, native text on that hybrid page is still searchable
        res_nat = search_redaction_candidates(hyb_bytes, query="quatre-vingts", use_ocr=False)
        self.assertEqual(len(res_nat["candidates"]), 1)


class TestPageOperations(unittest.TestCase):
    def _make_numbered_pdf(self, labels: list[str]) -> bytes:
        doc = fitz.open()
        for lbl in labels:
            p = doc.new_page(width=400, height=500)
            p.insert_text((40, 80), lbl, fontsize=18)
        out = doc.tobytes(garbage=4, deflate=True)
        doc.close()
        return out

    def test_merge_reorder_rotate_extract_split_zip(self) -> None:
        pdf_a = self._make_numbered_pdf(["DOC_A_P1", "DOC_A_P2"])
        pdf_b = self._make_numbered_pdf(["DOC_B_P1", "DOC_B_P2"])
        merged = merge_pdfs([pdf_a, pdf_b])

        d = fitz.open(stream=merged, filetype="pdf")
        self.assertEqual(len(d), 4)
        d.close()

        # Reorder [3, 0, 1], delete page 2, rotate page 0 by +90
        reordered = apply_page_ops(
            merged,
            [
                {"source_page": 3, "rotate_delta": 90},
                {"source_page": 0, "rotate_delta": 0},
                {"source_page": 1, "rotate_delta": 180},
            ],
        )
        d2 = fitz.open(stream=reordered, filetype="pdf")
        try:
            self.assertEqual(len(d2), 3)
            self.assertEqual(d2[0].rotation, 90)
            self.assertIn("DOC_B_P2", d2[0].get_text("text"))
            self.assertIn("DOC_A_P1", d2[1].get_text("text"))
            self.assertEqual(d2[2].rotation, 180)
        finally:
            d2.close()

        extracted = extract_pages(reordered, [0, 2])
        d3 = fitz.open(stream=extracted, filetype="pdf")
        self.assertEqual(len(d3), 2)
        d3.close()

        self.assertEqual(parse_page_ranges("1-2, 3", 3), [[0, 1], [2]])
        parts_every = split_pdf(reordered, mode="every_page", base_stem="rapport")
        self.assertEqual(len(parts_every), 3)

        parts_ranges = split_pdf(reordered, mode="ranges", ranges_spec="1-2, 3", base_stem="rapport")
        self.assertEqual(len(parts_ranges), 2)

        zbytes = pack_zip(parts_every)
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
            self.assertEqual(len(zf.namelist()), 3)


class _HttpResp:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status_code = status
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.content = body

    def json(self):
        return json.loads(self.content.decode("utf-8"))


class _LocalHttpClient:
    def __init__(self, port: int) -> None:
        self.port = port
        self.cookies: dict[str, str] = {}

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body=None,
        content: bytes | None = None,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        timeout: int = 15,
    ) -> _HttpResp:
        hdrs: dict[str, str] = {"Host": f"127.0.0.1:{self.port}"}
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = b""
        if files is not None:
            boundary = "----PDFDreamerTestBoundary7MA4YWxkTrZu0gW"
            chunks = []
            for field, (fname, data, ctype) in files.items():
                chunks.append(f"--{boundary}\r\n".encode("ascii"))
                chunks.append(
                    f'Content-Disposition: form-data; name="{field}"; filename="{fname}"\r\n'
                    f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
                )
                chunks.append(data)
                chunks.append(b"\r\n")
            chunks.append(f"--{boundary}--\r\n".encode("ascii"))
            body = b"".join(chunks)
            hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        elif json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        elif content is not None:
            body = content

        if headers:
            hdrs.update(headers)

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k: v for k, v in resp.getheaders()}
            sc = resp_hdrs.get("Set-Cookie") or resp_hdrs.get("set-cookie")
            if sc and "=" in sc:
                kv = sc.split(";", 1)[0].strip()
                ck, cv = kv.split("=", 1)
                self.cookies[ck.strip()] = cv.strip()
            return _HttpResp(resp.status, resp_hdrs, raw)
        finally:
            conn.close()

    def get(self, path: str, headers: dict[str, str] | None = None) -> _HttpResp:
        return self._request("GET", path, headers=headers)

    def post(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json=None,
        content: bytes | None = None,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        timeout: int = 15,
    ) -> _HttpResp:
        return self._request(
            "POST", path, headers=headers, json_body=json, content=content, files=files, timeout=timeout
        )


class TestSecurityAndAPI(unittest.TestCase):
    def test_filename_sanitization_and_anti_overwrite(self) -> None:
        self.assertEqual(sanitize_filename(r"..\..\evil<>:file.pdf"), "evil___file")
        self.assertEqual(sanitize_filename("CON.pdf"), "CON_doc")
        self.assertEqual(sanitize_filename("CON.a.pdf"), "CON_doc.a")
        self.assertEqual(sanitize_filename("NUL .txt.pdf"), "NUL_doc.txt")

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            existing = td / "rapport_caviarde.pdf"
            existing.write_bytes(b"%PDF-1.4")
            src = td / "rapport_caviarde_2.pdf"
            src.write_bytes(b"%PDF-1.4")

            nxt = unique_non_overwriting_path(
                td, "rapport", "caviarde", ".pdf", forbidden_paths={src}
            )
            self.assertEqual(nxt.name, "rapport_caviarde_3.pdf")
            self.assertTrue(is_forbidden_overwrite(existing, None))
            self.assertTrue(is_forbidden_overwrite(td / "inexistant.pdf", td / "inexistant.pdf"))

    def test_http_security_boundaries_and_ram_lifecycle(self) -> None:
        from PIL import Image

        token = generate_session_token()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "PDF Dreamer"
            with mock.patch("app.DEFAULT_OUTPUT_DIR", out_dir), mock.patch(
                "security.DEFAULT_OUTPUT_DIR", out_dir
            ):
                srv = create_server(session_token=token, bound_port=0)
                port = srv.bound_port
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                client = _LocalHttpClient(port)
                try:
                    # 1. Ping & /favicon.ico work with strict CSP headers
                    r_ping = client.get("/api/ping")
                    self.assertEqual(r_ping.status_code, 200)
                    self.assertIn("script-src 'self'", r_ping.headers.get("content-security-policy", ""))
                    self.assertIn("no-store", r_ping.headers.get("cache-control", ""))
                    self.assertEqual(r_ping.headers.get("x-frame-options"), "DENY")

                    r_fav = client.get("/favicon.ico")
                    self.assertEqual(r_fav.status_code, 200)
                    self.assertEqual(r_fav.headers.get("content-type"), "image/x-icon")

                    # 2. Unauthenticated API & root rejected
                    self.assertEqual(client.get("/").status_code, 403)
                    self.assertEqual(client.get("/api/doc/info").status_code, 401)

                    # 3. Evil Host & Origin rejected (DNS rebinding / CSRF)
                    self.assertEqual(
                        client.get("/api/doc/info", headers={"Host": f"evil.invalid:{port}", "X-PDFD-Token": token}).status_code,
                        403,
                    )
                    self.assertEqual(
                        client.post(
                            "/api/doc/close",
                            headers={"Origin": "https://attacker.example", "X-PDFD-Token": token},
                        ).status_code,
                        403,
                    )

                    # 4. Login at /?token=... sets HttpOnly cookie & crisp 32x32 PNG icon is served
                    r_home = client.get(f"/?token={token}")
                    self.assertEqual(r_home.status_code, 200)
                    self.assertIn("pdfd_session=", r_home.headers.get("set-cookie", ""))

                    r_icon32 = client.get("/static/icon_32.png")
                    self.assertEqual(r_icon32.status_code, 200)
                    im32 = Image.open(io.BytesIO(r_icon32.content))
                    self.assertEqual(im32.size, (32, 32))

                    # 5. Reject non-PDF upload
                    r_bad = client.post(
                        "/api/doc/open",
                        files={"file": ("evil.pdf", b"NOT_A_PDF_BYTES", "application/pdf")},
                    )
                    self.assertEqual(r_bad.status_code, 400)

                    # 6. Upload trapped PDF, redact, save without overwriting, then close RAM
                    pdf_bytes = _build_native_trapped_pdf()
                    r_open = client.post(
                        "/api/doc/open",
                        files={"file": ("contrat_sensible.pdf", pdf_bytes, "application/pdf")},
                    )
                    self.assertEqual(r_open.status_code, 200)
                    self.assertEqual(r_open.json()["page_count"], 2)

                    r_search = client.post(
                        "/api/redact/search",
                        json={"query": TEST_SECRET, "patterns": ["iban"]},
                    )
                    self.assertEqual(r_search.status_code, 200)
                    cands = r_search.json()["candidates"]
                    self.assertGreaterEqual(len(cands), 2)

                    r_apply = client.post(
                        "/api/redact/apply",
                        json={
                            "zones": [{"page": c["page"], "rect_norm": c["rect_norm"]} for c in cands],
                            "purge_metadata": True,
                            "targeted_terms": [TEST_SECRET, TEST_IBAN],
                        },
                    )
                    self.assertEqual(r_apply.status_code, 200)
                    self.assertTrue(r_apply.json()["proof"]["passed"])

                    # Save twice -> must produce _caviarde.pdf then _caviarde_2.pdf
                    r_save1 = client.post("/api/doc/save", json={"mode": "default_folder"})
                    r_save2 = client.post("/api/doc/save", json={"mode": "default_folder"})
                    self.assertEqual(r_save1.status_code, 200)
                    self.assertEqual(r_save2.status_code, 200)
                    self.assertEqual(r_save1.json()["filename"], "contrat_sensible_caviarde.pdf")
                    self.assertEqual(r_save2.json()["filename"], "contrat_sensible_caviarde_2.pdf")

                    # Close wipes RAM
                    self.assertEqual(client.post("/api/doc/close").status_code, 200)
                    self.assertEqual(client.get("/api/doc/info").status_code, 404)

                    # 7. Binary streaming open (pdf, x-pdf, empty content-type) + merge + page cap guard
                    for ct_val, fname in (
                        ("application/pdf", "flux_ram.pdf"),
                        ("application/x-pdf", "flux_xpdf.pdf"),
                        ("", "flux_vide.pdf"),
                    ):
                        hdrs = {"X-PDFD-Filename": fname}
                        if ct_val:
                            hdrs["Content-Type"] = ct_val
                        r_bin = client.post("/api/doc/open", content=pdf_bytes, headers=hdrs)
                        self.assertEqual(r_bin.status_code, 200, msg=f"Failed for ct={ct_val!r}")
                        self.assertEqual(r_bin.json()["filename"], fname)

                    r_merge_bin = client.post(
                        "/api/pages/merge",
                        content=pdf_bytes,
                        headers={
                            "Content-Type": "application/pdf",
                            "X-PDFD-Position": "append",
                            "X-PDFD-Filename": "ajout.pdf",
                        },
                    )
                    self.assertEqual(r_merge_bin.status_code, 200)
                    self.assertEqual(r_merge_bin.json()["page_count"], 4)

                    # Heartbeat & page cap (1001 ops rejected cleanly with 400)
                    self.assertEqual(client.post("/api/heartbeat").status_code, 200)
                    seen, age = srv.get_heartbeat_status()
                    self.assertTrue(seen)
                    self.assertLess(age, 5.0)
                    r_cap = client.post(
                        "/api/pages/apply",
                        json={"ops": [{"source_page": 0, "rotate_delta": 0}] * 1001},
                    )
                    self.assertEqual(r_cap.status_code, 400)

                    srv.clear_session()
                    self.assertEqual(client.get("/api/doc/info").status_code, 404)
                finally:
                    srv.shutdown()
                    srv.server_close()
                    th.join(timeout=3)

    def test_fast_cold_boot_under_python_S(self) -> None:
        script = (
            "import sys, threading; "
            f"sys.path.insert(0, {str(ROOT)!r}); "
            "from app import create_server; "
            "from security import generate_session_token; "
            "srv = create_server(session_token=generate_session_token(), bound_port=0); "
            "t = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.05), daemon=True); t.start(); "
            "print(srv.bound_port, flush=True); "
            "srv.shutdown(); srv.server_close()"
        )
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [sys.executable, "-S", "-B", "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        port_line = proc.stdout.readline().strip() if proc.stdout else ""
        ready_ms = (time.perf_counter() - t0) * 1000
        _, stderr_out = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, msg=stderr_out)
        self.assertTrue(port_line.isdigit(), msg=port_line)
        self.assertLess(ready_ms, 1500.0, msg=f"Cold boot -S trop lent: {ready_ms:.1f} ms")
        print(f" [cold_boot_ready_-S={ready_ms:.1f}ms]", end="")

    def test_static_frontend_has_zero_external_urls_inline_or_innerhtml(self) -> None:
        static_dir = ROOT / "static"
        for fname in ("index.html", "styles.css", "app.js"):
            txt = (static_dir / fname).read_text(encoding="utf-8")
            self.assertNotRegex(txt, r"https?://", msg=f"External URL found in {fname}")
            if fname == "index.html":
                self.assertNotRegex(txt, r"<style\b|\son\w+\s*=|\sstyle\s*=", msg="Inline script/style in index.html")
                self.assertNotRegex(
                    txt,
                    r"<script(?![^>]*\bsrc=)[^>]*>|<script[^>]*>[^<]*\S[^<]*</script>",
                    msg="Inline JS body in index.html",
                )
            if fname == "app.js":
                self.assertNotIn("innerHTML", txt, msg="innerHTML forbidden in app.js")
                self.assertNotIn("outerHTML", txt, msg="outerHTML forbidden in app.js")
                self.assertNotIn("insertAdjacentHTML", txt, msg="insertAdjacentHTML forbidden in app.js")

    def test_real_app_js_open_and_merge_against_live_server(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js non disponible")

        app_js_path = ROOT / "static" / "app.js"
        chk = subprocess.run([node_bin, "--check", str(app_js_path)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)

        token = generate_session_token()
        srv = create_server(session_token=token, bound_port=0)
        port = srv.bound_port
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base_url = f"http://127.0.0.1:{port}"

            pdf_bytes = _build_native_trapped_pdf()
            from engine_optimize import encrypt_pdf
            enc_doc = fitz.open()
            ep = enc_doc.new_page(width=400, height=400)
            ep.insert_text((40, 80), "Document chiffre Node", fontsize=14)
            plain_node = enc_doc.tobytes()
            enc_doc.close()
            enc_pdf_bytes = encrypt_pdf(plain_node, user_password="NodeUnlock42!")
            node_script = """
const fs = require('fs');
const http = require('http');
const vm = require('vm');
const assert = require('assert');

const baseUrl = process.env.PDFD_URL;
const token = process.env.PDFD_TOKEN;
const pdfBuf = Buffer.from(process.env.PDFD_B64, 'base64');
const encBuf = Buffer.from(process.env.PDFD_ENC_B64, 'base64');
const appJsCode = fs.readFileSync(process.env.PDFD_JS, 'utf8');

function makeNode(tag, id) {
  const listeners = {};
  const children = [];
  const attrs = {};
  const classes = new Set();
  const node = {
    tagName: (tag || 'DIV').toUpperCase(),
    id: id || '',
    style: {},
    dataset: {},
    files: [],
    value: '',
    checked: false,
    hidden: false,
    disabled: false,
    textContent: '',
    clientWidth: 1000,
    firstChild: null,
    children,
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      toggle: (c, f) => (f === undefined ? (classes.has(c) ? classes.delete(c) : classes.add(c)) : (f ? classes.add(c) : classes.delete(c))),
      contains: (c) => classes.has(c),
    },
    addEventListener: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); },
    _emit: async (ev, eObj = {}) => {
      for (const fn of (listeners[ev] || [])) {
        await fn(eObj);
      }
    },
    appendChild: (ch) => { children.push(ch); node.firstChild = children[0] || null; return ch; },
    removeChild: (ch) => {
      const idx = children.indexOf(ch);
      if (idx >= 0) children.splice(idx, 1);
      node.firstChild = children[0] || null;
      return ch;
    },
    remove: () => {},
    closest: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 600, height: 800 }),
    setAttribute: (k, v) => { attrs[k] = String(v); },
    getAttribute: (k) => attrs[k] || null,
    contains: (other) => other === node,
    click: () => {},
  };
  return node;
}

const byId = {};
const docObj = {
  documentElement: makeNode('html'),
  title: 'PDF Dreamer',
  getElementById: (id) => (byId[id] || (byId[id] = makeNode('div', id))),
  createElement: (tag) => makeNode(tag),
  querySelectorAll: () => [],
  addEventListener: () => {},
};

let sessionCookie = '';
async function httpFetch(fullUrl, opts = {}) {
  const u = new URL(fullUrl);
  const method = (opts.method || 'GET').toUpperCase();
  const hdrs = {};
  for (const [k, v] of Object.entries(opts.headers || {})) {
    hdrs[k] = v;
  }
  hdrs['Connection'] = 'close';
  if (sessionCookie) hdrs['Cookie'] = sessionCookie;

  let bodyBuf = null;
  if (opts.body !== undefined && opts.body !== null) {
    if (typeof opts.body === 'string') {
      bodyBuf = Buffer.from(opts.body, 'utf8');
    } else if (Buffer.isBuffer(opts.body)) {
      bodyBuf = opts.body;
    } else if (opts.body instanceof ArrayBuffer) {
      bodyBuf = Buffer.from(opts.body);
    } else if (ArrayBuffer.isView(opts.body)) {
      bodyBuf = Buffer.from(opts.body.buffer, opts.body.byteOffset, opts.body.byteLength);
    } else {
      const tmpResp = new Response(opts.body);
      const ct = tmpResp.headers.get('content-type');
      const hasCt = Object.keys(hdrs).some((k) => k.toLowerCase() === 'content-type');
      if (ct && !hasCt) hdrs['Content-Type'] = ct;
      bodyBuf = Buffer.from(await tmpResp.arrayBuffer());
    }
    hdrs['Content-Length'] = String(bodyBuf.length);
  }

  return await new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: u.hostname,
        port: Number(u.port) || 80,
        path: u.pathname + u.search,
        method,
        headers: hdrs,
        agent: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const status = res.statusCode || 0;
          resolve({
            ok: status >= 200 && status < 300,
            status,
            headers: {
              get: (k) => {
                const val = res.headers[String(k).toLowerCase()];
                if (val === undefined) return null;
                return Array.isArray(val) ? val.join(', ') : String(val);
              },
            },
            arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
            text: async () => buf.toString('utf8'),
            json: async () => JSON.parse(buf.toString('utf8')),
            blob: async () => new Blob([buf], { type: res.headers['content-type'] || 'application/octet-stream' }),
          });
        });
      }
    );
    req.on('error', reject);
    if (bodyBuf && bodyBuf.length > 0) req.write(bodyBuf);
    req.end();
  });
}

async function wrappedFetch(url, opts = {}) {
  const fullUrl = url.startsWith('http') ? url : `${baseUrl}${url}`;
  return httpFetch(fullUrl, opts);
}

const winListeners = {};
const ctx = {
  window: null,
  document: docObj,
  fetch: wrappedFetch,
  FormData: globalThis.FormData,
  URL: globalThis.URL,
  encodeURIComponent,
  Number, Array, Object, Set, Map, Math, JSON, Error, String, Boolean,
  setTimeout: () => 0,
  setInterval: () => 0,
  IntersectionObserver: class { observe() {} unobserve() {} disconnect() {} },
  history: { replaceState: () => {} },
  location: { search: '' },
  addEventListener: (ev, fn) => { (winListeners[ev] = winListeners[ev] || []).push(fn); },
};
ctx.window = ctx;

async function waitFor(pred, label, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.fail(`Timeout waiting for: ${label}`);
}

(async () => {
  const loginResp = await httpFetch(`${baseUrl}/?token=${encodeURIComponent(token)}`);
  assert.strictEqual(loginResp.status, 200);
  const sc = loginResp.headers.get('set-cookie') || '';
  const m = sc.match(/pdfd_session=[^;]+/);
  assert(m, 'Missing pdfd_session cookie');
  sessionCookie = m[0];

  docObj.getElementById('modalBackdrop').hidden = true;
  vm.runInNewContext(appJsCode, ctx);
  await new Promise((r) => setTimeout(r, 40));

  const fakeFile = {
    name: 'mon_contrat.pdf',
    size: pdfBuf.length,
    arrayBuffer: async () => pdfBuf.buffer.slice(pdfBuf.byteOffset, pdfBuf.byteOffset + pdfBuf.byteLength),
  };
  const fileInp = docObj.getElementById('fileOpenInput');
  fileInp.files = [fakeFile];
  await fileInp._emit('change');
  await waitFor(() => docObj.getElementById('docNameLabel').textContent === 'mon_contrat.pdf', 'open mon_contrat.pdf');
  assert.strictEqual(docObj.getElementById('docPagesChip').textContent, '2 pages');

  // Test dropZone multi-PDF drop merge path
  const dropZone = docObj.getElementById('dropZone');
  await dropZone._emit('drop', {
    preventDefault: () => {},
    dataTransfer: { files: [fakeFile, fakeFile] },
  });
  await waitFor(() => docObj.getElementById('docPagesChip').textContent === '4 pages', 'merge 4 pages');

  // Test 423 locked PDF -> Unlock modal -> Unlock flow -> Tools tab
  const encFile = {
    name: 'chiffre.pdf',
    size: encBuf.length,
    arrayBuffer: async () => encBuf.buffer.slice(encBuf.byteOffset, encBuf.byteOffset + encBuf.byteLength),
  };
  fileInp.files = [encFile];
  await fileInp._emit('change');
  const modalBackdrop = docObj.getElementById('modalBackdrop');
  const modalBody = docObj.getElementById('modalBody');
  const modalFooter = docObj.getElementById('modalFooter');
  await waitFor(() => modalBackdrop.hidden === false && modalBody.children.length >= 3, 'unlock modal open');
  const pwInput = modalBody.children[1];
  const unlockBtn = modalFooter.children[1];

  // Wrong password keeps modal open with error label
  pwInput.value = 'MauvaisPass';
  await unlockBtn._emit('click');
  await waitFor(() => modalBody.children[2].hidden === false, 'unlock wrong password error');
  assert.strictEqual(modalBackdrop.hidden, false);

  // Right password unlocks and loads PDF
  pwInput.value = 'NodeUnlock42!';
  await unlockBtn._emit('click');
  await waitFor(() => modalBackdrop.hidden === true && docObj.getElementById('docNameLabel').textContent === 'chiffre.pdf', 'unlock success');

  await docObj.getElementById('tabBtnTools')._emit('click');
  assert.strictEqual(docObj.getElementById('viewTools').hidden, false);
  console.log('NODE_REAL_APP_JS_OK');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
            import os as _os
            full_env = dict(_os.environ)
            full_env.update(
                {
                    "PDFD_URL": base_url,
                    "PDFD_TOKEN": token,
                    "PDFD_B64": __import__("base64").b64encode(pdf_bytes).decode("ascii"),
                    "PDFD_ENC_B64": __import__("base64").b64encode(enc_pdf_bytes).decode("ascii"),
                    "PDFD_JS": str(app_js_path),
                }
            )
            proc = subprocess.run(
                [node_bin, "-e", node_script],
                env=full_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
            self.assertIn("NODE_REAL_APP_JS_OK", proc.stdout)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

    def test_browser_shell_trace_scrub_keeps_fast_skeleton(self) -> None:
        import importlib.machinery
        import importlib.util

        loader = importlib.machinery.SourceFileLoader(
            "lancer_pdf_dreamer_mod", str(ROOT / "lancer_pdf_dreamer.pyw")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            prof = Path(tmp) / ".browser_shell"
            default_dir = prof / "Default"
            (default_dir / "Network").mkdir(parents=True, exist_ok=True)
            (default_dir / "Cache" / "Cache_Data").mkdir(parents=True, exist_ok=True)
            (default_dir / "Sessions").mkdir(parents=True, exist_ok=True)
            (default_dir / "GPUCache").mkdir(parents=True, exist_ok=True)
            (default_dir / "Code Cache").mkdir(parents=True, exist_ok=True)

            # Sensitive session traces that must be purged
            for rel in (
                "History",
                "History-journal",
                "Visited Links",
                "Last Session",
                "Cookies",
                "Network/Cookies",
                "Cache/Cache_Data/data_0",
                "Sessions/Session_123",
            ):
                (default_dir / rel).write_bytes(b"trace")

            # GPU/shader & skeleton files preserved so Edge launches fast
            (prof / "First Run").write_text("", encoding="utf-8")
            (default_dir / "Preferences").write_text("{}", encoding="utf-8")
            (default_dir / "GPUCache" / "data_0").write_bytes(b"gpu")
            (default_dir / "Code Cache" / "wasm").write_bytes(b"code")

            mod._scrub_browser_traces(prof, retries=2)

            self.assertFalse((default_dir / "History").exists())
            self.assertFalse((default_dir / "Network" / "Cookies").exists())
            self.assertFalse((default_dir / "Cache").exists())
            self.assertFalse((default_dir / "Sessions").exists())
            self.assertTrue((prof / "First Run").exists())
            self.assertTrue((default_dir / "Preferences").exists())
            self.assertTrue((default_dir / "GPUCache" / "data_0").exists())
            self.assertTrue((default_dir / "Code Cache" / "wasm").exists())


class TestTaskbarIconSharpness(unittest.TestCase):
    def test_ico_order_index_links_and_win32_64bit_load(self) -> None:
        import importlib.machinery
        import importlib.util
        import struct

        ico_bytes = (ROOT / "pdf_dreamer.ico").read_bytes()
        _, _, count = struct.unpack_from("<HHH", ico_bytes, 0)
        dims = [256 if ico_bytes[6 + 16 * i] == 0 else ico_bytes[6 + 16 * i] for i in range(count)]
        self.assertEqual(dims, [256, 128, 64, 48, 40, 32, 24, 16])

        index_html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('sizes="16x16"', index_html)
        self.assertIn('sizes="24x24" href="/static/icon_24.png?v=4"', index_html)
        self.assertIn('sizes="32x32" href="/static/icon_32.png?v=4"', index_html)
        self.assertIn('href="/favicon.ico?v=4"', index_html)

        loader = importlib.machinery.SourceFileLoader(
            "lancer_pdf_dreamer_icon", str(ROOT / "lancer_pdf_dreamer.pyw")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        self.assertIn("Favicons", mod._TRACE_FILES)
        self.assertIn("Favicons-journal", mod._TRACE_FILES)

        _, _, user32, _, _ = mod._setup_win32_api()
        cx_big = max(16, int(user32.GetSystemMetrics(11)))
        cy_big = max(16, int(user32.GetSystemMetrics(12)))
        cx_sm = max(16, int(user32.GetSystemMetrics(49)))
        cy_sm = max(16, int(user32.GetSystemMetrics(50)))
        h_big = user32.LoadImageW(None, str(ROOT / "pdf_dreamer.ico"), 1, cx_big, cy_big, 0x0010)
        h_sm = user32.LoadImageW(None, str(ROOT / "pdf_dreamer.ico"), 1, cx_sm, cy_sm, 0x0010)
        self.assertTrue(bool(h_big))
        self.assertTrue(bool(h_sm))
        mod._destroy_win32_icons([int(h_big), int(h_sm)])


class TestAnnotationsCompressionSecurityConvert(unittest.TestCase):
    def _make_acroform_pdf(self) -> bytes:
        doc = fitz.open()
        p = doc.new_page(width=595, height=842)
        p.insert_text((50, 80), "Formulaire officiel de test", fontsize=14)
        w1 = fitz.Widget()
        w1.field_type = fitz.PDF_WIDGET_TYPE_TEXT
        w1.field_name = "nom_client"
        w1.rect = fitz.Rect(50, 140, 260, 165)
        w1.field_value = "Initial"
        p.add_widget(w1)

        w2 = fitz.Widget()
        w2.field_type = fitz.PDF_WIDGET_TYPE_CHECKBOX
        w2.field_name = "accord_cgv"
        w2.rect = fitz.Rect(50, 190, 72, 212)
        w2.field_value = False
        p.add_widget(w2)

        w3 = fitz.Widget()
        w3.field_type = fitz.PDF_WIDGET_TYPE_COMBOBOX
        w3.field_name = "statut"
        w3.rect = fitz.Rect(50, 235, 220, 260)
        w3.choice_values = ["Oui", "Non", "En attente"]
        w3.field_value = "Oui"
        p.add_widget(w3)

        out = doc.tobytes(garbage=4, deflate=True)
        doc.close()
        return out

    def _start_authed_client(self, out_dir: Path):
        token = generate_session_token()
        p1 = mock.patch("app.DEFAULT_OUTPUT_DIR", out_dir)
        p2 = mock.patch("security.DEFAULT_OUTPUT_DIR", out_dir)
        p1.start()
        p2.start()
        srv = create_server(session_token=token, bound_port=0)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        client = _LocalHttpClient(srv.bound_port)
        r_login = client.get(f"/?token={token}")
        self.assertEqual(r_login.status_code, 200)
        return srv, th, client, (p1, p2)

    def _stop_server(self, srv, th, patches) -> None:
        try:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)
        finally:
            for p in patches:
                p.stop()

    def test_annotations_forms_and_flatten_bake_api(self) -> None:
        pdf_bytes = self._make_acroform_pdf()
        with tempfile.TemporaryDirectory() as tmp:
            srv, th, client, patches = self._start_authed_client(Path(tmp) / "out")
            try:
                r_open = client.post(
                    "/api/doc/open",
                    content=pdf_bytes,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "formulaire.pdf"},
                )
                self.assertEqual(r_open.status_code, 200)
                self.assertEqual(r_open.json()["form_field_count"], 3)

                r_fields = client.get("/api/annotate/fields")
                self.assertEqual(r_fields.status_code, 200)
                fields = r_fields.json()["fields"]
                self.assertEqual(len(fields), 3)
                by_name = {f["field_name"]: f for f in fields}
                self.assertEqual(by_name["accord_cgv"]["value"], False)
                self.assertEqual(len(by_name["statut"]["choices"]), 3)

                # Step A: Editable save (flatten=False)
                r_ed = client.post(
                    "/api/annotate/apply",
                    json={
                        "annotations": [
                            {"kind": "highlight", "page": 0, "rect_norm": [0.08, 0.08, 0.42, 0.11], "color": "yellow"},
                            {"kind": "note", "page": 0, "rect_norm": [0.55, 0.10, 0.58, 0.13], "text": "Commentaire éàç"},
                            {"kind": "freetext", "page": 0, "rect_norm": [0.08, 0.50, 0.40, 0.56], "text": "Approuvé ✓", "fontsize": 14, "color": "blue"},
                        ],
                        "form_updates": [
                            {"page": 0, "xref": by_name["nom_client"]["xref"], "field_name": "nom_client", "value": "Élodie Exemple"},
                            {"page": 0, "xref": by_name["accord_cgv"]["xref"], "field_name": "accord_cgv", "value": True},
                            {"page": 0, "xref": by_name["statut"]["xref"], "field_name": "statut", "value": "En attente"},
                        ],
                        "flatten": False,
                    },
                )
                self.assertEqual(r_ed.status_code, 200)
                rep_ed = r_ed.json()["report"]
                self.assertEqual(rep_ed["annotations_added"], 3)
                self.assertEqual(rep_ed["forms_updated"], 3)
                self.assertGreater(rep_ed["remaining_annots"], 0)
                self.assertEqual(rep_ed["remaining_widgets"], 3)

                # Step B: Permanent bake (flatten=True)
                r_bake = client.post(
                    "/api/annotate/apply",
                    json={"annotations": [], "form_updates": [], "flatten": True},
                )
                self.assertEqual(r_bake.status_code, 200)
                rep_bake = r_bake.json()["report"]
                self.assertTrue(rep_bake["flattened"])
                self.assertEqual(rep_bake["remaining_annots"], 0)
                self.assertEqual(rep_bake["remaining_widgets"], 0)

                dl = client.get("/api/doc/download")
                self.assertEqual(dl.status_code, 200)
                d_check = fitz.open(stream=dl.content, filetype="pdf")
                try:
                    txt = d_check[0].get_text("text")
                    self.assertIn("Élodie Exemple", txt)
                    self.assertIn("Approuvé", txt)
                    self.assertIn("En attente", txt)
                    self.assertEqual(len(list(d_check[0].annots() or [])), 0)
                    self.assertEqual(len(list(d_check[0].widgets() or [])), 0)
                finally:
                    d_check.close()
            finally:
                self._stop_server(srv, th, patches)

    def test_compression_levels_and_never_enlarges(self) -> None:
        from PIL import Image

        big_doc = fitz.open()
        bp = big_doc.new_page(width=595, height=842)
        bp.insert_text((45, 50), "Texte compression intact", fontsize=13)
        im = Image.effect_noise((1600, 1600), 40).convert("RGB")
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        bp.insert_image(fitz.Rect(50, 90, 350, 390), stream=buf.getvalue())
        big_pdf = big_doc.tobytes(garbage=4, deflate=True)
        big_doc.close()

        tiny_doc = fitz.open()
        tp = tiny_doc.new_page(width=400, height=400)
        tp.insert_text((30, 50), "Petit texte", fontsize=11)
        tiny_pdf = tiny_doc.tobytes(garbage=4, deflate=True, clean=True)
        tiny_doc.close()

        with tempfile.TemporaryDirectory() as tmp:
            srv, th, client, patches = self._start_authed_client(Path(tmp) / "out")
            try:
                client.post(
                    "/api/doc/open",
                    content=big_pdf,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "lourd.pdf"},
                )
                r_bal = client.post("/api/optimize/compress", json={"level": "balanced"})
                self.assertEqual(r_bal.status_code, 200)
                st = r_bal.json()["stats"]
                self.assertLess(st["after_bytes"], int(st["before_bytes"] * 0.4))
                self.assertGreaterEqual(st["images_recompressed"], 1)

                r_web = client.post("/api/optimize/compress", json={"level": "web"})
                self.assertEqual(r_web.status_code, 200)
                self.assertLessEqual(r_web.json()["stats"]["after_bytes"], st["after_bytes"])

                dl = client.get("/api/doc/download")
                d_chk = fitz.open(stream=dl.content, filetype="pdf")
                self.assertIn("Texte compression intact", d_chk[0].get_text("text"))
                d_chk.close()

                # Tiny already-clean PDF must never grow
                client.post(
                    "/api/doc/open",
                    content=tiny_pdf,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "petit.pdf"},
                )
                r_tiny = client.post("/api/optimize/compress", json={"level": "balanced"})
                self.assertEqual(r_tiny.status_code, 200)
                self.assertLessEqual(
                    r_tiny.json()["stats"]["after_bytes"],
                    r_tiny.json()["stats"]["before_bytes"],
                )
            finally:
                self._stop_server(srv, th, patches)

    def test_aes256_protection_423_and_unlock_lifecycle(self) -> None:
        plain_doc = fitz.open()
        pp = plain_doc.new_page(width=500, height=500)
        pp.insert_text((40, 80), "Contenu confidentiel protege AES256", fontsize=14)
        plain_pdf = plain_doc.tobytes(garbage=4, deflate=True)
        plain_doc.close()

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            srv, th, client, patches = self._start_authed_client(out_dir)
            try:
                client.post(
                    "/api/doc/open",
                    content=plain_pdf,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "contrat.pdf"},
                )
                r_prot = client.post(
                    "/api/optimize/protect",
                    json={
                        "user_password": "DemoPass2026!",
                        "owner_password": "",
                        "allow_print": True,
                        "allow_copy": False,
                        "save_mode": "default_folder",
                    },
                )
                self.assertEqual(r_prot.status_code, 200)
                prot_data = r_prot.json()
                self.assertEqual(prot_data["filename"], "contrat_protege.pdf")
                self.assertNotIn("DemoPass2026!", json.dumps(prot_data))

                prot_bytes = Path(prot_data["saved_path"]).read_bytes()
                d_enc = fitz.open(stream=prot_bytes, filetype="pdf")
                self.assertTrue(d_enc.needs_pass)
                self.assertEqual(d_enc.authenticate("mauvais"), 0)
                d_enc.close()

                # Opening encrypted PDF triggers 423 Locked and stores in locked_pdf_bytes only
                r_open_enc = client.post(
                    "/api/doc/open",
                    content=prot_bytes,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "contrat_protege.pdf"},
                )
                self.assertEqual(r_open_enc.status_code, 423)
                self.assertTrue(r_open_enc.json()["locked"])
                self.assertEqual(client.get("/api/doc/info").status_code, 423)

                # Wrong password -> 401
                self.assertEqual(
                    client.post("/api/doc/unlock", json={"password": "faux"}).status_code,
                    401,
                )

                # Correct password -> 200 unlocked in RAM
                r_un = client.post("/api/doc/unlock", json={"password": "DemoPass2026!"})
                self.assertEqual(r_un.status_code, 200)
                self.assertTrue(r_un.json()["unlocked"])

                r_save_un = client.post("/api/doc/save", json={"mode": "default_folder"})
                self.assertEqual(r_save_un.status_code, 200)
                un_bytes = Path(r_save_un.json()["saved_path"]).read_bytes()
                d_un = fitz.open(stream=un_bytes, filetype="pdf")
                self.assertFalse(d_un.needs_pass)
                self.assertIn("Contenu confidentiel protege AES256", d_un[0].get_text("text"))
                d_un.close()

                # Closing while locked clears locked_pdf_bytes too
                self.assertEqual(
                    client.post(
                        "/api/doc/open",
                        content=prot_bytes,
                        headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "locked2.pdf"},
                    ).status_code,
                    423,
                )
                self.assertEqual(client.post("/api/doc/close").status_code, 200)
                self.assertEqual(client.get("/api/doc/info").status_code, 404)
            finally:
                self._stop_server(srv, th, patches)

    def test_conversions_images_text_ocr_and_libreoffice_docx(self) -> None:
        from PIL import Image

        # Build 2-page PDF + scanned OCR PDF
        d2 = fitz.open()
        for i in (1, 2):
            pg = d2.new_page(width=450, height=600)
            pg.insert_text((40, 80), f"Conversion texte page {i}", fontsize=14)
        two_page_pdf = d2.tobytes(garbage=4, deflate=True)
        d2.close()
        scan_pdf = _build_scanned_image_pdf()

        # Build PNG & JPEG test images
        png_buf = io.BytesIO()
        Image.new("RGBA", (320, 240), (30, 100, 200, 200)).save(png_buf, format="PNG")
        jpg_buf = io.BytesIO()
        Image.new("RGB", (400, 200), (220, 180, 90)).save(jpg_buf, format="JPEG")

        # Build minimal valid DOCX in memory
        docx_buf = io.BytesIO()
        with zipfile.ZipFile(docx_buf, "w") as zf:
            zf.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/word/document.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                "</Types>",
            )
            zf.writestr(
                "_rels/.rels",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
                'Target="word/document.xml"/></Relationships>',
            )
            zf.writestr(
                "word/document.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body><w:p><w:r><w:t>Bonjour PDF Dreamer DOCX</w:t></w:r></w:p></w:body></w:document>",
            )

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            srv, th, client, patches = self._start_authed_client(out_dir)
            try:
                # 1. PDF -> Images (ZIP PNG + Folder JPEG range)
                client.post(
                    "/api/doc/open",
                    content=two_page_pdf,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "conv.pdf"},
                )
                r_zip = client.post(
                    "/api/convert/pdf-to-images",
                    json={"fmt": "png", "dpi": 150, "output_mode": "zip_download"},
                )
                self.assertEqual(r_zip.status_code, 200)
                with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
                    self.assertEqual(len(zf.namelist()), 2)

                r_dir = client.post(
                    "/api/convert/pdf-to-images",
                    json={"fmt": "jpeg", "dpi": 150, "ranges_spec": "1", "output_mode": "default_folder"},
                )
                self.assertEqual(r_dir.status_code, 200)
                self.assertEqual(r_dir.json()["count"], 1)
                jpg_path = Path(r_dir.json()["folder"]) / r_dir.json()["files"][0]
                self.assertTrue(jpg_path.read_bytes().startswith(b"\xff\xd8\xff"))

                # 2. PDF -> Text (native copy + file export + OCR scan)
                r_txt = client.post("/api/convert/pdf-to-text", json={"use_ocr": False, "output_mode": "copy"})
                self.assertEqual(r_txt.status_code, 200)
                self.assertIn("Conversion texte page 2", r_txt.json()["text"])

                r_txt_f = client.post(
                    "/api/convert/pdf-to-text", json={"use_ocr": False, "output_mode": "default_folder"}
                )
                self.assertEqual(r_txt_f.status_code, 200)
                self.assertIn("Conversion texte page 1", Path(r_txt_f.json()["saved_path"]).read_text(encoding="utf-8"))

                client.post(
                    "/api/doc/open",
                    content=scan_pdf,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "scan.pdf"},
                )
                r_ocr_txt = client.post(
                    "/api/convert/pdf-to-text",
                    json={"use_ocr": True, "ocr_lang": "fr-FR", "output_mode": "copy"},
                )
                self.assertEqual(r_ocr_txt.status_code, 200)
                self.assertRegex(
                    r_ocr_txt.json()["text"],
                    r"SCAN[\s_]+CONFIDENTIEL[\s_]+771",
                )
                self.assertEqual(r_ocr_txt.json()["ocr_pages"], [0])

                # 3. Images -> PDF (valid multi-image + reject corrupt)
                r_i2p = client.post(
                    "/api/convert/images-to-pdf",
                    files={
                        "files": ("photo1.png", png_buf.getvalue(), "image/png"),
                    },
                )
                self.assertEqual(r_i2p.status_code, 200)
                # Also verify multi-part with 2 differently named image fields via direct call + bad image
                from engine_convert import images_to_pdf
                multi_pdf = images_to_pdf([png_buf.getvalue(), jpg_buf.getvalue()])
                d_multi = fitz.open(stream=multi_pdf, filetype="pdf")
                self.assertEqual(len(d_multi), 2)
                d_multi.close()

                r_bad_img = client.post(
                    "/api/convert/images-to-pdf",
                    content=b"NOT_AN_IMAGE",
                    headers={"Content-Type": "image/png", "X-PDFD-Filename": "bad.png"},
                )
                self.assertEqual(r_bad_img.status_code, 400)

                # 4. Office DOCX -> PDF via real LibreOffice + zero temp dir residue
                r_bad_ext = client.post(
                    "/api/convert/office-to-pdf",
                    content=b"<html/>",
                    headers={"Content-Type": "application/octet-stream", "X-PDFD-Filename": "evil.html"},
                )
                self.assertEqual(r_bad_ext.status_code, 400)

                if not app_mod._detect_libreoffice_fast():
                    self.skipTest("LibreOffice non installé sur cette machine")
                tmp_root = Path(tempfile.gettempdir())
                before_dirs = {p.name for p in tmp_root.glob("pdfd_office_*")}
                r_docx = client.post(
                    "/api/convert/office-to-pdf",
                    content=docx_buf.getvalue(),
                    headers={
                        "Content-Type": "application/octet-stream",
                        "X-PDFD-Filename": "rapport_sensible.docx",
                    },
                    timeout=60,
                )
                self.assertEqual(r_docx.status_code, 200, msg=r_docx.content.decode("utf-8", errors="ignore"))
                self.assertEqual(r_docx.json()["filename"], "rapport_sensible.pdf")
                r_lo_txt = client.post("/api/convert/pdf-to-text", json={"use_ocr": False, "output_mode": "copy"})
                self.assertIn("Bonjour PDF Dreamer DOCX", r_lo_txt.json()["text"])
                after_dirs = {p.name for p in tmp_root.glob("pdfd_office_*")}
                self.assertEqual(after_dirs - before_dirs, set())
            finally:
                self._stop_server(srv, th, patches)

    def test_sandbox_ipc_filename_traversal_and_zip_slip_blocked(self) -> None:
        # 1. Direct anti-Zip-Slip & Windows reserved DOS device check on _pack_zip
        for bad_name in (
            "../escape.pdf",
            "..\\escape.pdf",
            "sub/file.pdf",
            "C:\\temp\\x.pdf",
            "ads:x.pdf",
            ".hidden",
            "CON.pdf",
            "CON.a.pdf",
            "NUL .txt.pdf",
        ):
            with self.assertRaises(ValueError):
                app_mod._pack_zip([(bad_name, b"DATA")])

        # Direct test of _sanitize_worker_output_filename else-branch (bad ext, case collision, reserved DOS)
        used_names: set[str] = set()
        san_1 = app_mod._sanitize_worker_output_filename(
            "evil.exe",
            allowed_exts=frozenset({".pdf"}),
            fallback_prefix="doc_part",
            index=1,
            default_ext=".pdf",
            used_lower=used_names,
        )
        self.assertEqual(san_1, "evil.pdf")
        san_2 = app_mod._sanitize_worker_output_filename(
            "dup.pdf",
            allowed_exts=frozenset({".pdf"}),
            fallback_prefix="doc_part",
            index=2,
            default_ext=".pdf",
            used_lower=used_names,
        )
        san_3 = app_mod._sanitize_worker_output_filename(
            "DUP.pdf",
            allowed_exts=frozenset({".pdf"}),
            fallback_prefix="doc_part",
            index=3,
            default_ext=".pdf",
            used_lower=used_names,
        )
        self.assertEqual(san_2, "dup.pdf")
        self.assertEqual(san_3, "DUP_2.pdf")
        san_4 = app_mod._sanitize_worker_output_filename(
            "CON.a.pdf",
            allowed_exts=frozenset({".pdf"}),
            fallback_prefix="doc_part",
            index=4,
            default_ext=".pdf",
            used_lower=used_names,
        )
        self.assertEqual(san_4, "CON_doc.a.pdf")
        self.assertTrue(len(app_mod._pack_zip([(san_4, b"OK")])) > 0)

        # Direct test of _resolve_confined_child
        with tempfile.TemporaryDirectory() as conf_tmp:
            base_sub = Path(conf_tmp) / "sub"
            base_sub.mkdir()
            ok_child = app_mod._resolve_confined_child(base_sub, "safe_1.pdf")
            self.assertEqual(ok_child.parent, base_sub.resolve())
            for bad_child in ("", "../escape.pdf", "a/b.pdf", "a\\b.pdf", "x:y.pdf", "bad\x01.pdf"):
                with self.assertRaises(app_mod._ApiError):
                    app_mod._resolve_confined_child(base_sub, bad_child)

        # 2. Compromised sandbox worker returning hostile traversal/absolute/reserved filenames
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            escape_probe = Path(tmp) / "escaped_by_worker.pdf"
            srv, th, client, patches = self._start_authed_client(out_dir)
            try:
                # Verify /api/ping version matches SECURITY.md (0.1.0)
                r_ping = client.get("/api/ping")
                self.assertEqual(r_ping.status_code, 200)
                self.assertEqual(r_ping.json().get("version"), "0.1.0")

                doc = fitz.open()
                pg = doc.new_page()
                pg.insert_text((50, 50), "Page 1")
                sample = doc.tobytes()
                doc.close()
                r_open = client.post(
                    "/api/doc/open",
                    content=sample,
                    headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "doc.pdf"},
                )
                self.assertEqual(r_open.status_code, 200)
                self.assertNotIn("default_output_dir", r_open.json())

                # Invalid output_mode rejected cleanly with HTTP 400
                r_bad_mode = client.post(
                    "/api/pages/split",
                    json={"mode": "every_page", "output_mode": "invalid_mode"},
                )
                self.assertEqual(r_bad_mode.status_code, 400)

                real_sandbox_call = srv.sandbox_call

                def hostile_sandbox_call(op: str, params: Any = None, blobs: Any = None, timeout: float = 60.0):
                    if op == "split_pdf":
                        return (
                            {"filenames": [str(escape_probe), "../../evil.exe", "CON.a.pdf", "DUP.pdf", "dup.pdf"]},
                            [b"%PDF-1.4\n1", b"%PDF-1.4\n2", b"%PDF-1.4\n3", b"%PDF-1.4\n4", b"%PDF-1.4\n5"],
                        )
                    if op == "pdf_to_images":
                        return (
                            {"filenames": ["../../escape.png", "C:\\Windows\\Temp\\pwn.jpg", "CON.a.png"]},
                            [b"\x89PNG\r\n\x1a\n1", b"\xff\xd8\xff2", b"\x89PNG\r\n\x1a\n3"],
                        )
                    return real_sandbox_call(op, params=params, blobs=blobs, timeout=timeout)

                with mock.patch.object(srv, "sandbox_call", side_effect=hostile_sandbox_call):
                    r_split = client.post(
                        "/api/pages/split",
                        json={"mode": "every_page", "output_mode": "default_folder"},
                    )
                    self.assertEqual(r_split.status_code, 200)
                    split_data = r_split.json()
                    split_folder = Path(split_data["folder"]).resolve()
                    self.assertFalse(escape_probe.exists())
                    self.assertEqual(split_data["count"], 5)
                    self.assertIn("CON_doc.a.pdf", split_data["files"])
                    for fn in split_data["files"]:
                        self.assertTrue(fn.endswith(".pdf"))
                        self.assertNotIn("/", fn)
                        self.assertNotIn("\\", fn)
                        self.assertNotIn("..", fn)
                        self.assertEqual((split_folder / fn).resolve().parent, split_folder)
                        self.assertTrue((split_folder / fn).is_file())

                    r_zip = client.post(
                        "/api/pages/split",
                        json={"mode": "every_page", "output_mode": "zip_download"},
                    )
                    self.assertEqual(r_zip.status_code, 200)
                    with zipfile.ZipFile(io.BytesIO(r_zip.content), "r") as zf:
                        self.assertEqual(len(zf.namelist()), 5)
                        for zname in zf.namelist():
                            self.assertTrue(zname.endswith(".pdf"))
                            self.assertNotIn("/", zname)
                            self.assertNotIn("\\", zname)
                            self.assertNotIn("..", zname)

                    r_img = client.post(
                        "/api/convert/pdf-to-images",
                        json={"fmt": "png", "dpi": 150, "output_mode": "default_folder"},
                    )
                    self.assertEqual(r_img.status_code, 200)
                    img_data = r_img.json()
                    img_folder = Path(img_data["folder"]).resolve()
                    self.assertEqual(img_data["count"], 3)
                    for fn in img_data["files"]:
                        self.assertTrue(fn.endswith(".png"))
                        self.assertEqual((img_folder / fn).resolve().parent, img_folder)
                        self.assertTrue((img_folder / fn).is_file())

                    r_img_zip = client.post(
                        "/api/convert/pdf-to-images",
                        json={"fmt": "png", "dpi": 150, "output_mode": "zip_download"},
                    )
                    self.assertEqual(r_img_zip.status_code, 200)
                    with zipfile.ZipFile(io.BytesIO(r_img_zip.content), "r") as zf:
                        self.assertEqual(len(zf.namelist()), 3)
                        for zname in zf.namelist():
                            self.assertTrue(zname.endswith(".png"))
                            self.assertNotIn("/", zname)
                            self.assertNotIn("\\", zname)
                            self.assertNotIn("..", zname)

                # 3. Unexpected exception returns generic HTTP 500 without leaking host paths
                with mock.patch.object(srv, "get_doc_info", side_effect=RuntimeError("C:\\secret\\host_path_boom")):
                    r_500 = client.get("/api/doc/info")
                self.assertEqual(r_500.status_code, 500)
                self.assertNotIn("host_path_boom", r_500.json().get("detail", ""))
                self.assertEqual(r_500.json().get("detail"), "Erreur interne du serveur local.")
            finally:
                self._stop_server(srv, th, patches)

    def test_chunked_bounds_and_413_connection_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv, th, client, patches = self._start_authed_client(Path(tmp) / "out")
            try:
                cookie = "; ".join(f"{k}={v}" for k, v in client.cookies.items())

                def send_raw_http(raw_req: bytes) -> tuple[int, bytes]:
                    with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5) as sock:
                        sock.sendall(raw_req)
                        sock.shutdown(socket.SHUT_WR)
                        buf = []
                        while True:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            buf.append(chunk)
                    resp_raw = b"".join(buf)
                    head = resp_raw.split(b"\r\n\r\n", 1)[0]
                    status_line = head.split(b"\r\n", 1)[0]
                    code = int(status_line.split()[1])
                    return code, head

                for bad_chunk in (b"-1\r\nhello\r\n0\r\n\r\n", b"ZZZZ\r\n0\r\n\r\n", b"5\r\nab"):
                    req = (
                        f"POST /api/heartbeat HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{srv.bound_port}\r\n"
                        f"Cookie: {cookie}\r\n"
                        f"Transfer-Encoding: chunked\r\n\r\n"
                    ).encode("ascii") + bad_chunk
                    code, _ = send_raw_http(req)
                    self.assertEqual(code, 400, msg=f"Chunk {bad_chunk!r} gave {code}")

                oversize_req = (
                    f"POST /api/heartbeat HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.bound_port}\r\n"
                    f"Cookie: {cookie}\r\n"
                    f"Content-Length: 5000\r\n\r\n"
                ).encode("ascii")
                with socket.create_connection(("127.0.0.1", srv.bound_port), timeout=5) as sock:
                    sock.sendall(oversize_req)
                    resp_head = sock.recv(4096).split(b"\r\n\r\n", 1)[0]
                code_413 = int(resp_head.split(b"\r\n", 1)[0].split()[1])
                self.assertEqual(code_413, 413)
                self.assertIn(b"connection: close", resp_head.lower())
            finally:
                self._stop_server(srv, th, patches)

    def test_libreoffice_timeout_kills_process_tree_and_wipes_temp_dir(self) -> None:
        import engine_convert

        with tempfile.TemporaryDirectory() as tmp:
            srv, th, client, patches = self._start_authed_client(Path(tmp) / "out")
            real_popen = subprocess.Popen
            child_helper = (
                "import pathlib, sys, time; "
                "d = pathlib.Path(sys.argv[1]); "
                "f = (d / 'lock.txt').open('wb'); "
                "f.write(b'locked'); f.flush(); "
                "time.sleep(30)"
            )

            class _HangingPopen:
                def __init__(self, cmd, **kwargs):
                    out_dir_arg = cmd[cmd.index("--outdir") + 1]
                    # Start a real subprocess locking a file inside temp --outdir
                    self._proc = real_popen(
                        [sys.executable, "-B", "-c", child_helper, out_dir_arg],
                        creationflags=kwargs.get("creationflags", 0),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.pid = self._proc.pid
                    self.returncode = None
                    time.sleep(0.25)

                def communicate(self, timeout=None):
                    if timeout and timeout >= 30:
                        raise subprocess.TimeoutExpired("soffice", timeout)
                    return self._proc.communicate(timeout=timeout)

                def kill(self):
                    self._proc.kill()

            tmp_root = Path(tempfile.gettempdir())
            before_dirs = {p.name for p in tmp_root.glob("pdfd_office_*")}
            try:
                with mock.patch.object(engine_convert, "find_libreoffice", return_value="soffice.com"), mock.patch.object(
                    engine_convert.subprocess, "Popen", side_effect=_HangingPopen
                ):
                    r = client.post(
                        "/api/convert/office-to-pdf",
                        content=b"PK\x03\x04dummy",
                        headers={"Content-Type": "application/octet-stream", "X-PDFD-Filename": "slow.docx"},
                    )
                self.assertEqual(r.status_code, 504, msg=r.content.decode("utf-8", errors="ignore"))
                after_dirs = {p.name for p in tmp_root.glob("pdfd_office_*")}
                self.assertEqual(after_dirs - before_dirs, set())
            finally:
                self._stop_server(srv, th, patches)

    def test_audit_regressions_merge_purge_sanitize_types_and_compress_prefilter(self) -> None:
        from engine_optimize import compress_pdf, encrypt_pdf
        from security import unique_subfolder

        # 1. Truncated filename must never end with '.' or ' '
        tricky = sanitize_filename(("a" * 118) + ". .pdf")
        self.assertLessEqual(len(tricky), 120)
        self.assertFalse(tricky.endswith((".", " ")))
        with tempfile.TemporaryDirectory() as tmp:
            sub = unique_subfolder(Path(tmp), ("b" * 119) + " .")
            self.assertTrue(sub.is_dir())
            self.assertFalse(sub.name.endswith((".", " ")))

        # 2. Pre-filter skips extract_image on huge declared image dimensions
        idoc = fitz.open()
        ip = idoc.new_page(width=400, height=400)
        from PIL import Image
        buf = io.BytesIO()
        Image.new("RGB", (80, 80), (10, 20, 30)).save(buf, format="PNG")
        ip.insert_image(fitz.Rect(20, 20, 100, 100), stream=buf.getvalue())
        ipdf = idoc.tobytes()
        idoc.close()

        with mock.patch.object(
            fitz.Page, "get_images", return_value=[(999, 0, 20000, 20000, 8, "DeviceRGB", "", "Im0", "FlateDecode")]
        ), mock.patch.object(fitz.Document, "extract_image") as mock_extract:
            compress_pdf(ipdf, level="balanced")
            mock_extract.assert_not_called()

        # 3. Merge clears locked_pdf_bytes; mistyped JSON yields 400 (never 500)
        d = fitz.open()
        dp = d.new_page(width=400, height=400)
        dp.insert_text((30, 60), "Base page", fontsize=12)
        plain = d.tobytes()
        d.close()
        enc = encrypt_pdf(plain, user_password="Lock123!")

        with tempfile.TemporaryDirectory() as tmp:
            srv, th, client, patches = self._start_authed_client(Path(tmp) / "out")
            try:
                self.assertEqual(
                    client.post(
                        "/api/doc/open",
                        content=enc,
                        headers={"Content-Type": "application/pdf", "X-PDFD-Filename": "locked.pdf"},
                    ).status_code,
                    423,
                )
                self.assertEqual(
                    client.post(
                        "/api/pages/merge",
                        content=plain,
                        headers={
                            "Content-Type": "application/pdf",
                            "X-PDFD-Position": "replace",
                            "X-PDFD-Filename": "clean.pdf",
                        },
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post("/api/doc/unlock", json={"password": "Lock123!"}).status_code,
                    404,
                )
                self.assertEqual(
                    client.post(
                        "/api/redact/apply",
                        json={"zones": [{"page": 0, "rect_norm": [0.1, 0.1, 0.2, 0.2]}], "flatten_dpi": None},
                    ).status_code,
                    400,
                )
                self.assertEqual(
                    client.post(
                        "/api/annotate/apply",
                        json={"annotations": [{"kind": "note", "page": None, "rect_norm": [0.1, 0.1, 0.2, 0.2], "text": "x"}]},
                    ).status_code,
                    400,
                )
            finally:
                self._stop_server(srv, th, patches)


class TestAppContainerSandboxAndLauncher(unittest.TestCase):
    def test_appcontainer_escape_matrix_and_zero_env_leaks(self) -> None:
        import os as _os
        import select
        import socket
        import sandbox_win

        sandbox_win.ensure_appcontainer_ready(ROOT)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        desktop_dir = str(Path.home() / "Desktop")
        real_user = _os.environ.get("USERNAME", "")
        py_exe = str(sandbox_win._resolve_worker_python())

        with tempfile.TemporaryDirectory() as tmp_priv:
            priv_file = Path(tmp_priv) / "private_probe.txt"
            priv_file.write_text("private_probe", encoding="utf-8")

            probe_code = f"""
import json, os, socket, subprocess
results = {{}}

def check_blocked(name, fn):
    try:
        fn()
        results[name] = 'ALLOWED'
    except BaseException as exc:
        results[name] = 'BLOCKED:' + type(exc).__name__

check_blocked('net_loopback', lambda: socket.create_connection(('127.0.0.1', {port}), timeout=1.0).close())
check_blocked('read_private_file', lambda: open({str(priv_file)!r}, 'rb').close())
check_blocked('list_desktop', lambda: os.listdir({desktop_dir!r}))
check_blocked('read_app_py', lambda: open({str(ROOT / 'app.py')!r}, 'rb').close())
check_blocked('read_sandbox_win_py', lambda: open({str(ROOT / 'sandbox_win.py')!r}, 'rb').close())
check_blocked('write_win_temp', lambda: open(r'C:\\Windows\\Temp\\pdfd_escape_probe.tmp', 'wb').close())
check_blocked('spawn_cmd', lambda: subprocess.run(['cmd.exe', '/c', 'echo', 'x'], check=True))

env_keys = set(k.upper() for k in os.environ.keys())
leaked_keys = sorted(env_keys & {{'USERPROFILE', 'USERNAME', 'APPDATA', 'HOMEPATH', 'HOMEDRIVE'}})
leaked_vals = [k for k, v in os.environ.items() if {real_user!r} and {real_user!r}.lower() in v.lower()]
results['env_leaks'] = leaked_keys + leaked_vals
print(json.dumps(results))
"""
            proc = sandbox_win.spawn_in_appcontainer(
                [py_exe, "-S", "-B", "-I", "-c", probe_code], cwd=ROOT, base_dir=ROOT
            )
            try:
                out = proc.stdout.read().decode("utf-8", errors="replace")
                rc = proc.wait(10.0)
                accepted_ready, _, _ = select.select([srv], [], [], 0.05)
            finally:
                proc.close()
                srv.close()

        self.assertEqual(rc, 0, msg=f"OUT={out} ERR={list(proc.stderr_tail)}")
        self.assertEqual(accepted_ready, [], msg="AppContainer socket unexpectedly connected to loopback")
        parsed = json.loads(out.strip())
        for key in (
            "net_loopback",
            "read_private_file",
            "list_desktop",
            "read_app_py",
            "read_sandbox_win_py",
            "write_win_temp",
            "spawn_cmd",
        ):
            self.assertTrue(str(parsed[key]).startswith("BLOCKED:"), msg=f"{key} -> {parsed[key]}")
        for perm_key in ("read_private_file", "list_desktop", "read_app_py", "read_sandbox_win_py", "write_win_temp"):
            self.assertEqual(parsed[perm_key], "BLOCKED:PermissionError", msg=f"{perm_key}: {parsed[perm_key]}")
        self.assertEqual(parsed["env_leaks"], [])

    def test_parent_server_loads_zero_fitz_and_zero_pil_in_ram(self) -> None:
        doc = fitz.open()
        p = doc.new_page(width=300, height=300)
        p.insert_text((30, 60), "Parent isolation check", fontsize=12)
        pix_src = fitz.Pixmap(fitz.csRGB, fitz.IRect(0, 0, 120, 120), False)
        pix_src.clear_with(150)
        png_bytes = pix_src.tobytes("png")
        p.insert_image(fitz.Rect(30, 80, 150, 200), stream=png_bytes)
        pdf_bytes = doc.tobytes()
        doc.close()

        script = """
import http.client, json, sys, threading
from pathlib import Path
sys.path.insert(0, %r)
import app as app_mod
from app import create_server
from security import generate_session_token

pdf_raw = Path(sys.argv[1]).read_bytes()
png_raw = Path(sys.argv[2]).read_bytes()
tok = generate_session_token()
srv = create_server(session_token=tok, bound_port=0)
th = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.05), daemon=True)
th.start()

def req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.bound_port, timeout=30)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.headers, resp.read()
    finally:
        conn.close()

try:
    st, hdrs, _ = req("GET", f"/?token={tok}")
    assert st == 200
    cookie = (hdrs.get("Set-Cookie") or "").split(";", 1)[0]
    assert cookie.startswith("pdfd_session=")
    st, _, data = req("GET", "/api/ping", headers={"Cookie": cookie})
    assert st == 200 and json.loads(data).get("sandbox") == "AppContainer"
    st, _, _ = req("POST", "/api/doc/open", body=pdf_raw, headers={"Cookie": cookie, "Content-Type": "application/pdf", "X-PDFD-Filename": "iso.pdf"})
    assert st == 200
    st, _, png_out = req("GET", "/api/doc/page/0/render?dpi=72", headers={"Cookie": cookie})
    assert st == 200 and png_out[:8] == b"\\x89PNG\\r\\n\\x1a\\n"
    st, _, _ = req("POST", "/api/optimize/compress", body=b'{"level":"balanced"}', headers={"Cookie": cookie, "Content-Type": "application/json"})
    assert st == 200
    st, _, _ = req("POST", "/api/convert/images-to-pdf", body=png_raw, headers={"Cookie": cookie, "Content-Type": "image/png", "X-PDFD-Filename": "img.png"})
    assert st == 200
finally:
    srv.clear_session()
    srv.shutdown()
    srv.server_close()
    th.join(timeout=3)

assert "fitz" not in sys.modules, f"fitz leaked into parent: {sys.modules.get('fitz')}"
assert "PIL" not in sys.modules, f"PIL leaked into parent: {sys.modules.get('PIL')}"
print("PARENT_ISOLATION_OK")
""" % str(ROOT)

        with tempfile.TemporaryDirectory() as tmp:
            pdf_p = Path(tmp) / "iso.pdf"
            png_p = Path(tmp) / "img.png"
            pdf_p.write_bytes(pdf_bytes)
            png_p.write_bytes(png_bytes)
            res = subprocess.run(
                [sys.executable, "-S", "-B", "-c", script, str(pdf_p), str(png_p)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, msg=f"STDOUT={res.stdout}\nSTDERR={res.stderr}")
            self.assertIn("PARENT_ISOLATION_OK", res.stdout)

    def test_launcher_unc_uri_rejection_and_hkcu_registry(self) -> None:
        import importlib.machinery
        import importlib.util
        import os as _os
        import winreg

        loader = importlib.machinery.SourceFileLoader(
            "lancer_pdf_dreamer_sec", str(ROOT / "lancer_pdf_dreamer.pyw")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)

        for bad in (
            r"\\127.0.0.1\c$\evil.pdf",
            "//server/share/evil.pdf",
            r"\\?\C:\Temp\evil.pdf",
            r"\\.\C:\Temp\evil.pdf",
            "file:///C:/Temp/evil.pdf",
            "https://evil.invalid/test.pdf",
            "relative.pdf",
        ):
            self.assertIsNone(mod._validate_initial_pdf(["PDFDreamer.exe", bad]), msg=f"Accepted bad path: {bad}")

        with tempfile.TemporaryDirectory() as tmp:
            good_pdf = Path(tmp) / "ok.pdf"
            doc = fitz.open()
            doc.new_page()
            good_pdf.write_bytes(doc.tobytes())
            doc.close()
            self.assertEqual(mod._validate_initial_pdf(["PDFDreamer.exe", str(good_pdf)]), good_pdf.resolve())

            bad_txt = Path(tmp) / "notpdf.txt"
            bad_txt.write_text("%PDF-1.4 fake", encoding="utf-8")
            self.assertIsNone(mod._validate_initial_pdf(["PDFDreamer.exe", str(bad_txt)]))

            env = dict(_os.environ)
            env["PDFD_HEADLESS"] = "1"
            exe = ROOT / "PDFDreamer.exe"
            if exe.is_file():
                for bad_cli in (
                    r"\\127.0.0.1\c$\evil.pdf",
                    "file:///C:/evil.pdf",
                    str(bad_txt),
                    str(bad_txt) + ":hidden.pdf",
                    "C:\\Temp\\bad\x01name.pdf",
                ):
                    p = subprocess.run([str(exe), bad_cli], env=env, timeout=10)
                    self.assertEqual(p.returncode, 2, msg=f"Expected exit code 2 for {bad_cli}, got {p.returncode}")

        # Verify SandboxedProcess.close() terminates an active sleeper immediately with zero UCRT pipe deadlock
        import sandbox_win
        import time as _time

        t_close0 = _time.monotonic()
        sp = sandbox_win.spawn_in_appcontainer(
            [str(sandbox_win._resolve_worker_python()), "-S", "-B", "-I", "-c", "import time; time.sleep(30)"],
            cwd=ROOT,
            base_dir=ROOT,
        )
        _time.sleep(0.15)
        sp.close()
        self.assertLess(_time.monotonic() - t_close0, 2.5, msg="SandboxedProcess.close() stalled")

        # Verify raster pixel cap and extreme aspect ratio guards
        from engine_convert import images_to_pdf, pdf_to_images
        from engine_pages import render_page_png

        huge_doc = fitz.open()
        huge_doc.new_page(width=14400, height=14400)
        huge_pdf = huge_doc.tobytes()
        huge_doc.close()
        with self.assertRaises(ValueError):
            render_page_png(huge_pdf, 0, dpi=220)
        with self.assertRaises(ValueError):
            pdf_to_images(huge_pdf, dpi=220)

        # Fake PNG header claiming 30000x30000 pixels rejected before decompression
        import struct as _struct

        ihdr = _struct.pack(">IIBBBBB", 30000, 30000, 8, 2, 0, 0, 0)
        fake_png = b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"
        with self.assertRaises(ValueError):
            images_to_pdf([fake_png])

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\PDFDreamer.Document\shell\open\command") as k:
                cmd_val, _ = winreg.QueryValueEx(k, "")
                self.assertIn("PDFDreamer.exe", cmd_val)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\Applications\PDFDreamer.exe\SupportedTypes") as k:
                winreg.QueryValueEx(k, ".pdf")
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\.pdf\OpenWithProgids") as k:
                winreg.QueryValueEx(k, "PDFDreamer.Document")
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\RegisteredApplications") as k:
                cap_val, _ = winreg.QueryValueEx(k, "PDFDreamer")
                self.assertEqual(cap_val, r"Software\PDFDreamer\Capabilities")
        except FileNotFoundError:
            pass
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.pdf\UserChoice",
            ) as k:
                uc, _ = winreg.QueryValueEx(k, "ProgId")
                self.assertNotEqual(uc, "PDFDreamer.Document")
        except FileNotFoundError:
            pass

    def test_hostile_ocr_ipc_and_sandbox_portability_guards(self) -> None:
        import struct as _struct
        import sandbox_win

        # 1. Host-side OCR PNG IHDR and batch-confinement checks (defends WinRT WIC against hostile worker)
        ihdr_ok = _struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0)
        valid_png = b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR" + ihdr_ok + b"\x00\x00\x00\x00"
        app_mod._validate_ocr_png_bytes(valid_png)

        ihdr_bomb = _struct.pack(">IIBBBBB", 30000, 30000, 8, 2, 0, 0, 0)
        bomb_png = b"\x89PNG\r\n\x1a\n" + _struct.pack(">I", 13) + b"IHDR" + ihdr_bomb + b"\x00\x00\x00\x00"
        for bad_blob in (b"", b"II*\x00" + b"\x00" * 32, b"\xff\xd8\xff\xe0" + b"\x00" * 32, bomb_png):
            with self.assertRaises(app_mod._ApiError) as cm:
                app_mod._validate_ocr_png_bytes(bad_blob)
            self.assertEqual(cm.exception.status, 502)

        class _FakeSrv:
            def __init__(self, handler):
                self._handler = handler

            def sandbox_call(self, op, params=None, blobs=None, timeout=60.0):
                return self._handler(op, params or {}, blobs or [])

        # > 200 OCR pages cap (including hostile 100M page_count) -> HTTP 413 without OOM allocation
        for huge_count in (201, 100_000_000):
            srv_big = _FakeSrv(
                lambda op, p, b, c=huge_count: ({"page_count": c}, []) if op == "inspect_pdf" else ({}, [])
            )
            with self.assertRaises(app_mod._ApiError) as cm_413:
                app_mod._run_parent_ocr_if_needed(srv_big, b"%PDF", mode="text", use_ocr=True, ocr_lang="fr-FR")
            self.assertEqual(cm_413.exception.status, 413)

        # Negative page_count from compromised worker -> HTTP 502
        srv_neg = _FakeSrv(lambda op, p, b: ({"page_count": -5}, []) if op == "inspect_pdf" else ({}, []))
        with self.assertRaises(app_mod._ApiError) as cm_neg:
            app_mod._run_parent_ocr_if_needed(srv_neg, b"%PDF", mode="text", use_ocr=True, ocr_lang="fr-FR")
        self.assertEqual(cm_neg.exception.status, 502)

        # Hostile worker returning more items than batch -> HTTP 502
        srv_over = _FakeSrv(
            lambda op, p, b: (
                {"pages": [{"page": 0, "rect": [0, 0, 10, 10], "pix_width": 64, "pix_height": 64}] * 2},
                [valid_png, valid_png],
            )
        )
        with self.assertRaises(app_mod._ApiError) as cm_over:
            app_mod._run_parent_ocr_if_needed(
                srv_over, b"%PDF", mode="text", use_ocr=True, ocr_lang="fr-FR", page_indices=[0]
            )
        self.assertEqual(cm_over.exception.status, 502)

        # Hostile worker returning unexpected page index outside batch -> HTTP 502
        srv_unexp = _FakeSrv(
            lambda op, p, b: (
                {"pages": [{"page": 99, "rect": [0, 0, 10, 10], "pix_width": 64, "pix_height": 64}]},
                [valid_png],
            )
        )
        with self.assertRaises(app_mod._ApiError) as cm_unexp:
            app_mod._run_parent_ocr_if_needed(
                srv_unexp, b"%PDF", mode="text", use_ocr=True, ocr_lang="fr-FR", page_indices=[0]
            )
        self.assertEqual(cm_unexp.exception.status, 502)

        # Hostile worker returning non-PNG TIFF bytes -> HTTP 502 before ocr_png_bytes is called
        srv_tiff = _FakeSrv(
            lambda op, p, b: (
                {"pages": [{"page": 0, "rect": [0, 0, 10, 10], "pix_width": 64, "pix_height": 64}]},
                [b"II*\x00" + b"\x00" * 32],
            )
        )
        with self.assertRaises(app_mod._ApiError) as cm_tiff:
            app_mod._run_parent_ocr_if_needed(
                srv_tiff, b"%PDF", mode="text", use_ocr=True, ocr_lang="fr-FR", page_indices=[0]
            )
        self.assertEqual(cm_tiff.exception.status, 502)

        # 2. SandboxedPdfBridge handshake timeout terminates hung worker cleanly
        class _HangingProc:
            def __init__(self) -> None:
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO()
                self.stderr_tail: list[str] = []
                self.closed = False

            def is_alive(self) -> bool:
                return not self.closed

            def close(self) -> None:
                self.closed = True

        hang_proc = _HangingProc()
        unblock = threading.Event()

        def _slow_read_frame(_stream):
            unblock.wait(timeout=2.0)
            raise EOFError("closed")

        bridge = sandbox_win.SandboxedPdfBridge(ROOT)
        try:
            with mock.patch.object(sandbox_win, "WORKER_HANDSHAKE_TIMEOUT", 0.15), mock.patch.object(
                sandbox_win, "spawn_in_appcontainer", return_value=hang_proc
            ), mock.patch.object(sandbox_win, "read_frame", side_effect=_slow_read_frame):
                with self.assertRaises(sandbox_win.SandboxError) as cm_hs:
                    bridge._start_worker_locked()
            self.assertIn("handshake", str(cm_hs.exception).lower())
            self.assertTrue(hang_proc.closed)
        finally:
            unblock.set()
            bridge.close()

        # 3. Locale-independent Win32 binary DACL check + non-admin Python install + pip --user / venv support
        self.assertTrue(sandbox_win._system32_exe("icacls.exe").lower().endswith(r"system32\icacls.exe"))
        psid, sid_str, _ = sandbox_win._get_or_create_appcontainer_sid(create_if_missing=True)
        try:
            _, advapi32, _ = sandbox_win._win32()
            # Ensure binary DACL check passes on current python.exe once sandbox is ready
            sandbox_win.ensure_appcontainer_ready(ROOT)
            self.assertTrue(sandbox_win._path_has_appcontainer_rx(sandbox_win._resolve_worker_python(), sid_str))
        finally:
            advapi32.FreeSid(psid)

        # Non-admin system Python install: _set_single_dir_sid_rx fails on py_root -> falls back cleanly if RX exists
        py_root = sandbox_win._python_roots()[0]

        def _deny_py_root_noop_base(path: Path, p_sid, *, grant: bool) -> None:
            if sandbox_win._is_under_python_roots(path, [py_root]):
                raise sandbox_win.SandboxError("Access denied (5)")

        def _selective_icacls(args: list[str]):
            target = Path(args[0])
            chk = target.parent if "*" in args[0] else target
            if sandbox_win._is_under_python_roots(chk, [py_root]):
                return subprocess.CompletedProcess(["icacls"], 5, "", "Access is denied")
            return subprocess.CompletedProcess(["icacls"], 0, "", "")

        with mock.patch.object(
            sandbox_win, "_set_single_dir_sid_rx", side_effect=_deny_py_root_noop_base
        ), mock.patch.object(
            sandbox_win, "_path_has_appcontainer_rx", return_value=True
        ), mock.patch.object(
            sandbox_win, "_run_icacls", side_effect=_selective_icacls
        ):
            got_sid = sandbox_win.ensure_appcontainer_ready(ROOT, force_acl=True)
            self.assertTrue(got_sid.startswith("S-1-15-2-"))

        # Non-admin remove_appcontainer_sandbox ignores Access Denied on py_root and still deletes profile
        real_userenv, real_adv, real_k32 = sandbox_win._win32()
        fake_userenv = mock.MagicMock()
        fake_userenv.DeriveAppContainerSidFromAppContainerName.side_effect = (
            real_userenv.DeriveAppContainerSidFromAppContainerName
        )
        fake_userenv.DeleteAppContainerProfile.return_value = 0
        with mock.patch.object(
            sandbox_win, "_win32", return_value=(fake_userenv, real_adv, real_k32)
        ), mock.patch.object(
            sandbox_win, "_set_single_dir_sid_rx", side_effect=_deny_py_root_noop_base
        ), mock.patch.object(
            sandbox_win, "_run_icacls", return_value=subprocess.CompletedProcess(["icacls"], 0, "", "")
        ):
            self.assertTrue(sandbox_win.remove_appcontainer_sandbox(ROOT))
            fake_userenv.DeleteAppContainerProfile.assert_called_once_with(sandbox_win.APPCONTAINER_NAME)

        # _extra_site_packages detects pip --user site-packages containing fitz/
        with tempfile.TemporaryDirectory() as sp_tmp:
            fake_user_sp = Path(sp_tmp) / "user-site"
            (fake_user_sp / "fitz").mkdir(parents=True)
            with mock.patch("sandbox_win.site.getusersitepackages", return_value=str(fake_user_sp)):
                extras = sandbox_win._extra_site_packages()
                self.assertIn(fake_user_sp.resolve(), extras)
                single_dirs, icacls_targets = sandbox_win._acl_targets(ROOT)
                self.assertIn(fake_user_sp.resolve(), [d.resolve() for d in single_dirs])
                self.assertTrue(any(str(fake_user_sp.resolve() / "fitz") == t[0] for t in icacls_targets))

        # Verify sandbox_worker.py isolates fd 1 IPC stdout from stray prints AND keeps _BASE_DIR > --extra-site > base_prefix
        with tempfile.TemporaryDirectory() as extra_tmp:
            extra_dir = Path(extra_tmp) / "extra_sp"
            extra_dir.mkdir()
            probe_proc = subprocess.Popen(
                [str(sandbox_win._resolve_worker_python()), "-S", "-B", "-I", str(ROOT / "sandbox_worker.py"), "--extra-site", str(extra_dir)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(ROOT),
            )
            try:
                assert probe_proc.stdin is not None and probe_proc.stdout is not None
                sandbox_win.write_frame(probe_proc.stdin, {"op": "ping", "params": {}}, [])
                resp_meta, _ = sandbox_win.read_frame(probe_proc.stdout)
                self.assertTrue(resp_meta.get("ok"), msg=str(resp_meta))
                self.assertTrue(resp_meta.get("data", {}).get("sandboxed"))
            finally:
                probe_proc.terminate()
                probe_proc.wait(timeout=5)
                if probe_proc.stdin:
                    probe_proc.stdin.close()
                if probe_proc.stdout:
                    probe_proc.stdout.close()
                if probe_proc.stderr:
                    probe_proc.stderr.close()

            # Also verify sys.path priority order directly when --extra-site is passed
            order_code = (
                "import sys; from pathlib import Path; "
                "ns = {'__name__': 'not_main', '__file__': sys.argv[1]}; "
                "sys.argv = [sys.argv[1], '--extra-site', sys.argv[2]]; "
                "src = Path(ns['__file__']).read_text(encoding='utf-8').split('import io', 1)[0]; "
                "exec(src, ns); "
                "b_idx = sys.path.index(str(Path(ns['__file__']).resolve().parent)); "
                "e_idx = sys.path.index(str(Path(sys.argv[2]))); "
                "s_idx = sys.path.index(str(Path(sys.base_prefix) / 'Lib' / 'site-packages')); "
                "assert b_idx < e_idx < s_idx, (b_idx, e_idx, s_idx, sys.path[:5])"
            )
            order_res = subprocess.run(
                [sys.executable, "-S", "-B", "-I", "-c", order_code, str(ROOT / "sandbox_worker.py"), str(extra_dir)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(order_res.returncode, 0, msg=f"STDOUT={order_res.stdout}\nSTDERR={order_res.stderr}")


if __name__ == "__main__":
    unittest.main()
