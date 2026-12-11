/* PDF Dreamer — Frontend controller (strict CSP, zero inline scripts, XSS-safe DOM builders) */
(() => {
  "use strict";

  // Strip ?token= from address bar immediately while preserving the HttpOnly session cookie
  if (window.location.search.includes("token=")) {
    window.history.replaceState({}, document.title, "/");
  }

  const ALLOWED_IMAGE_EXTS = new Set([".png", ".jpg", ".jpeg", ".bmp"]);
  const ALLOWED_OFFICE_EXTS = new Set([".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"]);

  const state = {
    doc: null,
    docRev: 1,
    activeTab: "redact",
    currentPage: 0,
    zoomPct: 100,
    fitWidth: true,
    // Redaction
    zones: [], // {id, page, rect_norm: [nx0,ny0,nx1,ny1], label, match_text, source}
    undoStack: [],
    selectedZoneId: null,
    nextZoneSeq: 1,
    // Pages
    pagePlan: [], // [{uid, source_page, rotate_delta, selected}]
    pagePlanDirty: false,
    mergePosition: "append",
    nextPageUid: 1,
    // Annotations & Forms
    annotTool: "select", // "select" | "highlight" | "freetext" | "note"
    annotations: [], // {id, kind, page, rect_norm, color, text, fontsize}
    annotUndoStack: [],
    selectedAnnotId: null,
    nextAnnotSeq: 1,
    formFields: [], // [{page, xref, field_name, field_type, read_only, rect_norm, on_state, value, choices}]
    formEdits: {}, // {"<page>:<xref>": value}
    lastCompressStats: null,
    libreofficeAvailable: null,
  };

  const els = {
    tabBtnRedact: document.getElementById("tabBtnRedact"),
    tabBtnPages: document.getElementById("tabBtnPages"),
    tabBtnAnnotate: document.getElementById("tabBtnAnnotate"),
    tabBtnTools: document.getElementById("tabBtnTools"),
    fileOpenInput: document.getElementById("fileOpenInput"),
    fileMergeInput: document.getElementById("fileMergeInput"),
    fileImagesInput: document.getElementById("fileImagesInput"),
    fileOfficeInput: document.getElementById("fileOfficeInput"),
    btnOpenDoc: document.getElementById("btnOpenDoc"),
    btnEmptyOpen: document.getElementById("btnEmptyOpen"),
    btnEmptyMerge: document.getElementById("btnEmptyMerge"),
    btnEmptyTools: document.getElementById("btnEmptyTools"),
    btnScrubMeta: document.getElementById("btnScrubMeta"),
    btnSaveDefault: document.getElementById("btnSaveDefault"),
    btnSaveAs: document.getElementById("btnSaveAs"),
    btnCloseDoc: document.getElementById("btnCloseDoc"),
    btnToggleTheme: document.getElementById("btnToggleTheme"),
    docStrip: document.getElementById("docStrip"),
    docNameLabel: document.getElementById("docNameLabel"),
    docPagesChip: document.getElementById("docPagesChip"),
    docSizeChip: document.getElementById("docSizeChip"),
    docFormChip: document.getElementById("docFormChip"),
    docMetaWarn: document.getElementById("docMetaWarn"),
    docScanChip: document.getElementById("docScanChip"),
    docDirtyChip: document.getElementById("docDirtyChip"),
    emptyStage: document.getElementById("emptyStage"),
    dropZone: document.getElementById("dropZone"),
    viewRedact: document.getElementById("viewRedact"),
    viewPages: document.getElementById("viewPages"),
    viewAnnotate: document.getElementById("viewAnnotate"),
    viewTools: document.getElementById("viewTools"),
    // Redact elements
    redactThumbRail: document.getElementById("redactThumbRail"),
    btnPrevPage: document.getElementById("btnPrevPage"),
    btnNextPage: document.getElementById("btnNextPage"),
    pageCounter: document.getElementById("pageCounter"),
    btnZoomOut: document.getElementById("btnZoomOut"),
    btnZoomIn: document.getElementById("btnZoomIn"),
    btnZoomFit: document.getElementById("btnZoomFit"),
    zoomLabel: document.getElementById("zoomLabel"),
    btnUndoZone: document.getElementById("btnUndoZone"),
    btnClearPageZones: document.getElementById("btnClearPageZones"),
    canvasScroll: document.getElementById("canvasScroll"),
    pageStage: document.getElementById("pageStage"),
    pageImage: document.getElementById("pageImage"),
    overlayLayer: document.getElementById("overlayLayer"),
    searchQueryInput: document.getElementById("searchQueryInput"),
    chkCaseSensitive: document.getElementById("chkCaseSensitive"),
    chkUseOcr: document.getElementById("chkUseOcr"),
    selectOcrLang: document.getElementById("selectOcrLang"),
    btnSearchZones: document.getElementById("btnSearchZones"),
    zonesCountLabel: document.getElementById("zonesCountLabel"),
    btnClearAllZones: document.getElementById("btnClearAllZones"),
    zonesList: document.getElementById("zonesList"),
    selectFillColor: document.getElementById("selectFillColor"),
    inputOverlayText: document.getElementById("inputOverlayText"),
    chkPurgeMeta: document.getElementById("chkPurgeMeta"),
    chkFlatten: document.getElementById("chkFlatten"),
    flattenScopeRow: document.getElementById("flattenScopeRow"),
    selectFlattenScope: document.getElementById("selectFlattenScope"),
    btnApplyRedaction: document.getElementById("btnApplyRedaction"),
    proofCard: document.getElementById("proofCard"),
    proofTitle: document.getElementById("proofTitle"),
    proofBadge: document.getElementById("proofBadge"),
    proofList: document.getElementById("proofList"),
    btnProofSaveDefault: document.getElementById("btnProofSaveDefault"),
    btnProofSaveAs: document.getElementById("btnProofSaveAs"),
    // Pages elements
    btnSelectAllPages: document.getElementById("btnSelectAllPages"),
    btnDeselectPages: document.getElementById("btnDeselectPages"),
    pagesSelectionCount: document.getElementById("pagesSelectionCount"),
    btnRotateLeft: document.getElementById("btnRotateLeft"),
    btnRotateRight: document.getElementById("btnRotateRight"),
    btnDeleteSelectedPages: document.getElementById("btnDeleteSelectedPages"),
    btnApplyPagePlan: document.getElementById("btnApplyPagePlan"),
    btnExtractPages: document.getElementById("btnExtractPages"),
    btnOpenMergeModal: document.getElementById("btnOpenMergeModal"),
    btnOpenSplitModal: document.getElementById("btnOpenSplitModal"),
    pagesGrid: document.getElementById("pagesGrid"),
    // Annotate elements
    annotThumbRail: document.getElementById("annotThumbRail"),
    btnAnnotPrevPage: document.getElementById("btnAnnotPrevPage"),
    btnAnnotNextPage: document.getElementById("btnAnnotNextPage"),
    annotPageCounter: document.getElementById("annotPageCounter"),
    btnAnnotZoomOut: document.getElementById("btnAnnotZoomOut"),
    btnAnnotZoomIn: document.getElementById("btnAnnotZoomIn"),
    btnAnnotZoomFit: document.getElementById("btnAnnotZoomFit"),
    annotZoomLabel: document.getElementById("annotZoomLabel"),
    btnAnnotUndo: document.getElementById("btnAnnotUndo"),
    btnAnnotClearPage: document.getElementById("btnAnnotClearPage"),
    annotCanvasScroll: document.getElementById("annotCanvasScroll"),
    annotPageStage: document.getElementById("annotPageStage"),
    annotPageImage: document.getElementById("annotPageImage"),
    annotOverlayLayer: document.getElementById("annotOverlayLayer"),
    toolBtnSelect: document.getElementById("toolBtnSelect"),
    toolBtnHighlight: document.getElementById("toolBtnHighlight"),
    toolBtnFreetext: document.getElementById("toolBtnFreetext"),
    toolBtnNote: document.getElementById("toolBtnNote"),
    btnQuickCheck: document.getElementById("btnQuickCheck"),
    btnQuickCross: document.getElementById("btnQuickCross"),
    optHighlightGroup: document.getElementById("optHighlightGroup"),
    optFreetextGroup: document.getElementById("optFreetextGroup"),
    optNoteGroup: document.getElementById("optNoteGroup"),
    selectHighlightColor: document.getElementById("selectHighlightColor"),
    inputAnnotText: document.getElementById("inputAnnotText"),
    selectAnnotFontSize: document.getElementById("selectAnnotFontSize"),
    selectAnnotTextColor: document.getElementById("selectAnnotTextColor"),
    inputNoteText: document.getElementById("inputNoteText"),
    annotCountLabel: document.getElementById("annotCountLabel"),
    btnClearAllAnnots: document.getElementById("btnClearAllAnnots"),
    annotList: document.getElementById("annotList"),
    formFieldsStatus: document.getElementById("formFieldsStatus"),
    chkAnnotFlatten: document.getElementById("chkAnnotFlatten"),
    btnApplyAnnot: document.getElementById("btnApplyAnnot"),
    // Tools elements
    toolsNeedDocBanner: document.getElementById("toolsNeedDocBanner"),
    selectCompressLevel: document.getElementById("selectCompressLevel"),
    btnCompressPdf: document.getElementById("btnCompressPdf"),
    compressStatsBox: document.getElementById("compressStatsBox"),
    inputProtectUserPw: document.getElementById("inputProtectUserPw"),
    inputProtectConfirmPw: document.getElementById("inputProtectConfirmPw"),
    inputProtectOwnerPw: document.getElementById("inputProtectOwnerPw"),
    chkAllowPrint: document.getElementById("chkAllowPrint"),
    chkAllowCopy: document.getElementById("chkAllowCopy"),
    btnProtectDefault: document.getElementById("btnProtectDefault"),
    btnProtectSaveAs: document.getElementById("btnProtectSaveAs"),
    selectExportImgFmt: document.getElementById("selectExportImgFmt"),
    selectExportImgDpi: document.getElementById("selectExportImgDpi"),
    selectExportImgDest: document.getElementById("selectExportImgDest"),
    inputExportImgRanges: document.getElementById("inputExportImgRanges"),
    btnExportImages: document.getElementById("btnExportImages"),
    chkExportTxtOcr: document.getElementById("chkExportTxtOcr"),
    selectExportTxtLang: document.getElementById("selectExportTxtLang"),
    btnExportTxtDefault: document.getElementById("btnExportTxtDefault"),
    btnExportTxtSaveAs: document.getElementById("btnExportTxtSaveAs"),
    btnExportTxtCopy: document.getElementById("btnExportTxtCopy"),
    txtExportPreview: document.getElementById("txtExportPreview"),
    btnConvertImages: document.getElementById("btnConvertImages"),
    btnConvertOffice: document.getElementById("btnConvertOffice"),
    libreOfficeStatus: document.getElementById("libreOfficeStatus"),
    // Modal & Toast
    modalBackdrop: document.getElementById("modalBackdrop"),
    modalTitle: document.getElementById("modalTitle"),
    modalBody: document.getElementById("modalBody"),
    modalFooter: document.getElementById("modalFooter"),
    toastContainer: document.getElementById("toastContainer"),
  };

  // --- Utilities & Safe API Calls ---

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind === "err" ? "toast-err" : "toast-ok"}`;
    el.textContent = msg;
    els.toastContainer.appendChild(el);
    window.setTimeout(() => el.remove(), 4500);
  }

  async function apiJson(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const hasContentType = Object.keys(headers).some(
      (k) => k.toLowerCase() === "content-type"
    );
    if (typeof options.body === "string" && !hasContentType) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, {
      ...options,
      headers,
      credentials: "same-origin",
    });
    const ct = resp.headers.get("content-type") || "";
    if (!resp.ok) {
      let detail = `Erreur HTTP ${resp.status}`;
      let errData = {};
      if (ct.includes("application/json")) {
        errData = await resp.json().catch(() => ({}));
        if (errData.detail) detail = errData.detail;
      }
      const err = new Error(detail);
      err.status = resp.status;
      err.data = errData;
      throw err;
    }
    if (ct.includes("application/json")) {
      return resp.json();
    }
    return resp;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} o`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} Ko`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} Mo`;
  }

  function clamp01(val) {
    return Math.max(0, Math.min(1, val));
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function fileExt(filename) {
    const raw = String(filename || "");
    const idx = raw.lastIndexOf(".");
    return idx >= 0 ? raw.slice(idx).toLowerCase() : "";
  }

  function fieldKey(f) {
    return `${f.page}:${f.xref}`;
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  // --- Modal Helper & Unlock Prompt ---

  let activeModalDismiss = null;

  function openModal(title, bodyBuilder, buttons, onDismiss = null) {
    activeModalDismiss = onDismiss;
    els.modalTitle.textContent = title;
    clearChildren(els.modalBody);
    bodyBuilder(els.modalBody);
    clearChildren(els.modalFooter);
    buttons.forEach((b) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn ${b.cls || "btn-secondary"}`;
      btn.textContent = b.label;
      btn.addEventListener("click", () => b.onClick(closeModal, btn));
      els.modalFooter.appendChild(btn);
    });
    els.modalBackdrop.hidden = false;
  }

  function closeModal(invokeDismiss = false) {
    const dismissFn = invokeDismiss ? activeModalDismiss : null;
    activeModalDismiss = null;
    els.modalBackdrop.hidden = true;
    clearChildren(els.modalBody);
    clearChildren(els.modalFooter);
    if (typeof dismissFn === "function") {
      dismissFn();
    }
  }

  els.modalBackdrop.addEventListener("click", (e) => {
    if (e.target === els.modalBackdrop) closeModal(true);
  });

  function clearSensitiveInputs() {
    els.inputProtectUserPw.value = "";
    els.inputProtectConfirmPw.value = "";
    els.inputProtectOwnerPw.value = "";
  }

  function resetClientDocState() {
    state.doc = null;
    state.zones = [];
    state.undoStack = [];
    state.selectedZoneId = null;
    state.pagePlan = [];
    state.pagePlanDirty = false;
    state.annotations = [];
    state.annotUndoStack = [];
    state.selectedAnnotId = null;
    state.formFields = [];
    state.formEdits = {};
    state.lastCompressStats = null;
    els.txtExportPreview.value = "";
    clearSensitiveInputs();
    renderAll();
  }

  function openUnlockModal(filename) {
    let pwInp;
    let errLbl;

    async function dismissUnlock() {
      if (pwInp) pwInp.value = "";
      resetClientDocState();
      try {
        await apiJson("/api/doc/close", { method: "POST" });
      } catch (_) {
        // ignore
      }
    }

    async function submitUnlock(close) {
      const pw = pwInp ? pwInp.value : "";
      if (!pw) {
        if (errLbl) {
          errLbl.textContent = "Saisis le mot de passe d'ouverture.";
          errLbl.hidden = false;
        }
        return;
      }
      try {
        const res = await apiJson("/api/doc/unlock", {
          method: "POST",
          body: JSON.stringify({ password: pw }),
        });
        if (pwInp) pwInp.value = "";
        close(false);
        syncDocInfo(res, true);
        if (state.activeTab === "tools") state.activeTab = "redact";
        renderAll();
        toast(`PDF déverrouillé en mémoire : ${res.filename}`);
      } catch (err) {
        if (errLbl) {
          errLbl.textContent = err.message || "Mot de passe incorrect.";
          errLbl.hidden = false;
        }
        if (pwInp && typeof pwInp.focus === "function") pwInp.focus();
      }
    }

    openModal(
      "PDF protégé par mot de passe",
      (body) => {
        const p = document.createElement("p");
        p.textContent = `Le document « ${filename || "document.pdf"} » est chiffré. Saisis son mot de passe pour le déverrouiller en mémoire :`;
        pwInp = document.createElement("input");
        pwInp.type = "password";
        pwInp.className = "input";
        pwInp.placeholder = "Mot de passe…";
        pwInp.autocomplete = "current-password";
        pwInp.maxLength = 128;

        errLbl = document.createElement("p");
        errLbl.className = "muted-text meta-dirty";
        errLbl.hidden = true;

        pwInp.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") {
            ev.preventDefault();
            submitUnlock(closeModal);
          }
        });

        body.appendChild(p);
        body.appendChild(pwInp);
        body.appendChild(errLbl);
        window.setTimeout(() => {
          if (pwInp && typeof pwInp.focus === "function") pwInp.focus();
        }, 20);
      },
      [
        {
          label: "Annuler",
          cls: "btn-secondary",
          onClick: async (c) => {
            c(false);
            await dismissUnlock();
          },
        },
        {
          label: "Déverrouiller",
          cls: "btn-primary",
          onClick: async (c) => {
            await submitUnlock(c);
          },
        },
      ],
      dismissUnlock
    );
  }

  // --- Document State & Views ---

  async function refreshFormFields(resetEdits = true) {
    if (!state.doc || !state.doc.form_field_count) {
      state.formFields = [];
      if (resetEdits) state.formEdits = {};
      if (state.doc && state.activeTab === "annotate") {
        renderAnnotOverlay();
        renderAnnotPanel();
      }
      return;
    }
    const revSnapshot = state.docRev;
    try {
      const res = await apiJson("/api/annotate/fields");
      if (state.docRev !== revSnapshot) return;
      state.formFields = Array.isArray(res.fields) ? res.fields : [];
      if (resetEdits) state.formEdits = {};
      if (state.activeTab === "annotate") {
        renderAnnotOverlay();
        renderAnnotPanel();
      }
    } catch (_) {
      // ignore if doc closed concurrently
    }
  }

  function syncDocInfo(info, resetZones = false) {
    state.doc = info;
    state.docRev += 1;
    if (resetZones) {
      state.zones = [];
      state.undoStack = [];
      state.selectedZoneId = null;
      state.annotations = [];
      state.annotUndoStack = [];
      state.selectedAnnotId = null;
      state.formFields = [];
      state.formEdits = {};
      state.lastCompressStats = null;
      els.txtExportPreview.value = "";
      clearSensitiveInputs();
      state.currentPage = 0;
    } else if (state.currentPage >= info.page_count) {
      state.currentPage = Math.max(0, info.page_count - 1);
    }

    state.pagePlan = info.pages.map((p) => ({
      uid: `pg_${state.nextPageUid++}`,
      source_page: p.index,
      rotate_delta: 0,
      selected: false,
    }));
    state.pagePlanDirty = false;

    renderAll();
    refreshFormFields(resetZones);
  }

  function renderAll() {
    const hasDoc = Boolean(state.doc);
    els.docStrip.hidden = !hasDoc;
    els.btnScrubMeta.disabled = !hasDoc;
    els.btnSaveDefault.disabled = !hasDoc;
    els.btnSaveAs.disabled = !hasDoc;
    els.btnCloseDoc.disabled = !hasDoc;

    els.tabBtnRedact.classList.toggle("is-active", state.activeTab === "redact");
    els.tabBtnPages.classList.toggle("is-active", state.activeTab === "pages");
    els.tabBtnAnnotate.classList.toggle("is-active", state.activeTab === "annotate");
    els.tabBtnTools.classList.toggle("is-active", state.activeTab === "tools");

    if (!hasDoc) {
      const showTools = state.activeTab === "tools";
      els.emptyStage.hidden = showTools;
      els.viewRedact.hidden = true;
      els.viewPages.hidden = true;
      els.viewAnnotate.hidden = true;
      els.viewTools.hidden = !showTools;
      els.proofCard.hidden = true;
      if (showTools) {
        renderToolsView();
      }
      return;
    }

    els.emptyStage.hidden = true;
    const d = state.doc;
    els.docNameLabel.textContent = d.filename;
    els.docPagesChip.textContent = `${d.page_count} page${d.page_count > 1 ? "s" : ""}`;
    els.docSizeChip.textContent = formatBytes(d.file_size);

    const formCount = d.form_field_count || 0;
    els.docFormChip.hidden = formCount === 0;
    els.docFormChip.textContent = `· ${formCount} champ${formCount > 1 ? "s" : ""}`;

    const hasMeta =
      (d.metadata && Object.keys(d.metadata).length > 0) ||
      d.has_xml_metadata ||
      d.embedded_file_count > 0;
    els.docMetaWarn.hidden = !hasMeta;
    els.docScanChip.hidden = !d.pages.some((p) => p.needs_ocr);
    els.docDirtyChip.hidden = !(d.dirty || state.pagePlanDirty);

    els.viewRedact.hidden = state.activeTab !== "redact";
    els.viewPages.hidden = state.activeTab !== "pages";
    els.viewAnnotate.hidden = state.activeTab !== "annotate";
    els.viewTools.hidden = state.activeTab !== "tools";

    if (state.activeTab === "redact") {
      renderThumbRail();
      renderMainPage();
      renderZonesOverlay();
      renderZonesPanel();
    } else if (state.activeTab === "pages") {
      renderPagesGrid();
    } else if (state.activeTab === "annotate") {
      renderAnnotToolUi();
      renderAnnotThumbRail();
      renderAnnotMainPage();
      renderAnnotOverlay();
      renderAnnotPanel();
    } else if (state.activeTab === "tools") {
      renderToolsView();
    }

    renderProofCard(d.last_proof || null);
  }

  function renderProofCard(proof) {
    if (!proof) {
      els.proofCard.hidden = true;
      return;
    }
    els.proofCard.hidden = false;
    els.proofCard.classList.toggle("is-failed", !proof.passed);
    els.proofBadge.textContent = proof.passed ? "ZÉRO RÉSIDU" : "ALERTE";
    clearChildren(els.proofList);

    const c = proof.checks || {};
    const items = [
      `Zones détruites : ${proof.zones_applied || 0}`,
      `Texte dans zones : ${c.zones_text_residual ?? 0} car.`,
      `Termes ciblés (texte / flux) : ${c.terms_text_residual ?? 0} / ${c.streams_residual ?? 0}`,
      `Pixels vérifiés : ${c.pixels_checked ?? 0} (${c.pixel_failures ?? 0} échec)`,
      `Métadonnées / pièces jointes : ${c.metadata_clean ? "purgées" : "présentes"}`,
    ];
    items.forEach((txt) => {
      const li = document.createElement("li");
      li.textContent = txt;
      els.proofList.appendChild(li);
    });
  }

  // --- Shared Thumb & Stage Helpers ---

  let thumbObserver = null;
  let annotThumbObserver = null;

  function buildThumbRail(railEl, observerRefName, countMap, onSelectPage) {
    const oldObs = observerRefName === "redact" ? thumbObserver : annotThumbObserver;
    if (oldObs) oldObs.disconnect();
    clearChildren(railEl);
    if (!state.doc) return;

    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          const img = entry.target;
          if (!img.dataset.loaded) {
            img.src = img.dataset.src;
            img.dataset.loaded = "1";
          }
          obs.unobserve(img);
        });
      },
      { root: railEl, rootMargin: "160px" }
    );
    if (observerRefName === "redact") thumbObserver = obs;
    else annotThumbObserver = obs;

    state.doc.pages.forEach((p) => {
      const item = document.createElement("div");
      item.className = `thumb-item ${p.index === state.currentPage ? "is-active" : ""}`;
      item.addEventListener("click", () => onSelectPage(p.index));

      const img = document.createElement("img");
      img.alt = `Page ${p.index + 1}`;
      img.dataset.src = `/api/doc/page/${p.index}/render?dpi=54&v=${state.docRev}`;
      item.appendChild(img);
      obs.observe(img);

      const num = document.createElement("span");
      num.className = "thumb-num";
      num.textContent = `Page ${p.index + 1}`;
      item.appendChild(num);

      const c = countMap.get(p.index) || 0;
      if (c > 0) {
        const badge = document.createElement("span");
        badge.className = "thumb-badge";
        badge.textContent = String(c);
        item.appendChild(badge);
      }

      railEl.appendChild(item);
    });
  }

  function computeStageDimensions(scrollEl) {
    if (!state.doc) return { w: 600, h: 800 };
    const p = state.doc.pages[state.currentPage];
    if (!p) return { w: 600, h: 800 };
    const baseWidthAt100 = p.width_pt * (96 / 72);
    let targetW;
    if (state.fitWidth) {
      const availW = Math.max(320, scrollEl.clientWidth - 64);
      targetW = Math.min(availW, Math.max(480, baseWidthAt100 * 1.35));
      state.zoomPct = Math.round((targetW / baseWidthAt100) * 100);
    } else {
      targetW = Math.round(baseWidthAt100 * (state.zoomPct / 100));
    }
    const targetH = Math.round(targetW * (p.height_pt / Math.max(p.width_pt, 1)));
    return { w: targetW, h: targetH };
  }

  // --- Redaction Tab: Thumbnails & Canvas ---

  function renderThumbRail() {
    const counts = new Map();
    state.zones.forEach((z) => counts.set(z.page, (counts.get(z.page) || 0) + 1));
    buildThumbRail(els.redactThumbRail, "redact", counts, (idx) => {
      state.currentPage = idx;
      state.selectedZoneId = null;
      renderThumbRail();
      renderMainPage();
      renderZonesOverlay();
      renderZonesPanel();
    });
  }

  function updateStageSize() {
    if (!state.doc) return;
    const { w, h } = computeStageDimensions(els.canvasScroll);
    els.pageStage.style.width = `${w}px`;
    els.pageStage.style.height = `${h}px`;
    els.zoomLabel.textContent = `${state.zoomPct} %`;
  }

  function renderMainPage() {
    if (!state.doc) return;
    const total = state.doc.page_count;
    els.pageCounter.textContent = `Page ${state.currentPage + 1} / ${total}`;
    els.btnPrevPage.disabled = state.currentPage <= 0;
    els.btnNextPage.disabled = state.currentPage >= total - 1;
    updateStageSize();
    els.pageImage.src = `/api/doc/page/${state.currentPage}/render?dpi=150&v=${state.docRev}`;
  }

  // --- Redaction Boxes (Draw, Move, 8 Resize Handles, Delete, Undo) ---

  function pushUndo() {
    state.undoStack.push(JSON.parse(JSON.stringify(state.zones)));
    if (state.undoStack.length > 40) state.undoStack.shift();
  }

  function undoZones() {
    if (!state.undoStack.length) return;
    state.zones = state.undoStack.pop();
    state.selectedZoneId = null;
    renderThumbRail();
    renderZonesOverlay();
    renderZonesPanel();
  }

  function renderZonesOverlay() {
    clearChildren(els.overlayLayer);
    const pageZones = state.zones.filter((z) => z.page === state.currentPage);
    els.btnClearPageZones.disabled = pageZones.length === 0;
    els.btnUndoZone.disabled = state.undoStack.length === 0;

    pageZones.forEach((z) => {
      const [nx0, ny0, nx1, ny1] = z.rect_norm;
      const box = document.createElement("div");
      box.className = `redact-box ${z.id === state.selectedZoneId ? "is-selected" : ""}`;
      box.dataset.zoneId = z.id;
      box.style.left = `${nx0 * 100}%`;
      box.style.top = `${ny0 * 100}%`;
      box.style.width = `${(nx1 - nx0) * 100}%`;
      box.style.height = `${(ny1 - ny0) * 100}%`;

      if (z.label) {
        const lbl = document.createElement("span");
        lbl.className = "redact-box-label";
        lbl.textContent = z.label;
        box.appendChild(lbl);
      }

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "redact-box-del";
      delBtn.textContent = "×";
      delBtn.title = "Retirer cette zone";
      delBtn.addEventListener("pointerdown", (ev) => ev.stopPropagation());
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteZoneById(z.id);
      });
      box.appendChild(delBtn);

      ["nw", "n", "ne", "e", "se", "s", "sw", "w"].forEach((dir) => {
        const h = document.createElement("div");
        h.className = `resize-handle h-${dir}`;
        h.dataset.handle = dir;
        box.appendChild(h);
      });

      els.overlayLayer.appendChild(box);
    });
  }

  function renderZonesPanel() {
    const count = state.zones.length;
    els.zonesCountLabel.textContent = String(count);
    els.btnClearAllZones.disabled = count === 0;
    els.btnUndoZone.disabled = state.undoStack.length === 0;
    els.btnApplyRedaction.disabled = count === 0;
    els.btnApplyRedaction.textContent = `Appliquer le caviardage (${count})`;

    clearChildren(els.zonesList);
    if (!count) {
      const p = document.createElement("p");
      p.className = "muted-text";
      p.textContent = "Aucune zone tracée.";
      els.zonesList.appendChild(p);
      return;
    }

    state.zones.forEach((z) => {
      const row = document.createElement("div");
      row.className = `zone-row ${z.id === state.selectedZoneId ? "is-selected" : ""}`;
      row.addEventListener("click", () => {
        state.selectedZoneId = z.id;
        if (state.currentPage !== z.page) {
          state.currentPage = z.page;
          renderThumbRail();
          renderMainPage();
        }
        renderZonesOverlay();
        renderZonesPanel();
      });

      const info = document.createElement("div");
      info.className = "zone-row-info";
      const title = document.createElement("span");
      title.className = "zone-row-title";
      title.textContent = z.match_text ? `${z.label || "Motif"} : ${z.match_text}` : (z.label || "Rectangle manuel");
      const sub = document.createElement("span");
      sub.className = "zone-row-sub";
      sub.textContent = `Page ${z.page + 1} · ${z.source === "ocr" ? "OCR scan" : z.source === "text" ? "Texte" : "Curseur"}`;
      info.appendChild(title);
      info.appendChild(sub);

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn btn-sm btn-ghost-danger";
      rmBtn.textContent = "×";
      rmBtn.title = "Retirer";
      rmBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteZoneById(z.id);
      });

      row.appendChild(info);
      row.appendChild(rmBtn);
      els.zonesList.appendChild(row);
    });
  }

  function deleteZoneById(zoneId) {
    const idx = state.zones.findIndex((z) => z.id === zoneId);
    if (idx < 0) return;
    pushUndo();
    state.zones.splice(idx, 1);
    if (state.selectedZoneId === zoneId) state.selectedZoneId = null;
    renderThumbRail();
    renderZonesOverlay();
    renderZonesPanel();
  }

  let dragOp = null;

  els.overlayLayer.addEventListener("pointerdown", (ev) => {
    if (!state.doc || ev.button !== 0) return;
    const stageRect = els.overlayLayer.getBoundingClientRect();
    if (stageRect.width < 10 || stageRect.height < 10) return;

    const nx = clamp01((ev.clientX - stageRect.left) / stageRect.width);
    const ny = clamp01((ev.clientY - stageRect.top) / stageRect.height);

    const handleEl = ev.target.closest(".resize-handle");
    const boxEl = ev.target.closest(".redact-box");

    if (handleEl && boxEl) {
      const zoneId = boxEl.dataset.zoneId;
      const zone = state.zones.find((z) => z.id === zoneId);
      if (!zone) return;
      pushUndo();
      state.selectedZoneId = zoneId;
      dragOp = {
        mode: "resize",
        handle: handleEl.dataset.handle,
        zoneId,
        startNx: nx,
        startNy: ny,
        origRect: [...zone.rect_norm],
        stageRect,
      };
      els.overlayLayer.setPointerCapture(ev.pointerId);
      renderZonesOverlay();
      renderZonesPanel();
      return;
    }

    if (boxEl) {
      const zoneId = boxEl.dataset.zoneId;
      const zone = state.zones.find((z) => z.id === zoneId);
      if (!zone) return;
      pushUndo();
      state.selectedZoneId = zoneId;
      dragOp = {
        mode: "move",
        zoneId,
        startNx: nx,
        startNy: ny,
        origRect: [...zone.rect_norm],
        stageRect,
      };
      els.overlayLayer.setPointerCapture(ev.pointerId);
      renderZonesOverlay();
      renderZonesPanel();
      return;
    }

    pushUndo();
    const newId = `man_${state.nextZoneSeq++}`;
    const newZone = {
      id: newId,
      page: state.currentPage,
      rect_norm: [nx, ny, nx, ny],
      label: "Zone manuelle",
      match_text: "",
      source: "manual",
    };
    state.zones.push(newZone);
    state.selectedZoneId = newId;
    dragOp = {
      mode: "draw",
      zoneId: newId,
      startNx: nx,
      startNy: ny,
      stageRect,
    };
    els.overlayLayer.setPointerCapture(ev.pointerId);
    renderZonesOverlay();
  });

  els.overlayLayer.addEventListener("pointermove", (ev) => {
    if (!dragOp) return;
    const zone = state.zones.find((z) => z.id === dragOp.zoneId);
    if (!zone) return;

    const r = dragOp.stageRect;
    const nx = clamp01((ev.clientX - r.left) / r.width);
    const ny = clamp01((ev.clientY - r.top) / r.height);

    if (dragOp.mode === "draw") {
      zone.rect_norm = [
        Math.min(dragOp.startNx, nx),
        Math.min(dragOp.startNy, ny),
        Math.max(dragOp.startNx, nx),
        Math.max(dragOp.startNy, ny),
      ];
    } else if (dragOp.mode === "move") {
      const [ox0, oy0, ox1, oy1] = dragOp.origRect;
      const w = ox1 - ox0;
      const h = oy1 - oy0;
      let dx = nx - dragOp.startNx;
      let dy = ny - dragOp.startNy;
      dx = Math.max(-ox0, Math.min(1 - ox1, dx));
      dy = Math.max(-oy0, Math.min(1 - oy1, dy));
      zone.rect_norm = [ox0 + dx, oy0 + dy, ox0 + dx + w, oy0 + dy + h];
    } else if (dragOp.mode === "resize") {
      let [x0, y0, x1, y1] = dragOp.origRect;
      const minSpan = 0.006;
      const hdir = dragOp.handle;
      if (hdir.includes("w")) x0 = Math.min(nx, x1 - minSpan);
      if (hdir.includes("e")) x1 = Math.max(nx, x0 + minSpan);
      if (hdir.includes("n")) y0 = Math.min(ny, y1 - minSpan);
      if (hdir.includes("s")) y1 = Math.max(ny, y0 + minSpan);
      zone.rect_norm = [clamp01(x0), clamp01(y0), clamp01(x1), clamp01(y1)];
    }

    const boxEl = els.overlayLayer.querySelector(`[data-zone-id="${zone.id}"]`);
    if (boxEl) {
      const [bx0, by0, bx1, by1] = zone.rect_norm;
      boxEl.style.left = `${bx0 * 100}%`;
      boxEl.style.top = `${by0 * 100}%`;
      boxEl.style.width = `${(bx1 - bx0) * 100}%`;
      boxEl.style.height = `${(by1 - by0) * 100}%`;
    }
  });

  function finishDrag(ev) {
    if (!dragOp) return;
    if (els.overlayLayer.hasPointerCapture(ev.pointerId)) {
      els.overlayLayer.releasePointerCapture(ev.pointerId);
    }
    const zone = state.zones.find((z) => z.id === dragOp.zoneId);
    if (dragOp.mode === "draw" && zone) {
      const [x0, y0, x1, y1] = zone.rect_norm;
      if (x1 - x0 < 0.008 || y1 - y0 < 0.008) {
        state.zones = state.zones.filter((z) => z.id !== zone.id);
        state.undoStack.pop();
        state.selectedZoneId = null;
      }
    }
    dragOp = null;
    renderThumbRail();
    renderZonesOverlay();
    renderZonesPanel();
  }

  els.overlayLayer.addEventListener("pointerup", finishDrag);
  els.overlayLayer.addEventListener("pointercancel", finishDrag);

  // --- Search & Redact API ---

  async function runSearchZones() {
    if (!state.doc) return;
    const query = els.searchQueryInput.value.trim();
    const patterns = Array.from(document.querySelectorAll(".pat-chk:checked")).map((c) => c.value);
    if (!query && !patterns.length) {
      toast("Saisis un mot ou coche au moins un motif.", "err");
      return;
    }

    els.btnSearchZones.disabled = true;
    els.btnSearchZones.textContent = "Analyse en cours…";
    try {
      const res = await apiJson("/api/redact/search", {
        method: "POST",
        body: JSON.stringify({
          query,
          patterns,
          case_sensitive: els.chkCaseSensitive.checked,
          use_ocr: els.chkUseOcr.checked,
          ocr_lang: els.selectOcrLang.value,
        }),
      });
      if (!res.candidates || !res.candidates.length) {
        toast("Aucune correspondance trouvée.", "err");
        return;
      }
      pushUndo();
      res.candidates.forEach((c) => {
        state.zones.push({
          id: `det_${state.nextZoneSeq++}`,
          page: c.page,
          rect_norm: c.rect_norm,
          label: c.label,
          match_text: c.match_text,
          source: c.source,
        });
      });
      const firstHit = res.candidates[0];
      state.currentPage = firstHit.page;
      state.selectedZoneId = state.zones[state.zones.length - 1].id;
      toast(`${res.candidates.length} zone(s) ajoutée(s). Vérifie-les avant d'appliquer.`);
      renderAll();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      els.btnSearchZones.disabled = false;
      els.btnSearchZones.textContent = "Rechercher et marquer";
    }
  }

  function confirmApplyRedaction() {
    if (!state.zones.length || !state.doc) return;
    const targetedTerms = Array.from(
      new Set(state.zones.map((z) => z.match_text).filter((t) => t && t.length >= 3))
    );
    const useFlatten = els.chkFlatten.checked;
    const flattenMode = useFlatten ? els.selectFlattenScope.value : "none";

    openModal(
      "Confirmer le caviardage destructif",
      (body) => {
        const p1 = document.createElement("p");
        p1.textContent = `Tu vas détruire définitivement ${state.zones.length} zone(s) sur ce document en mémoire.`;
        const p2 = document.createElement("p");
        p2.className = "muted-text";
        p2.textContent = "Le fichier d'origine sur ton PC reste intact. Une preuve zéro résidu va contrôler le résultat.";
        body.appendChild(p1);
        body.appendChild(p2);
      },
      [
        { label: "Annuler", cls: "btn-secondary", onClick: (close) => close() },
        {
          label: "Détruire et vérifier",
          cls: "btn-danger",
          onClick: async (close) => {
            close();
            await executeRedaction(flattenMode, targetedTerms);
          },
        },
      ]
    );
  }

  async function executeRedaction(flattenMode, targetedTerms) {
    try {
      const res = await apiJson("/api/redact/apply", {
        method: "POST",
        body: JSON.stringify({
          zones: state.zones.map((z) => ({
            page: z.page,
            rect_norm: z.rect_norm,
          })),
          fill: els.selectFillColor.value,
          overlay_text: els.inputOverlayText.value.trim(),
          purge_metadata: els.chkPurgeMeta.checked,
          flatten_mode: flattenMode,
          flatten_dpi: 220,
          targeted_terms: targetedTerms,
        }),
      });
      if (res.proof.passed) {
        state.zones = [];
        state.undoStack = [];
        state.selectedZoneId = null;
      }
      syncDocInfo({ ...res, last_proof: res.proof }, false);
      toast(res.proof.summary_fr, res.proof.passed ? "ok" : "err");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  // --- Pages Tab ---

  function renderPagesGrid() {
    clearChildren(els.pagesGrid);
    if (!state.doc) return;

    const selectedCount = state.pagePlan.filter((p) => p.selected).length;
    els.pagesSelectionCount.textContent = `${selectedCount} sélectionnée${selectedCount > 1 ? "s" : ""}`;
    els.btnRotateLeft.disabled = selectedCount === 0;
    els.btnRotateRight.disabled = selectedCount === 0;
    els.btnDeleteSelectedPages.disabled = selectedCount === 0 || selectedCount >= state.pagePlan.length;
    els.btnExtractPages.disabled = selectedCount === 0;
    els.btnApplyPagePlan.disabled = !state.pagePlanDirty;

    state.pagePlan.forEach((item, posIdx) => {
      const card = document.createElement("div");
      card.className = `page-card ${item.selected ? "is-selected" : ""}`;
      card.draggable = true;
      card.dataset.pos = String(posIdx);

      card.addEventListener("click", (ev) => {
        if (ev.ctrlKey || ev.metaKey) {
          item.selected = !item.selected;
        } else {
          const prev = item.selected;
          state.pagePlan.forEach((x) => {
            x.selected = false;
          });
          item.selected = !prev;
        }
        renderPagesGrid();
      });

      card.addEventListener("dragstart", (ev) => {
        ev.dataTransfer.setData("text/plain", String(posIdx));
      });
      card.addEventListener("dragover", (ev) => {
        ev.preventDefault();
        card.classList.add("is-drag-target");
      });
      card.addEventListener("dragleave", () => {
        card.classList.remove("is-drag-target");
      });
      card.addEventListener("drop", (ev) => {
        ev.preventDefault();
        card.classList.remove("is-drag-target");
        const fromIdx = Number(ev.dataTransfer.getData("text/plain"));
        if (
          !Number.isInteger(fromIdx) ||
          fromIdx < 0 ||
          fromIdx >= state.pagePlan.length ||
          fromIdx === posIdx
        ) {
          return;
        }
        const [moved] = state.pagePlan.splice(fromIdx, 1);
        state.pagePlan.splice(posIdx, 0, moved);
        state.pagePlanDirty = true;
        renderPagesGrid();
      });

      const imgWrap = document.createElement("div");
      imgWrap.className = "page-card-img-wrap";
      const img = document.createElement("img");
      img.alt = `Page ${posIdx + 1}`;
      img.src = `/api/doc/page/${item.source_page}/render?dpi=72&v=${state.docRev}`;
      if (item.rotate_delta) {
        img.classList.add(`rot-${item.rotate_delta}`);
      }
      imgWrap.appendChild(img);

      const foot = document.createElement("div");
      foot.className = "page-card-foot";
      const lbl = document.createElement("span");
      lbl.textContent = `Nouv. ${posIdx + 1} (orig. ${item.source_page + 1})`;
      const rotTag = document.createElement("span");
      rotTag.className = "muted-text";
      rotTag.textContent = item.rotate_delta ? `+${item.rotate_delta}°` : "";
      foot.appendChild(lbl);
      foot.appendChild(rotTag);

      card.appendChild(imgWrap);
      card.appendChild(foot);
      els.pagesGrid.appendChild(card);
    });
  }

  function rotateSelected(delta) {
    let changed = false;
    state.pagePlan.forEach((p) => {
      if (p.selected) {
        p.rotate_delta = (p.rotate_delta + delta + 360) % 360;
        changed = true;
      }
    });
    if (changed) {
      state.pagePlanDirty = true;
      renderPagesGrid();
    }
  }

  async function applyPagePlan() {
    try {
      const res = await apiJson("/api/pages/apply", {
        method: "POST",
        body: JSON.stringify({
          ops: state.pagePlan.map((p) => ({
            source_page: p.source_page,
            rotate_delta: p.rotate_delta,
          })),
        }),
      });
      syncDocInfo(res, true);
      toast("Nouvel ordre et rotations appliqués.");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function openExtractModal() {
    const selectedIndices = state.pagePlan
      .filter((p) => p.selected)
      .map((p) => p.source_page);
    if (!selectedIndices.length) return;
    if (state.pagePlanDirty) {
      toast("Applique d'abord l'ordre / rotations avant d'extraire.", "err");
      return;
    }

    openModal(
      `Extraire ${selectedIndices.length} page(s)`,
      (body) => {
        const p = document.createElement("p");
        p.textContent = "Où veux-tu enregistrer les pages sélectionnées ?";
        body.appendChild(p);
      },
      [
        { label: "Annuler", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Ouvrir dans l'éditeur",
          cls: "btn-secondary",
          onClick: async (c) => {
            c();
            try {
              const res = await apiJson("/api/pages/extract", {
                method: "POST",
                body: JSON.stringify({ indices: selectedIndices, save_mode: "load_in_editor" }),
              });
              syncDocInfo(res, true);
              toast("Pages extraites chargées dans l'éditeur.");
            } catch (err) {
              toast(err.message, "err");
            }
          },
        },
        {
          label: "Enregistrer sous…",
          cls: "btn-secondary",
          onClick: async (c) => {
            c();
            await runExtractSave(selectedIndices, "save_as");
          },
        },
        {
          label: "Bureau\\PDF Dreamer",
          cls: "btn-primary",
          onClick: async (c) => {
            c();
            await runExtractSave(selectedIndices, "default_folder");
          },
        },
      ]
    );
  }

  async function runExtractSave(indices, saveMode) {
    try {
      const res = await apiJson("/api/pages/extract", {
        method: "POST",
        body: JSON.stringify({ indices, save_mode: saveMode }),
      });
      if (res.canceled) return;
      toast(`Extrait enregistré : ${res.filename}`);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function openSplitModal() {
    if (!state.doc) return;
    if (state.pagePlanDirty) {
      toast("Applique d'abord tes modifications de pages avant de découper.", "err");
      return;
    }

    let modeSel;
    let rangeInp;
    let outSel;

    openModal(
      "Découper le PDF",
      (body) => {
        const row1 = document.createElement("div");
        row1.className = "field-inline";
        const l1 = document.createElement("label");
        l1.textContent = "Méthode";
        modeSel = document.createElement("select");
        modeSel.className = "select-sm";
        [
          ["every_page", "1 PDF par page"],
          ["ranges", "Par plages (ex. 1-3, 5)"],
        ].forEach(([val, txt]) => {
          const o = document.createElement("option");
          o.value = val;
          o.textContent = txt;
          modeSel.appendChild(o);
        });
        row1.appendChild(l1);
        row1.appendChild(modeSel);

        rangeInp = document.createElement("input");
        rangeInp.type = "text";
        rangeInp.className = "input";
        rangeInp.placeholder = `Plages (1 à ${state.doc.page_count}), ex. 1-2, 3, 4-5`;
        rangeInp.hidden = true;
        modeSel.addEventListener("change", () => {
          rangeInp.hidden = modeSel.value !== "ranges";
        });

        const row2 = document.createElement("div");
        row2.className = "field-inline";
        const l2 = document.createElement("label");
        l2.textContent = "Destination";
        outSel = document.createElement("select");
        outSel.className = "select-sm";
        [
          ["default_folder", "Sous-dossier dans Bureau\\PDF Dreamer"],
          ["zip_download", "Télécharger en archive ZIP"],
        ].forEach(([val, txt]) => {
          const o = document.createElement("option");
          o.value = val;
          o.textContent = txt;
          outSel.appendChild(o);
        });
        row2.appendChild(l2);
        row2.appendChild(outSel);

        body.appendChild(row1);
        body.appendChild(rangeInp);
        body.appendChild(row2);
      },
      [
        { label: "Annuler", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Découper",
          cls: "btn-primary",
          onClick: async (c) => {
            const payload = {
              mode: modeSel.value,
              ranges_spec: rangeInp.value,
              output_mode: outSel.value,
            };
            c();
            try {
              if (payload.output_mode === "zip_download") {
                const resp = await apiJson("/api/pages/split", {
                  method: "POST",
                  body: JSON.stringify(payload),
                });
                const blob = await resp.blob();
                downloadBlob(blob, "decoupe.zip");
                toast("Archive ZIP générée.");
              } else {
                const res = await apiJson("/api/pages/split", {
                  method: "POST",
                  body: JSON.stringify(payload),
                });
                toast(`${res.count} PDF créés dans ${res.folder}`);
              }
            } catch (err) {
              toast(err.message, "err");
            }
          },
        },
      ]
    );
  }

  function openMergeModal() {
    let posSel;
    openModal(
      "Fusionner des PDF",
      (body) => {
        const p = document.createElement("p");
        p.textContent = "Sélectionne un ou plusieurs PDF locaux à assembler.";
        body.appendChild(p);
        if (state.doc) {
          const row = document.createElement("div");
          row.className = "field-inline";
          const lbl = document.createElement("label");
          lbl.textContent = "Position";
          posSel = document.createElement("select");
          posSel.className = "select-sm";
          [
            ["append", "Ajouter après les pages actuelles"],
            ["prepend", "Insérer avant les pages actuelles"],
          ].forEach(([v, t]) => {
            const o = document.createElement("option");
            o.value = v;
            o.textContent = t;
            posSel.appendChild(o);
          });
          row.appendChild(lbl);
          row.appendChild(posSel);
          body.appendChild(row);
        }
      },
      [
        { label: "Annuler", cls: "btn-secondary", onClick: (c) => c() },
        {
          label: "Choisir les PDF…",
          cls: "btn-primary",
          onClick: (c) => {
            state.mergePosition = posSel ? posSel.value : "replace";
            c();
            els.fileMergeInput.click();
          },
        },
      ]
    );
  }

  // --- Annotations & Forms Tab ---

  function setAnnotTool(toolName) {
    state.annotTool = toolName;
    renderAnnotToolUi();
    renderAnnotOverlay();
  }

  function renderAnnotToolUi() {
    const t = state.annotTool;
    els.toolBtnSelect.classList.toggle("is-active", t === "select");
    els.toolBtnHighlight.classList.toggle("is-active", t === "highlight");
    els.toolBtnFreetext.classList.toggle("is-active", t === "freetext");
    els.toolBtnNote.classList.toggle("is-active", t === "note");

    els.optHighlightGroup.hidden = t !== "highlight";
    els.optFreetextGroup.hidden = t !== "freetext";
    els.optNoteGroup.hidden = t !== "note";

    els.annotOverlayLayer.classList.toggle("tool-select", t === "select");
    els.annotOverlayLayer.classList.toggle("tool-draw", t !== "select");
  }

  function renderAnnotThumbRail() {
    const counts = new Map();
    state.annotations.forEach((a) => counts.set(a.page, (counts.get(a.page) || 0) + 1));
    buildThumbRail(els.annotThumbRail, "annotate", counts, (idx) => {
      state.currentPage = idx;
      state.selectedAnnotId = null;
      renderAnnotThumbRail();
      renderAnnotMainPage();
      renderAnnotOverlay();
      renderAnnotPanel();
    });
  }

  function updateAnnotStageSize() {
    if (!state.doc) return;
    const { w, h } = computeStageDimensions(els.annotCanvasScroll);
    els.annotPageStage.style.width = `${w}px`;
    els.annotPageStage.style.height = `${h}px`;
    els.annotZoomLabel.textContent = `${state.zoomPct} %`;
  }

  function renderAnnotMainPage() {
    if (!state.doc) return;
    const total = state.doc.page_count;
    els.annotPageCounter.textContent = `Page ${state.currentPage + 1} / ${total}`;
    els.btnAnnotPrevPage.disabled = state.currentPage <= 0;
    els.btnAnnotNextPage.disabled = state.currentPage >= total - 1;
    updateAnnotStageSize();
    els.annotPageImage.src = `/api/doc/page/${state.currentPage}/render?dpi=150&v=${state.docRev}`;
  }

  function pushAnnotUndo() {
    state.annotUndoStack.push(JSON.parse(JSON.stringify(state.annotations)));
    if (state.annotUndoStack.length > 40) state.annotUndoStack.shift();
  }

  function undoAnnotations() {
    if (!state.annotUndoStack.length) return;
    state.annotations = state.annotUndoStack.pop();
    state.selectedAnnotId = null;
    renderAnnotThumbRail();
    renderAnnotOverlay();
    renderAnnotPanel();
  }

  function deleteAnnotById(annotId) {
    const idx = state.annotations.findIndex((a) => a.id === annotId);
    if (idx < 0) return;
    pushAnnotUndo();
    state.annotations.splice(idx, 1);
    if (state.selectedAnnotId === annotId) state.selectedAnnotId = null;
    renderAnnotThumbRail();
    renderAnnotOverlay();
    renderAnnotPanel();
  }

  function renderAnnotOverlay() {
    clearChildren(els.annotOverlayLayer);
    if (!state.doc) return;

    const pageInfo = state.doc.pages[state.currentPage];
    const stageW = parseFloat(els.annotPageStage.style.width) || 600;
    const scalePtToPx = pageInfo ? stageW / Math.max(pageInfo.width_pt, 1) : 1;

    // 1. Native AcroForm widgets
    const pageFields = state.formFields.filter((f) => f.page === state.currentPage);
    pageFields.forEach((f) => {
      const [nx0, ny0, nx1, ny1] = f.rect_norm;
      const wrap = document.createElement("div");
      wrap.className = "form-widget";
      wrap.style.left = `${nx0 * 100}%`;
      wrap.style.top = `${ny0 * 100}%`;
      wrap.style.width = `${Math.max(0.015, nx1 - nx0) * 100}%`;
      wrap.style.height = `${Math.max(0.015, ny1 - ny0) * 100}%`;
      wrap.addEventListener("pointerdown", (ev) => ev.stopPropagation());

      const key = fieldKey(f);
      const curVal = Object.prototype.hasOwnProperty.call(state.formEdits, key)
        ? state.formEdits[key]
        : f.value;

      let ctrl;
      if (f.field_type === "CheckBox") {
        ctrl = document.createElement("input");
        ctrl.type = "checkbox";
        ctrl.className = "form-widget-chk";
        ctrl.checked = Boolean(curVal);
        ctrl.disabled = Boolean(f.read_only);
        ctrl.title = f.field_name;
        ctrl.addEventListener("change", () => {
          state.formEdits[key] = Boolean(ctrl.checked);
          renderAnnotPanel();
        });
      } else if (f.field_type === "RadioButton") {
        ctrl = document.createElement("input");
        ctrl.type = "radio";
        ctrl.name = `pdfd_radio_${f.field_name}`;
        ctrl.className = "form-widget-chk";
        ctrl.checked = Boolean(curVal);
        ctrl.disabled = Boolean(f.read_only);
        ctrl.title = f.field_name;
        ctrl.addEventListener("change", () => {
          state.formFields.forEach((other) => {
            if (other.field_name === f.field_name && other.field_type === "RadioButton") {
              state.formEdits[fieldKey(other)] = other.xref === f.xref && other.page === f.page;
            }
          });
          renderAnnotPanel();
        });
      } else if ((f.field_type === "ComboBox" || f.field_type === "ListBox") && f.choices && f.choices.length) {
        ctrl = document.createElement("select");
        ctrl.className = "form-widget-input";
        ctrl.disabled = Boolean(f.read_only);
        f.choices.forEach((ch) => {
          const opt = document.createElement("option");
          opt.value = ch.value;
          opt.textContent = ch.label;
          ctrl.appendChild(opt);
        });
        ctrl.value = String(curVal ?? "");
        ctrl.addEventListener("change", () => {
          state.formEdits[key] = ctrl.value;
          renderAnnotPanel();
        });
      } else {
        ctrl = document.createElement("input");
        ctrl.type = "text";
        ctrl.className = "form-widget-input";
        ctrl.value = String(curVal ?? "");
        ctrl.placeholder = f.field_name;
        ctrl.readOnly = Boolean(f.read_only);
        ctrl.addEventListener("input", () => {
          state.formEdits[key] = ctrl.value;
          renderAnnotPanel();
        });
      }

      wrap.appendChild(ctrl);
      els.annotOverlayLayer.appendChild(wrap);
    });

    // 2. Pending user annotations
    const pageAnnots = state.annotations.filter((a) => a.page === state.currentPage);
    els.btnAnnotClearPage.disabled = pageAnnots.length === 0;
    els.btnAnnotUndo.disabled = state.annotUndoStack.length === 0;

    let noteCounter = 1;
    pageAnnots.forEach((a) => {
      const [nx0, ny0, nx1, ny1] = a.rect_norm;
      const isSel = a.id === state.selectedAnnotId;
      let node;

      if (a.kind === "note") {
        node = document.createElement("div");
        node.className = `annot-note-pin ${isSel ? "is-selected" : ""}`;
        node.style.left = `${nx0 * 100}%`;
        node.style.top = `${ny0 * 100}%`;
        node.title = a.text;
        node.textContent = `N${noteCounter++}`;
      } else if (a.kind === "freetext") {
        node = document.createElement("div");
        node.className = `annot-box annot-freetext tcolor-${a.color || "black"} ${isSel ? "is-selected" : ""}`;
        node.style.left = `${nx0 * 100}%`;
        node.style.top = `${ny0 * 100}%`;
        node.style.width = `${Math.max(0.04, nx1 - nx0) * 100}%`;
        node.style.minHeight = `${Math.max(0.024, ny1 - ny0) * 100}%`;
        node.style.fontSize = `${Math.max(8, (a.fontsize || 12) * scalePtToPx)}px`;
        node.textContent = a.text;
      } else {
        node = document.createElement("div");
        node.className = `annot-box annot-highlight color-${a.color || "yellow"} ${isSel ? "is-selected" : ""}`;
        node.style.left = `${nx0 * 100}%`;
        node.style.top = `${ny0 * 100}%`;
        node.style.width = `${Math.max(0.008, nx1 - nx0) * 100}%`;
        node.style.height = `${Math.max(0.008, ny1 - ny0) * 100}%`;
      }

      node.dataset.annotId = a.id;

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "annot-box-del";
      delBtn.textContent = "×";
      delBtn.title = "Retirer";
      delBtn.addEventListener("pointerdown", (ev) => ev.stopPropagation());
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteAnnotById(a.id);
      });
      node.appendChild(delBtn);

      els.annotOverlayLayer.appendChild(node);
    });
  }

  function renderAnnotPanel() {
    const annCount = state.annotations.length;
    const editCount = Object.keys(state.formEdits).length;
    els.annotCountLabel.textContent = String(annCount);
    els.btnClearAllAnnots.disabled = annCount === 0;
    els.btnAnnotUndo.disabled = state.annotUndoStack.length === 0;
    els.btnApplyAnnot.disabled = annCount === 0 && editCount === 0 && !els.chkAnnotFlatten.checked;

    const totalFields = state.formFields.length;
    if (totalFields > 0) {
      els.formFieldsStatus.textContent = `${totalFields} champ(s) natif(s) détecté(s) (${editCount} modifié(s)).`;
    } else {
      els.formFieldsStatus.textContent = "Aucun champ de formulaire natif.";
    }

    clearChildren(els.annotList);
    if (!annCount) {
      const p = document.createElement("p");
      p.className = "muted-text";
      p.textContent = "Aucune annotation en attente.";
      els.annotList.appendChild(p);
      return;
    }

    state.annotations.forEach((a) => {
      const row = document.createElement("div");
      row.className = `zone-row ${a.id === state.selectedAnnotId ? "is-selected" : ""}`;
      row.addEventListener("click", () => {
        state.selectedAnnotId = a.id;
        if (state.currentPage !== a.page) {
          state.currentPage = a.page;
          renderAnnotThumbRail();
          renderAnnotMainPage();
        }
        renderAnnotOverlay();
        renderAnnotPanel();
      });

      const info = document.createElement("div");
      info.className = "zone-row-info";
      const title = document.createElement("span");
      title.className = "zone-row-title";
      const kindLabel =
        a.kind === "highlight" ? "Surlignage" : a.kind === "note" ? "Commentaire" : "Texte libre";
      title.textContent = a.text ? `${kindLabel} : ${a.text}` : kindLabel;
      const sub = document.createElement("span");
      sub.className = "zone-row-sub";
      sub.textContent = `Page ${a.page + 1}`;
      info.appendChild(title);
      info.appendChild(sub);

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "btn btn-sm btn-ghost-danger";
      rmBtn.textContent = "×";
      rmBtn.title = "Retirer";
      rmBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteAnnotById(a.id);
      });

      row.appendChild(info);
      row.appendChild(rmBtn);
      els.annotList.appendChild(row);
    });
  }

  let annotDragOp = null;

  els.annotOverlayLayer.addEventListener("pointerdown", (ev) => {
    if (!state.doc || ev.button !== 0) return;
    if (ev.target.closest(".form-widget")) return;

    const stageRect = els.annotOverlayLayer.getBoundingClientRect();
    if (stageRect.width < 10 || stageRect.height < 10) return;

    const nx = clamp01((ev.clientX - stageRect.left) / stageRect.width);
    const ny = clamp01((ev.clientY - stageRect.top) / stageRect.height);

    const existingEl = ev.target.closest("[data-annot-id]");
    if (existingEl) {
      const aid = existingEl.dataset.annotId;
      const ann = state.annotations.find((a) => a.id === aid);
      if (!ann) return;
      pushAnnotUndo();
      state.selectedAnnotId = aid;
      annotDragOp = {
        mode: "move",
        annotId: aid,
        startNx: nx,
        startNy: ny,
        origRect: [...ann.rect_norm],
        stageRect,
      };
      els.annotOverlayLayer.setPointerCapture(ev.pointerId);
      renderAnnotOverlay();
      renderAnnotPanel();
      return;
    }

    if (state.annotTool === "select") {
      state.selectedAnnotId = null;
      renderAnnotOverlay();
      renderAnnotPanel();
      return;
    }

    if (state.annotTool === "note") {
      const noteText = els.inputNoteText.value.trim();
      if (!noteText) {
        toast("Saisis le commentaire à droite avant de cliquer sur la page.", "err");
        if (typeof els.inputNoteText.focus === "function") els.inputNoteText.focus();
        return;
      }
      pushAnnotUndo();
      const newId = `ann_${state.nextAnnotSeq++}`;
      state.annotations.push({
        id: newId,
        kind: "note",
        page: state.currentPage,
        rect_norm: [nx, ny, clamp01(nx + 0.03), clamp01(ny + 0.03)],
        text: noteText,
      });
      state.selectedAnnotId = newId;
      renderAnnotThumbRail();
      renderAnnotOverlay();
      renderAnnotPanel();
      return;
    }

    if (state.annotTool === "freetext") {
      const txt = els.inputAnnotText.value.trim();
      if (!txt) {
        toast("Saisis le texte libre à droite avant de le poser sur la page.", "err");
        if (typeof els.inputAnnotText.focus === "function") els.inputAnnotText.focus();
        return;
      }
      pushAnnotUndo();
      const newId = `ann_${state.nextAnnotSeq++}`;
      const fontsize = Number(els.selectAnnotFontSize.value) || 12;
      const newAnn = {
        id: newId,
        kind: "freetext",
        page: state.currentPage,
        rect_norm: [nx, ny, nx, ny],
        text: txt,
        fontsize,
        color: els.selectAnnotTextColor.value,
      };
      state.annotations.push(newAnn);
      state.selectedAnnotId = newId;
      annotDragOp = {
        mode: "draw_freetext",
        annotId: newId,
        startNx: nx,
        startNy: ny,
        stageRect,
      };
      els.annotOverlayLayer.setPointerCapture(ev.pointerId);
      renderAnnotOverlay();
      return;
    }

    if (state.annotTool === "highlight") {
      pushAnnotUndo();
      const newId = `ann_${state.nextAnnotSeq++}`;
      state.annotations.push({
        id: newId,
        kind: "highlight",
        page: state.currentPage,
        rect_norm: [nx, ny, nx, ny],
        color: els.selectHighlightColor.value,
      });
      state.selectedAnnotId = newId;
      annotDragOp = {
        mode: "draw_highlight",
        annotId: newId,
        startNx: nx,
        startNy: ny,
        stageRect,
      };
      els.annotOverlayLayer.setPointerCapture(ev.pointerId);
      renderAnnotOverlay();
    }
  });

  els.annotOverlayLayer.addEventListener("pointermove", (ev) => {
    if (!annotDragOp) return;
    const ann = state.annotations.find((a) => a.id === annotDragOp.annotId);
    if (!ann) return;

    const r = annotDragOp.stageRect;
    const nx = clamp01((ev.clientX - r.left) / r.width);
    const ny = clamp01((ev.clientY - r.top) / r.height);

    if (annotDragOp.mode === "move") {
      const [ox0, oy0, ox1, oy1] = annotDragOp.origRect;
      const w = ox1 - ox0;
      const h = oy1 - oy0;
      let dx = nx - annotDragOp.startNx;
      let dy = ny - annotDragOp.startNy;
      dx = Math.max(-ox0, Math.min(1 - ox1, dx));
      dy = Math.max(-oy0, Math.min(1 - oy1, dy));
      ann.rect_norm = [ox0 + dx, oy0 + dy, ox0 + dx + w, oy0 + dy + h];
    } else {
      ann.rect_norm = [
        Math.min(annotDragOp.startNx, nx),
        Math.min(annotDragOp.startNy, ny),
        Math.max(annotDragOp.startNx, nx),
        Math.max(annotDragOp.startNy, ny),
      ];
    }

    const boxEl = els.annotOverlayLayer.querySelector(`[data-annot-id="${ann.id}"]`);
    if (boxEl) {
      const [bx0, by0, bx1, by1] = ann.rect_norm;
      boxEl.style.left = `${bx0 * 100}%`;
      boxEl.style.top = `${by0 * 100}%`;
      if (ann.kind !== "note") {
        boxEl.style.width = `${Math.max(0.008, bx1 - bx0) * 100}%`;
        boxEl.style.height = `${Math.max(0.008, by1 - by0) * 100}%`;
      }
    }
  });

  function finishAnnotDrag(ev) {
    if (!annotDragOp) return;
    if (els.annotOverlayLayer.hasPointerCapture(ev.pointerId)) {
      els.annotOverlayLayer.releasePointerCapture(ev.pointerId);
    }
    const ann = state.annotations.find((a) => a.id === annotDragOp.annotId);
    if (ann && annotDragOp.mode === "draw_highlight") {
      const [x0, y0, x1, y1] = ann.rect_norm;
      if (x1 - x0 < 0.008 || y1 - y0 < 0.008) {
        state.annotations = state.annotations.filter((a) => a.id !== ann.id);
        state.annotUndoStack.pop();
        state.selectedAnnotId = null;
      }
    } else if (ann && annotDragOp.mode === "draw_freetext") {
      const [x0, y0, x1, y1] = ann.rect_norm;
      if (x1 - x0 < 0.03 || y1 - y0 < 0.02) {
        const lineLen = Math.max(...ann.text.split("\n").map((s) => s.length), 2);
        const estW = Math.min(0.6, Math.max(0.06, lineLen * 0.015 + 0.03));
        const estH = Math.min(0.3, Math.max(0.035, ann.text.split("\n").length * 0.032));
        const px0 = clamp01(Math.min(x0, 1 - estW));
        const py0 = clamp01(Math.min(y0, 1 - estH));
        ann.rect_norm = [px0, py0, clamp01(px0 + estW), clamp01(py0 + estH)];
      }
    }
    annotDragOp = null;
    renderAnnotThumbRail();
    renderAnnotOverlay();
    renderAnnotPanel();
  }

  els.annotOverlayLayer.addEventListener("pointerup", finishAnnotDrag);
  els.annotOverlayLayer.addEventListener("pointercancel", finishAnnotDrag);

  async function applyAnnotationsAndForms() {
    if (!state.doc) return;
    const formUpdates = [];
    state.formFields.forEach((f) => {
      const k = fieldKey(f);
      if (Object.prototype.hasOwnProperty.call(state.formEdits, k)) {
        formUpdates.push({
          page: f.page,
          xref: f.xref,
          field_name: f.field_name,
          value: state.formEdits[k],
        });
      }
    });

    const flatten = Boolean(els.chkAnnotFlatten.checked);
    if (!state.annotations.length && !formUpdates.length && !flatten) {
      toast("Ajoute une annotation ou modifie un champ d'abord.", "err");
      return;
    }

    els.btnApplyAnnot.disabled = true;
    els.btnApplyAnnot.textContent = "Application en cours…";
    try {
      const res = await apiJson("/api/annotate/apply", {
        method: "POST",
        body: JSON.stringify({
          annotations: state.annotations.map((a) => ({
            kind: a.kind,
            page: a.page,
            rect_norm: a.rect_norm,
            color: a.color,
            text: a.text,
            fontsize: a.fontsize,
          })),
          form_updates: formUpdates,
          flatten,
        }),
      });
      state.annotations = [];
      state.annotUndoStack = [];
      state.selectedAnnotId = null;
      state.formEdits = {};
      syncDocInfo(res, false);
      const rep = res.report || {};
      const fullyLocked =
        Boolean(rep.flattened) &&
        Number(rep.remaining_annots || 0) === 0 &&
        Number(rep.remaining_widgets || 0) === 0;
      const msg = fullyLocked
        ? `Appliqué et figé (${rep.annotations_added || 0} annot., ${rep.forms_updated || 0} champ(s) verrouillés).`
        : rep.flattened
        ? `Attention : ${rep.remaining_annots || 0} annotation(s) et ${rep.remaining_widgets || 0} champ(s) restent éditables.`
        : `Appliqué (${rep.annotations_added || 0} annotation(s), ${rep.forms_updated || 0} champ(s)).`;
      toast(msg, rep.flattened && !fullyLocked ? "err" : "ok");
    } catch (err) {
      toast(err.message, "err");
    } finally {
      els.btnApplyAnnot.textContent = "Appliquer sur le PDF";
      renderAnnotPanel();
    }
  }

  // --- Tools & Conversions Tab ---

  function renderToolsView() {
    const hasDoc = Boolean(state.doc);
    els.toolsNeedDocBanner.hidden = hasDoc;
    els.btnCompressPdf.disabled = !hasDoc;
    els.btnProtectDefault.disabled = !hasDoc;
    els.btnProtectSaveAs.disabled = !hasDoc;
    els.btnExportImages.disabled = !hasDoc;
    els.btnExportTxtDefault.disabled = !hasDoc;
    els.btnExportTxtSaveAs.disabled = !hasDoc;
    els.btnExportTxtCopy.disabled = !hasDoc;

    if (state.lastCompressStats) {
      const s = state.lastCompressStats;
      els.compressStatsBox.hidden = false;
      els.compressStatsBox.textContent =
        `Avant : ${formatBytes(s.before_bytes)} · Après : ${formatBytes(s.after_bytes)} ` +
        `(−${formatBytes(s.saved_bytes)}, −${s.saved_pct} %, ${s.images_recompressed} image(s) optimisée(s))`;
    } else {
      els.compressStatsBox.hidden = true;
    }

    if (state.libreofficeAvailable === true) {
      els.libreOfficeStatus.textContent = "LibreOffice local : détecté";
    } else if (state.libreofficeAvailable === false) {
      els.libreOfficeStatus.textContent = "LibreOffice local : introuvable";
    }
  }

  async function runCompressPdf() {
    if (!state.doc) return;
    els.btnCompressPdf.disabled = true;
    els.btnCompressPdf.textContent = "Compression…";
    try {
      const res = await apiJson("/api/optimize/compress", {
        method: "POST",
        body: JSON.stringify({ level: els.selectCompressLevel.value }),
      });
      state.lastCompressStats = res.stats || null;
      syncDocInfo(res, false);
      toast(`Compression terminée : ${formatBytes(res.stats.after_bytes)} (−${res.stats.saved_pct} %)`);
    } catch (err) {
      toast(err.message, "err");
    } finally {
      els.btnCompressPdf.disabled = !state.doc;
      els.btnCompressPdf.textContent = "Compresser le PDF";
    }
  }

  async function runProtectPdf(saveMode) {
    if (!state.doc) return;
    const userPw = els.inputProtectUserPw.value;
    const confirmPw = els.inputProtectConfirmPw.value;
    const ownerPw = els.inputProtectOwnerPw.value;
    if (!userPw) {
      toast("Saisis un mot de passe d'ouverture.", "err");
      return;
    }
    if (userPw !== confirmPw) {
      toast("Les deux mots de passe ne correspondent pas.", "err");
      return;
    }

    try {
      const res = await apiJson("/api/optimize/protect", {
        method: "POST",
        body: JSON.stringify({
          user_password: userPw,
          owner_password: ownerPw,
          allow_print: els.chkAllowPrint.checked,
          allow_copy: els.chkAllowCopy.checked,
          save_mode: saveMode,
        }),
      });
      if (res.canceled) return;
      toast(`PDF protégé (AES-256) enregistré : ${res.filename}`);
    } catch (err) {
      toast(err.message, "err");
    } finally {
      clearSensitiveInputs();
    }
  }

  async function runExportImages() {
    if (!state.doc) return;
    const payload = {
      fmt: els.selectExportImgFmt.value,
      dpi: Number(els.selectExportImgDpi.value) || 150,
      ranges_spec: els.inputExportImgRanges.value.trim(),
      output_mode: els.selectExportImgDest.value,
    };
    els.btnExportImages.disabled = true;
    try {
      if (payload.output_mode === "zip_download") {
        const resp = await apiJson("/api/convert/pdf-to-images", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        const blob = await resp.blob();
        downloadBlob(blob, "pages_images.zip");
        toast("Archive ZIP d'images téléchargée.");
      } else {
        const res = await apiJson("/api/convert/pdf-to-images", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        toast(`${res.count} image(s) créée(s) dans ${res.folder}`);
      }
    } catch (err) {
      toast(err.message, "err");
    } finally {
      els.btnExportImages.disabled = !state.doc;
    }
  }

  async function runExportText(outputMode) {
    if (!state.doc) return;
    try {
      const res = await apiJson("/api/convert/pdf-to-text", {
        method: "POST",
        body: JSON.stringify({
          use_ocr: els.chkExportTxtOcr.checked,
          ocr_lang: els.selectExportTxtLang.value,
          output_mode: outputMode,
        }),
      });
      if (res.canceled) return;
      if (outputMode === "copy") {
        els.txtExportPreview.value = res.text || "";
        if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(res.text || "").catch(() => {});
        }
        toast(`Texte extrait (${res.char_count} caractères).`);
      } else {
        toast(`Texte enregistré : ${res.filename}`);
      }
    } catch (err) {
      toast(err.message, "err");
    }
  }

  // --- File Opening, Conversions & Saving ---

  async function uploadSinglePdf(file) {
    if (!file) return;
    if (file.size > 150 * 1024 * 1024) {
      toast("Le PDF dépasse la limite de 150 Mo.", "err");
      return;
    }
    try {
      const buf = await file.arrayBuffer();
      const res = await apiJson("/api/doc/open", {
        method: "POST",
        headers: {
          "Content-Type": "application/pdf",
          "X-PDFD-Filename": encodeURIComponent(file.name || "document.pdf"),
        },
        body: buf,
      });
      syncDocInfo(res, true);
      if (state.activeTab === "tools") {
        state.activeTab = "redact";
        renderAll();
      }
      toast(`Ouvert en mémoire : ${res.filename}`);
    } catch (err) {
      if (err && err.status === 423) {
        openUnlockModal((err.data && err.data.filename) || file.name);
        return;
      }
      toast(err.message, "err");
    }
  }

  async function uploadMergeFiles(fileList) {
    if (!fileList || !fileList.length) return;
    const files = Array.from(fileList);
    try {
      let lastRes = null;
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        if (f.size > 150 * 1024 * 1024) {
          throw new Error("Un des PDF dépasse la limite de 150 Mo.");
        }
        const buf = await f.arrayBuffer();
        const pos = i === 0 ? (state.doc ? state.mergePosition : "replace") : "append";
        lastRes = await apiJson("/api/pages/merge", {
          method: "POST",
          headers: {
            "Content-Type": "application/pdf",
            "X-PDFD-Position": pos,
            "X-PDFD-Filename": encodeURIComponent(f.name || "fusion.pdf"),
          },
          body: buf,
        });
        syncDocInfo(lastRes, true);
      }
      if (lastRes) {
        toast(`Fusion réussie (${lastRes.page_count} pages).`);
      }
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function uploadImagesToPdf(fileList) {
    if (!fileList || !fileList.length) return;
    const files = Array.from(fileList);
    let totalBytes = 0;
    const fd = new FormData();
    for (const f of files) {
      totalBytes += f.size || 0;
      if (totalBytes > 150 * 1024 * 1024) {
        toast("Volume total d'images supérieur à 150 Mo.", "err");
        return;
      }
      fd.append("files", f, f.name || "image.png");
    }
    els.btnConvertImages.disabled = true;
    try {
      const res = await apiJson("/api/convert/images-to-pdf", {
        method: "POST",
        body: fd,
      });
      state.activeTab = res.page_count > 1 ? "pages" : "redact";
      syncDocInfo(res, true);
      toast(`${files.length} image(s) convertie(s) en PDF en mémoire.`);
    } catch (err) {
      toast(err.message, "err");
    } finally {
      els.btnConvertImages.disabled = false;
    }
  }

  async function uploadOfficeToPdf(file) {
    if (!file) return;
    if (file.size > 100 * 1024 * 1024) {
      toast("Le document Office dépasse la limite de 100 Mo.", "err");
      return;
    }
    els.btnConvertOffice.disabled = true;
    els.btnConvertOffice.textContent = "Conversion LibreOffice…";
    try {
      const buf = await file.arrayBuffer();
      const res = await apiJson("/api/convert/office-to-pdf", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-PDFD-Filename": encodeURIComponent(file.name || "document.docx"),
        },
        body: buf,
      });
      state.activeTab = "redact";
      syncDocInfo(res, true);
      toast(`Converti en PDF : ${res.filename}`);
    } catch (err) {
      toast(err.message, "err");
    } finally {
      els.btnConvertOffice.disabled = false;
      els.btnConvertOffice.textContent = "Choisir un fichier Office…";
    }
  }

  function handleDroppedFiles(fileList, allowAppendMerge) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const allPdf = files.every((f) => fileExt(f.name) === ".pdf");
    if (allPdf) {
      if (files.length === 1) {
        uploadSinglePdf(files[0]);
      } else {
        state.mergePosition = allowAppendMerge && state.doc ? "append" : "replace";
        uploadMergeFiles(files);
      }
      return;
    }
    const allImages = files.every((f) => ALLOWED_IMAGE_EXTS.has(fileExt(f.name)));
    if (allImages) {
      uploadImagesToPdf(files);
      return;
    }
    if (files.length === 1 && ALLOWED_OFFICE_EXTS.has(fileExt(files[0].name))) {
      uploadOfficeToPdf(files[0]);
      return;
    }
    toast("Format non pris en charge (PDF, PNG/JPEG/BMP ou Office .docx/.xlsx/.pptx).", "err");
  }

  async function saveDocument(mode) {
    if (!state.doc) return;
    try {
      const res = await apiJson("/api/doc/save", {
        method: "POST",
        body: JSON.stringify({ mode }),
      });
      if (res.canceled) return;
      state.doc.dirty = false;
      renderAll();
      toast(`Enregistré sans écraser : ${res.filename}`);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  // --- Event Wiring ---

  els.tabBtnRedact.addEventListener("click", () => {
    state.activeTab = "redact";
    renderAll();
  });
  els.tabBtnPages.addEventListener("click", () => {
    state.activeTab = "pages";
    renderAll();
  });
  els.tabBtnAnnotate.addEventListener("click", () => {
    state.activeTab = "annotate";
    renderAll();
  });
  els.tabBtnTools.addEventListener("click", () => {
    state.activeTab = "tools";
    renderAll();
  });

  els.btnOpenDoc.addEventListener("click", () => els.fileOpenInput.click());
  els.btnEmptyOpen.addEventListener("click", () => els.fileOpenInput.click());
  els.btnEmptyMerge.addEventListener("click", () => openMergeModal());
  els.btnEmptyTools.addEventListener("click", () => {
    state.activeTab = "tools";
    renderAll();
  });

  els.fileOpenInput.addEventListener("change", () => {
    const f = els.fileOpenInput.files[0];
    els.fileOpenInput.value = "";
    uploadSinglePdf(f);
  });

  els.fileMergeInput.addEventListener("change", () => {
    const files = els.fileMergeInput.files;
    if (files.length) uploadMergeFiles(files);
    els.fileMergeInput.value = "";
  });

  els.fileImagesInput.addEventListener("change", () => {
    const files = els.fileImagesInput.files;
    if (files.length) uploadImagesToPdf(files);
    els.fileImagesInput.value = "";
  });

  els.fileOfficeInput.addEventListener("change", () => {
    const f = els.fileOfficeInput.files[0];
    els.fileOfficeInput.value = "";
    uploadOfficeToPdf(f);
  });

  // Drag & Drop on Empty Stage + Global Window
  ["dragenter", "dragover"].forEach((evt) => {
    els.dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropZone.classList.add("is-dragover");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    els.dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropZone.classList.remove("is-dragover");
    });
  });
  els.dropZone.addEventListener("drop", (e) => {
    handleDroppedFiles(e.dataTransfer && e.dataTransfer.files, false);
  });

  window.addEventListener("dragover", (e) => {
    if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files")) {
      e.preventDefault();
    }
  });
  window.addEventListener("drop", (e) => {
    const files = e.dataTransfer && e.dataTransfer.files;
    if (!files || !files.length) return;
    e.preventDefault();
    if (els.dropZone.contains(e.target)) return;
    handleDroppedFiles(files, true);
  });

  els.btnScrubMeta.addEventListener("click", async () => {
    if (!state.doc) return;
    try {
      const res = await apiJson("/api/redact/scrub-metadata", { method: "POST" });
      syncDocInfo(res, false);
      const r = res.scrub_report;
      toast(
        `Métadonnées purgées (${r.removed_metadata_keys.length} champ(s), ${r.removed_embedded_files} pièce(s) jointe(s)).`
      );
    } catch (err) {
      toast(err.message, "err");
    }
  });

  els.btnSaveDefault.addEventListener("click", () => saveDocument("default_folder"));
  els.btnSaveAs.addEventListener("click", () => saveDocument("save_as"));
  els.btnProofSaveDefault.addEventListener("click", () => saveDocument("default_folder"));
  els.btnProofSaveAs.addEventListener("click", () => saveDocument("save_as"));

  els.btnCloseDoc.addEventListener("click", async () => {
    try {
      await apiJson("/api/doc/close", { method: "POST" });
    } catch (_) {
      // ignore
    }
    resetClientDocState();
    toast("Document fermé et mémoire RAM vidée.");
  });

  els.btnToggleTheme.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    els.btnToggleTheme.textContent = next === "dark" ? "Thème clair" : "Thème sombre";
  });

  // Page Nav & Zoom (Redact & Annotate)
  function stepPage(delta) {
    if (!state.doc) return;
    const nxt = state.currentPage + delta;
    if (nxt < 0 || nxt >= state.doc.page_count) return;
    state.currentPage = nxt;
    state.selectedZoneId = null;
    state.selectedAnnotId = null;
    if (state.activeTab === "annotate") {
      renderAnnotThumbRail();
      renderAnnotMainPage();
      renderAnnotOverlay();
      renderAnnotPanel();
    } else {
      renderThumbRail();
      renderMainPage();
      renderZonesOverlay();
      renderZonesPanel();
    }
  }

  function changeZoom(delta) {
    state.fitWidth = false;
    state.zoomPct = Math.max(40, Math.min(280, state.zoomPct + delta));
    if (state.activeTab === "annotate") {
      updateAnnotStageSize();
      renderAnnotOverlay();
    } else {
      updateStageSize();
    }
  }

  function fitZoom() {
    state.fitWidth = true;
    if (state.activeTab === "annotate") {
      updateAnnotStageSize();
      renderAnnotOverlay();
    } else {
      updateStageSize();
    }
  }

  els.btnPrevPage.addEventListener("click", () => stepPage(-1));
  els.btnNextPage.addEventListener("click", () => stepPage(1));
  els.btnZoomIn.addEventListener("click", () => changeZoom(20));
  els.btnZoomOut.addEventListener("click", () => changeZoom(-20));
  els.btnZoomFit.addEventListener("click", fitZoom);

  els.btnAnnotPrevPage.addEventListener("click", () => stepPage(-1));
  els.btnAnnotNextPage.addEventListener("click", () => stepPage(1));
  els.btnAnnotZoomIn.addEventListener("click", () => changeZoom(20));
  els.btnAnnotZoomOut.addEventListener("click", () => changeZoom(-20));
  els.btnAnnotZoomFit.addEventListener("click", fitZoom);

  // Redaction actions
  els.btnUndoZone.addEventListener("click", undoZones);
  els.btnClearPageZones.addEventListener("click", () => {
    pushUndo();
    state.zones = state.zones.filter((z) => z.page !== state.currentPage);
    state.selectedZoneId = null;
    renderThumbRail();
    renderZonesOverlay();
    renderZonesPanel();
  });
  els.btnClearAllZones.addEventListener("click", () => {
    pushUndo();
    state.zones = [];
    state.selectedZoneId = null;
    renderThumbRail();
    renderZonesOverlay();
    renderZonesPanel();
  });
  els.chkFlatten.addEventListener("change", () => {
    els.flattenScopeRow.hidden = !els.chkFlatten.checked;
  });
  els.btnSearchZones.addEventListener("click", runSearchZones);
  els.searchQueryInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      runSearchZones();
    }
  });
  els.btnApplyRedaction.addEventListener("click", confirmApplyRedaction);

  // Pages toolbar actions
  els.btnSelectAllPages.addEventListener("click", () => {
    state.pagePlan.forEach((p) => {
      p.selected = true;
    });
    renderPagesGrid();
  });
  els.btnDeselectPages.addEventListener("click", () => {
    state.pagePlan.forEach((p) => {
      p.selected = false;
    });
    renderPagesGrid();
  });
  els.btnRotateLeft.addEventListener("click", () => rotateSelected(-90));
  els.btnRotateRight.addEventListener("click", () => rotateSelected(90));
  els.btnDeleteSelectedPages.addEventListener("click", () => {
    const remaining = state.pagePlan.filter((p) => !p.selected);
    if (!remaining.length) {
      toast("Garde au moins une page dans le document.", "err");
      return;
    }
    state.pagePlan = remaining;
    state.pagePlanDirty = true;
    renderPagesGrid();
  });
  els.btnApplyPagePlan.addEventListener("click", applyPagePlan);
  els.btnExtractPages.addEventListener("click", openExtractModal);
  els.btnOpenMergeModal.addEventListener("click", openMergeModal);
  els.btnOpenSplitModal.addEventListener("click", openSplitModal);

  // Annotate actions
  els.toolBtnSelect.addEventListener("click", () => setAnnotTool("select"));
  els.toolBtnHighlight.addEventListener("click", () => setAnnotTool("highlight"));
  els.toolBtnFreetext.addEventListener("click", () => setAnnotTool("freetext"));
  els.toolBtnNote.addEventListener("click", () => setAnnotTool("note"));

  els.btnQuickCheck.addEventListener("click", () => {
    els.inputAnnotText.value = "✓";
    els.selectAnnotFontSize.value = "16";
    setAnnotTool("freetext");
    toast("Clique sur la page pour poser la coche ✓.");
  });
  els.btnQuickCross.addEventListener("click", () => {
    els.inputAnnotText.value = "✗";
    els.selectAnnotFontSize.value = "16";
    setAnnotTool("freetext");
    toast("Clique sur la page pour poser la croix ✗.");
  });

  els.btnAnnotUndo.addEventListener("click", undoAnnotations);
  els.btnAnnotClearPage.addEventListener("click", () => {
    pushAnnotUndo();
    state.annotations = state.annotations.filter((a) => a.page !== state.currentPage);
    state.selectedAnnotId = null;
    renderAnnotThumbRail();
    renderAnnotOverlay();
    renderAnnotPanel();
  });
  els.btnClearAllAnnots.addEventListener("click", () => {
    pushAnnotUndo();
    state.annotations = [];
    state.selectedAnnotId = null;
    renderAnnotThumbRail();
    renderAnnotOverlay();
    renderAnnotPanel();
  });
  els.chkAnnotFlatten.addEventListener("change", renderAnnotPanel);
  els.btnApplyAnnot.addEventListener("click", applyAnnotationsAndForms);

  // Tools & Conversions actions
  els.btnCompressPdf.addEventListener("click", runCompressPdf);
  els.btnProtectDefault.addEventListener("click", () => runProtectPdf("default_folder"));
  els.btnProtectSaveAs.addEventListener("click", () => runProtectPdf("save_as"));
  els.btnExportImages.addEventListener("click", runExportImages);
  els.btnExportTxtDefault.addEventListener("click", () => runExportText("default_folder"));
  els.btnExportTxtSaveAs.addEventListener("click", () => runExportText("save_as"));
  els.btnExportTxtCopy.addEventListener("click", () => runExportText("copy"));
  els.btnConvertImages.addEventListener("click", () => els.fileImagesInput.click());
  els.btnConvertOffice.addEventListener("click", () => els.fileOfficeInput.click());

  // Keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z" && !inInput) {
      if (state.activeTab === "redact" && state.undoStack.length) {
        e.preventDefault();
        undoZones();
      } else if (state.activeTab === "annotate" && state.annotUndoStack.length) {
        e.preventDefault();
        undoAnnotations();
      }
      return;
    }
    if ((e.key === "Delete" || e.key === "Backspace") && !inInput) {
      if (state.activeTab === "redact" && state.selectedZoneId) {
        e.preventDefault();
        deleteZoneById(state.selectedZoneId);
      } else if (state.activeTab === "annotate" && state.selectedAnnotId) {
        e.preventDefault();
        deleteAnnotById(state.selectedAnnotId);
      }
    }
  });

  window.addEventListener("resize", () => {
    if (!state.fitWidth || !state.doc) return;
    if (state.activeTab === "redact") {
      updateStageSize();
    } else if (state.activeTab === "annotate") {
      updateAnnotStageSize();
      renderAnnotOverlay();
    }
  });

  window.addEventListener("beforeunload", (e) => {
    if (state.doc && (state.doc.dirty || state.pagePlanDirty)) {
      e.preventDefault();
      e.returnValue = "";
    }
  });

  window.setInterval(() => {
    fetch("/api/heartbeat", { method: "POST", credentials: "same-origin" }).catch(() => {});
  }, 5000);

  // Initial ping & preloaded document check (including locked 423 PDFs via shortcut drop)
  apiJson("/api/ping")
    .then((ping) => {
      state.libreofficeAvailable = Boolean(ping && ping.libreoffice_available);
      if (state.activeTab === "tools") renderToolsView();
    })
    .catch(() => {});

  apiJson("/api/doc/info")
    .then((info) => syncDocInfo(info, true))
    .catch((err) => {
      renderAll();
      if (err && err.status === 423) {
        openUnlockModal((err.data && err.data.filename) || "document.pdf");
      }
    });
})();
