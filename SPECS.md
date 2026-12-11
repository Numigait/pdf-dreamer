# PDF Dreamer — Architecture et spécifications

Application PDF locale Windows, hors ligne pour les opérations PDF/image, isolant le parsing PyMuPDF dans une sandbox noyau Windows AppContainer.

## 1. Lancement et intégration Windows
- **Lanceur natif** : `PDFDreamer.exe` (compilable depuis `launcher_src/PDFDreamer.cs` via `.NET 4 csc.exe`) valide localement tout `.pdf` passé en argument et rejette chemins réseau UNC, URI (`file:`, `http://`), flux alternatifs NTFS (`:`), caractères de contrôle et jonctions/symlinks.
- **Dossier de sortie par défaut** : `%USERPROFILE%\Desktop\PDF Dreamer\`
- **Interface locale** : serveur HTTP local 100 % stdlib Python (`pythonw.exe -S -B lancer_pdf_dreamer.pyw`) sur `127.0.0.1:<port_libre>`, sans `fitz` ni `PIL` dans le processus parent (`app.py`), avec jeton aléatoire par session (`HttpOnly; SameSite=Strict`), affiché dans une fenêtre dédiée Edge/Chrome (`--app=...`, profil `.browser_shell` nettoyé à l'ouverture et à la fermeture).
- **Association Windows réversible (`HKCU` uniquement)** : `inscrire_windows.py` et `desinscrire_windows.py` gèrent l'apparition dans « Ouvrir avec » et « Applications par défaut » sans modifier `UserChoice` ni `HKLM`.

## 2. Sécurité, sandbox AppContainer et zéro trace
- **Sandbox noyau AppContainer** : tout parsing PDF/image PyMuPDF (`fitz`) s'exécute dans `sandbox_worker.py` sous le profil Windows `PDFDreamer.ParserSandbox` (0 capacité réseau, accès disque en lecture seule limité à l'environnement Python et aux modules workers autorisés, environnement minimal sans variables utilisateur, Job Object `1 GiB` / `1` processus / `UILIMIT_ALL`). Les noms de fichiers renvoyés par le worker sont re-sanitisés et confinés côté parent avant toute écriture disque ou ZIP. Échec fermé HTTP `503`/`504` sans repli hors sandbox.
- **Zéro serveur distant dans l'interface** : aucun appel réseau sortant, aucun CDN, aucune police ou script externe (`CSP` stricte `default-src 'self'`).
- **Limites documentées hors AppContainer** : la conversion optionnelle Office → PDF appelle LibreOffice local (`soffice --headless`) côté hôte avec fichiers temporaires dans `%TEMP%` purgés en bloc `finally` (ne pas ouvrir de documents Office non fiables contenant liens externes ou macros) ; l'OCR optionnel appelle PowerShell/WinRT en mémoire côté hôte (plafonné à `200` pages, zéro image écrite sur disque).
- **Confidentialité locale** : aucun historique conservé, en-têtes `Cache-Control: no-store`, profil `.browser_shell` purgé au démarrage et à la fermeture.
- **Original protégé** : PDF Dreamer n'écrase jamais le fichier source ni un fichier existant. Enregistrement dans un nouveau fichier suffixé/incrémenté ou via dialogue Windows « Enregistrer sous… ».

## 3. Fonctionnalités PDF
1. **Caviardage destructif** :
   - Tracé libre de rectangles, déplacement, redimensionnement (8 poignées), `Ctrl+Z`, remplissage Noir/Blanc et libellé optionnel.
   - Recherche texte + motifs sensibles (`IBAN` mod 97, `E-mail`, `Téléphone FR`, `NIR`, `SIRET` Luhn, `Carte` Luhn) et OCR local Windows WinRT (`fr-FR`, `en-US`, `de-DE`).
   - Mode blindé (aplatissement image RGB jusqu'à 220 DPI, plafonné à 40 Mpixels par page).
   - Purge métadonnées, XMP, signets, JavaScript, pièces jointes, liens/widgets sous zone et contrôle zéro résidu après application.
2. **Gestion de pages** : vignettes, réorganisation, rotation `-90° / +90°`, suppression, extraction, découpe (plages ou 1 PDF par page en dossier/ZIP) et fusion multi-PDF.
3. **Annotations et formulaires** : surlignage, commentaires, texte libre, édition directe des champs AcroForm et aplatissement définitif vérifié (`doc.bake`).
4. **Compression et sécurité** : niveaux sans perte, équilibré (`150 DPI` / JPEG `75`), léger (`110 DPI` / JPEG `55`) ; chiffrement AES-256 et déverrouillage en mémoire (`HTTP 423`).
5. **Conversions locales** : PDF vers PNG/JPEG (dossier ou ZIP), PDF vers `.txt` UTF-8 (OCR optionnel), images (`PNG/JPEG/BMP/GIF/TIFF`) vers PDF via MuPDF pur, et Office (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`) vers PDF via LibreOffice local headless.
