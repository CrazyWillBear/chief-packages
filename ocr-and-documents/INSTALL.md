# Installing ocr-and-documents

Works on any platform. Gives chief text extraction from PDFs, DOCX, and
EPUBs (~25MB of wheels — light). Real OCR for scanned documents is **not**
part of this install; the skill covers when and how to offer it.

## Steps

1. Run `bash data/packages/ocr-and-documents/install.sh` with the `shell`
   tool (it needs the network). It copies the skill verbatim to
   `skills/ocr-and-documents/`, builds the package's Python environment
   (`pymupdf`, `pymupdf4llm`, `python-docx`) in `packages/ocr-and-documents/`
   (`chief.pkg.env sync`), and records the install in the registry
   (`chief.registry_apply`). No config keys.
2. No restart: the skill is live within about five seconds.
3. Verify: extract text from any PDF on disk (or generate one:
   `uv run --project packages/ocr-and-documents python -c "import pymupdf; d=pymupdf.open(); p=d.new_page();
   p.insert_text((72,72),'hello'); d.save('/tmp/t.pdf')"` then extract it and
   confirm "hello" comes back).
4. Read the installed skill once — especially the scanned-PDF rule (offer
   OCR, never silently install it).
