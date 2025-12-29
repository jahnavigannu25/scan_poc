import fitz

def mask_pdf(path, findings):
    doc = fitz.open(path)

    for page in doc:
        for f in findings:
            for r in page.search_for(f["value"]):
                page.add_redact_annot(r, fill=(1,1,1))
        page.apply_redactions()

    out = path.replace(".pdf", "_masked.pdf")
    doc.save(out)
    doc.close()
    return out
