import fitz  # PyMuPDF

def create_masked_pdf(original_path, masked_map):
    """
    masked_map = {
        "original_value": "masked_value"
    }
    """
    doc = fitz.open(original_path)

    for page in doc:
        for original, masked in masked_map.items():
            if not original.strip():
                continue

            rects = page.search_for(original)
            for r in rects:
                # redact original text
                page.add_redact_annot(r, fill=(1, 1, 1))
                page.apply_redactions()

                # insert masked text at same position
                page.insert_text(
                    (r.x0, r.y1 - 2),
                    masked,
                    fontsize=10,
                    color=(0, 0, 0)
                )

    out = original_path.replace(".pdf", "_masked.pdf")
    doc.save(out)
    doc.close()
    return out
