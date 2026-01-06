import fitz
import tempfile
import os
from utils.masker import mask_value

def mask_pdf(pdf_path: str, findings: list):
    """
    Windows-safe PDF masking.
    Fixes PyMuPDF Permission denied issue.
    """

    doc = fitz.open(pdf_path)

    for page in doc:
        for f in findings:
            if f.get("mask") is False:
                continue

            value = f.get("value")
            if not value or value == "__FULL_FILE__":
                continue

            areas = page.search_for(value)
            for rect in areas:
                page.add_redact_annot(
                    rect,
                    mask_value(value),
                    fill=(0, 0, 0)
                )

        page.apply_redactions()

    # ✅ Create a path, NOT an open file
    fd, out_path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)  # 🔑 release Windows file lock

    doc.save(out_path)
    doc.close()

    return out_path
