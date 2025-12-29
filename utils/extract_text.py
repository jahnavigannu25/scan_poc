import os
import fitz
import docx2txt
import openpyxl
from utils.ocr_utils import ocr_image

def extract_text(path):
    ext = os.path.splitext(path)[1].lower()

    if ext == ".pdf":
        doc = fitz.open(path)
        return "\n".join(p.get_text() for p in doc)

    if ext == ".docx":
        return docx2txt.process(path)

    if ext in [".png", ".jpg", ".jpeg"]:
        return ocr_image(path)

    if ext == ".xlsx":
        wb = openpyxl.load_workbook(path)
        return "\n".join(
            str(c.value)
            for s in wb
            for r in s.iter_rows()
            for c in r if c.value
        )

    return ""
