import pytesseract
from pdf2image import convert_from_path
from pdfminer.high_level import extract_text
from PIL import Image
import docx2txt
import os

def extract_text_from_pdf(path):
    try:
        txt = extract_text(path)
        if txt.strip():
            return txt
    except:
        pass

    ocr = ""
    for p in convert_from_path(path):
        ocr += pytesseract.image_to_string(p)
    return ocr


def extract_text_generic(path):
    ext = os.path.splitext(path)[1].lower()

    if ext == ".pdf":
        return extract_text_from_pdf(path)
    if ext in [".png", ".jpg", ".jpeg"]:
        return pytesseract.image_to_string(Image.open(path))
    if ext == ".docx":
        return docx2txt.process(path)

    return ""
