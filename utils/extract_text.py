import os
import fitz  # PyMuPDF

def extract_text(path: str) -> str:
    """
    Always returns extracted TEXT (string), never raw PDF bytes
    """
    ext = os.path.splitext(path)[1].lower()

    if ext == ".pdf":
        text = []
        doc = fitz.open(path)
        for page in doc:
            text.append(page.get_text())
        doc.close()
        return "\n".join(text)

    # fallback for text/code files
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()
