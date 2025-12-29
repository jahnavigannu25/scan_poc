from flask import Flask, request, render_template, send_file
import os

from utils.extract_text import extract_text
from scanners.engine import scan
from risk_engine import calculate_risk
from utils.highlighter import highlight_text
from utils.masker import mask_text
from utils.pdf_redactor import mask_pdf

app = Flask(__name__)
UPLOADS = "uploads"
os.makedirs(UPLOADS, exist_ok=True)

LAST_FILE = LAST_TEXT = LAST_FINDINGS = LAST_RISK = None

@app.route("/", methods=["GET","POST"])
def upload():
    global LAST_FILE, LAST_TEXT, LAST_FINDINGS, LAST_RISK

    if request.method == "POST":
        file = request.files["file"]
        path = os.path.join(UPLOADS, file.filename)
        file.save(path)

        text = extract_text(path)
        findings = scan(text)
        risk = calculate_risk(findings)

        LAST_FILE, LAST_TEXT, LAST_FINDINGS, LAST_RISK = path, text, findings, risk

        return render_template("warning.html", findings=findings, risk=risk) \
            if findings else render_template("result.html")

    return render_template("upload.html")

@app.route("/preview")
def preview():
    return render_template("preview.html",
        text=highlight_text(LAST_TEXT, LAST_FINDINGS))

@app.route("/download_masked")
def download():
    if LAST_FILE.lower().endswith(".pdf"):
        return send_file(mask_pdf(LAST_FILE, LAST_FINDINGS), as_attachment=True)
    return mask_text(LAST_TEXT, LAST_FINDINGS)

if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)
