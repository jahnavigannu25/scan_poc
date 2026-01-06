from flask import Flask, request, render_template, send_file
import os
from collections import defaultdict

from utils.extract_text import extract_text
from scanners.engine import scan
from utils.highlighter import highlight_text
from utils.masker import mask_text
from utils.pdf_redactor import mask_pdf
from risk_engine import calculate_risk

app = Flask(__name__)

UPLOADS = "uploads"
os.makedirs(UPLOADS, exist_ok=True)

# ----------------------------
# In-memory session storage
# ----------------------------
LAST_FILE = None
LAST_TEXT = None
LAST_FINDINGS = None
LAST_RISK = None


# ============================
# Upload & Scan
# ============================
@app.route("/", methods=["GET", "POST"])
def upload():
    global LAST_FILE, LAST_TEXT, LAST_FINDINGS, LAST_RISK

    if request.method == "POST":
        file = request.files.get("file")
        if not file or file.filename == "":
            return render_template("upload.html", error="No file selected")

        path = os.path.join(UPLOADS, file.filename)
        file.save(path)

        # 1️⃣ Extract text (PDF / DOC / TXT / CODE)
        text = extract_text(path)

        # 2️⃣ Scan
        findings = scan(text)

        # 3️⃣ Risk calculation
        risk = calculate_risk(findings)

        # 4️⃣ Group results for UI
        grouped = defaultdict(lambda: {"count": 0, "severity": "MEDIUM"})
        for f in findings:
            t = f["type"]
            grouped[t]["count"] += 1
            grouped[t]["severity"] = f["severity"]

        # Store state
        LAST_FILE = path
        LAST_TEXT = text
        LAST_FINDINGS = findings
        LAST_RISK = risk

        if findings:
            return render_template(
                "warning.html",
                findings=grouped,
                risk=risk
            )

        return render_template("result.html")

    return render_template("upload.html")


# ============================
# Preview (TEXT ONLY)
# ============================
@app.route("/preview")
def preview():
    if not LAST_TEXT or not LAST_FINDINGS:
        return render_template(
            "preview.html",
            text="Preview not available."
        )

    preview_text = highlight_text(LAST_TEXT, LAST_FINDINGS)

    return render_template(
        "preview.html",
        text=preview_text
    )


# ============================
# Download Masked File
# ============================
@app.route("/download_masked")
def download_masked():
    if not LAST_FILE or not LAST_FINDINGS:
        return "No file to download", 400

    # PDF → redact & download
    if LAST_FILE.lower().endswith(".pdf"):
        masked_pdf = mask_pdf(LAST_FILE, LAST_FINDINGS)
        return send_file(
            masked_pdf,
            as_attachment=True,
            download_name="masked.pdf"
        )

    # Non-PDF → return masked text
    masked_text = mask_text(LAST_TEXT, LAST_FINDINGS)
    return masked_text, 200, {"Content-Type": "text/plain; charset=utf-8"}


# ============================
# Run
# ============================
if __name__ == "__main__":
    print("🚀 Flask running at http://127.0.0.1:5000")
    app.run(debug=True, use_reloader=False)
