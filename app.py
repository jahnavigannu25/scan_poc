from flask import Flask, render_template, request, send_file
from scanners.pii_scanner import scan_sensitive, mask_sensitive, highlight_masked_ui
from utils.extract_text import extract_text_generic
from utils.risk_engine import calculate_risk_score
from utils.pdf_highlighter import create_masked_pdf
import os

app = Flask(__name__)
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

LAST_FILE = None


@app.route("/", methods=["GET", "POST"])
def upload():
    global LAST_FILE

    if request.method == "POST":
        file = request.files["file"]
        path = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(path)
        LAST_FILE = path

        text = extract_text_generic(path)
        findings = scan_sensitive(text)

        if findings:
            return render_template(
                "warning.html",
                findings=findings,
                original=text
            )

        return render_template("result.html", text=text, masked=False)

    return render_template("upload.html")


@app.route("/mask", methods=["POST"])
def mask():
    original = request.form.get("original", "")
    masked_text, masked_items, masked_map = mask_sensitive(original)

    highlighted = highlight_masked_ui(masked_text, masked_items)
    risk, confidence = calculate_risk_score(masked_items)

    app.config["MASKED_MAP"] = masked_map

    return render_template(
        "result.html",
        text=highlighted,
        masked=True,
        risk=risk,
        confidence=confidence
    )


@app.route("/download_masked_pdf")
def download_masked_pdf():
    masked_map = app.config.get("MASKED_MAP", {})
    if not masked_map:
        return "No masked data found", 400

    pdf = create_masked_pdf(LAST_FILE, masked_map)
    return send_file(pdf, as_attachment=True)


if __name__ == "__main__":
    app.run(debug=True)
