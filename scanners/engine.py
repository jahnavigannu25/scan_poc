import re
import subprocess
import tempfile
from presidio_analyzer import AnalyzerEngine

from scanners.validators import luhn, verhoeff
from scanners.audit import log

# ======================================================
# INIT
# ======================================================

analyzer = AnalyzerEngine()

GITLEAKS_PATH = r"C:\Users\GannuJahnavi\Downloads\gitleaks_8.30.0_windows_x64\gitleaks.exe"

SCORES = {
    "EMAIL": 80,
    "PHONE": 80,
    "ADDRESS": 75,
    "AADHAAR": 95,
    "PAN": 90,
    "BANK_ACCOUNT": 85,
    "POLICY_NUMBER": 85,
    "CREDIT_CARD": 95,
    "CARD_EXPIRY": 80,
    "CVV": 85,
    "PHI": 90,
    "SQL_DUMP": 90,
    "SECRET": 100,
}

# ======================================================
# HELPERS
# ======================================================

def only_digits(val):
    return re.sub(r"\D", "", val)


def is_real_phone(val):
    digits = only_digits(val)
    return len(digits) == 10


# ======================================================
# ADDRESS (FULL LINE)
# ======================================================

ADDRESS_REGEX = re.compile(
    r"\b\d{1,4}[-/]?\d{0,4}\s+[A-Za-z ]+(?:,\s*[A-Za-z ]+)*(?:\s+\d{6})?\b"
)

ADDRESS_KEYWORDS = {
    "road", "street", "hills", "nagar",
    "colony", "sector", "layout", "apartment"
}

def is_real_address(text):
    return any(k in text.lower() for k in ADDRESS_KEYWORDS)


# ======================================================
# PHI (STRICT, PATIENT-LINKED ONLY)
# ======================================================

MEDICAL_ACTIONS = {
    "diagnosed", "treated", "prescribed",
    "admitted", "discharged", "lab", "test"
}

GUIDELINE_MARKERS = {
    "guidelines", "recommended", "regimen",
    "table shows", "population", "per 1000"
}

def is_guideline_document(text):
    t = text.lower()
    return sum(1 for g in GUIDELINE_MARKERS if g in t) >= 4


def is_real_phi(line, person_names):
    l = line.lower()

    if not (
        " patient " in l
        or any(name in l for name in person_names)
    ):
        return False

    if not any(a in l for a in MEDICAL_ACTIONS):
        return False

    if any(g in l for g in GUIDELINE_MARKERS):
        return False

    return True


# ======================================================
# MAIN SCAN
# ======================================================

def scan(text: str):
    findings = []
    person_names = set()

    if is_guideline_document(text):
        return []

    # ---------- PRESIDIO ----------
    for r in analyzer.analyze(text=text, language="en"):
        val = text[r.start:r.end].strip()

        if r.entity_type == "PERSON":
            person_names.add(val.lower())

        elif r.entity_type == "EMAIL_ADDRESS":
            findings.append({
                "type": "EMAIL",
                "category": "PII",
                "value": val,
                "score": SCORES["EMAIL"],
            })

        elif r.entity_type == "PHONE_NUMBER":
            if is_real_phone(val):
                findings.append({
                    "type": "PHONE",
                    "category": "PII",
                    "value": val,
                    "score": SCORES["PHONE"],
                })

    # ---------- ADDRESS ----------
    for m in ADDRESS_REGEX.finditer(text):
        if is_real_address(m.group()):
            findings.append({
                "type": "ADDRESS",
                "category": "PII",
                "value": m.group(),
                "score": SCORES["ADDRESS"],
            })

    # ---------- AADHAAR (HIGH PRIORITY) ----------
    for m in re.finditer(r"\b\d{12}\b", text):
        if verhoeff(m.group()):
            findings.append({
                "type": "AADHAAR",
                "category": "PII",
                "value": m.group(),
                "score": SCORES["AADHAAR"],
            })

    # ---------- BANK ACCOUNT (EXCLUDE AADHAAR) ----------
    for m in re.finditer(r"\b\d{11,18}\b", text):
        num = m.group()
        if not verhoeff(num):
            findings.append({
                "type": "BANK_ACCOUNT",
                "category": "FINANCIAL",
                "value": num,
                "score": SCORES["BANK_ACCOUNT"],
            })

    # ---------- CREDIT CARD ----------
    for m in re.finditer(r"(?:\d[ -]?){13,19}", text):
        num = only_digits(m.group())
        if 13 <= len(num) <= 19 and luhn(num):
            findings.append({
                "type": "CREDIT_CARD",
                "category": "PCI",
                "value": m.group(),
                "score": SCORES["CREDIT_CARD"],
            })

    # ---------- EXPIRY ----------
    for m in re.finditer(r"\b(0[1-9]|1[0-2])\/\d{2}\b", text):
        findings.append({
            "type": "CARD_EXPIRY",
            "category": "PCI",
            "value": m.group(),
            "score": SCORES["CARD_EXPIRY"],
        })

    # ---------- CVV ----------
    for m in re.finditer(r"\bCVV[: ]?\d{3}\b", text, re.I):
        findings.append({
            "type": "CVV",
            "category": "PCI",
            "value": m.group(),
            "score": SCORES["CVV"],
        })

    # ---------- PAN ----------
    for m in re.finditer(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", text):
        findings.append({
            "type": "PAN",
            "category": "PII",
            "value": m.group(),
            "score": SCORES["PAN"],
        })

    # ---------- POLICY / CLAIM (FIXED) ----------
    for m in re.finditer(
        r"\b(?:POLICY|CLAIM)\s*(?:NUMBER)?\s*[:\-]?\s*([A-Z0-9\-]{6,})",
        text,
        re.I,
    ):
        findings.append({
            "type": "POLICY_NUMBER",
            "category": "FINANCIAL",
            "value": m.group(1),
            "score": SCORES["POLICY_NUMBER"],
        })

    # ---------- PHI ----------
    for line in text.splitlines():
        if is_real_phi(line, person_names):
            findings.append({
                "type": "PHI",
                "category": "PHI",
                "value": line.strip(),
                "score": SCORES["PHI"],
            })

    # ---------- SQL DUMP ----------
    if re.search(r"\bCREATE TABLE\b|\bINSERT INTO\b", text, re.I):
        findings.append({
            "type": "SQL_DUMP",
            "category": "CODE",
            "value": "SQL dump / database content detected",
            "score": SCORES["SQL_DUMP"],
        })

    # ---------- SECRETS ----------
    with tempfile.NamedTemporaryFile(delete=False, mode="w", encoding="utf-8") as f:
        f.write(text)
        tmp = f.name

    try:
        res = subprocess.run(
            [GITLEAKS_PATH, "detect", "--source", tmp],
            capture_output=True,
            text=True,
        )
        if res.stdout:
            findings.append({
                "type": "SECRET",
                "category": "CREDENTIAL",
                "value": "Hardcoded secret detected",
                "score": SCORES["SECRET"],
            })
    except Exception:
        pass

    # ---------- DEDUP ----------
    unique = {}
    for f in findings:
        unique[(f["type"], f["value"])] = f

    final = list(unique.values())
    log(final)
    return final
