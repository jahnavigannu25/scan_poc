import re
from presidio_analyzer import AnalyzerEngine
from scanners.validators import valid_aadhaar, valid_luhn
from config import *

analyzer = AnalyzerEngine()

def scan_pii_phi(text: str):
    findings = []
    results = analyzer.analyze(text=text, language="en")

    detected_names = set()

    # ---------------- NLP ENTITIES ----------------
    for r in results:
        value = text[r.start:r.end]

        if r.entity_type == "PERSON":
            detected_names.add(value)
            findings.append({
                "type": "NAME",
                "value": value,
                "severity": "HIGH",
                "category": "PII"
            })

        elif r.entity_type == "EMAIL_ADDRESS":
            findings.append({
                "type": "EMAIL",
                "value": value,
                "severity": "HIGH",
                "category": "PII"
            })

        elif r.entity_type == "PHONE_NUMBER":
            if re.fullmatch(COUNTRY_PHONE_REGEX, value):
                findings.append({
                    "type": "PHONE",
                    "value": value,
                    "severity": "HIGH",
                    "category": "PII"
                })

    # ---------------- STUDENT ID ----------------
    for m in re.finditer(STUDENT_ID_REGEX, text):
        findings.append({
            "type": "STUDENT_ID",
            "value": m.group(),
            "severity": "HIGH",
            "category": "PII"
        })

    # ---------------- AADHAAR (STRICT) ----------------
    for m in re.finditer(AADHAAR_RAW_REGEX, text):
        raw = m.group()
        normalized = raw.replace(" ", "")
        if valid_aadhaar(normalized):
            findings.append({
                "type": "AADHAAR",
                "value": raw,
                "severity": "CRITICAL",
                "category": "PII"
            })

    # ---------------- PAN ----------------
    for m in re.finditer(PAN_REGEX, text):
        findings.append({
            "type": "PAN",
            "value": m.group(),
            "severity": "HIGH",
            "category": "PII"
        })

    # ---------------- CREDIT CARD ----------------
    for m in re.finditer(CREDIT_CARD_REGEX, text):
        if valid_luhn(m.group()):
            findings.append({
                "type": "CREDIT_CARD",
                "value": m.group(),
                "severity": "CRITICAL",
                "category": "PCI"
            })

    # ---------------- CVV (STRICT CONTEXT) ----------------
    for m in re.finditer(r"\bCVV\s*[:\-]?\s*(\d{3,4})\b", text, re.I):
        findings.append({
            "type": "CVV",
            "value": m.group(0),  # "CVV: 123"
            "severity": "CRITICAL",
            "category": "PCI"
        })

    # ---------------- CARD EXPIRY ----------------
    for m in re.finditer(r"\b(0[1-9]|1[0-2])\/\d{2}\b", text):
        findings.append({
            "type": "CARD_EXPIRY",
            "value": m.group(),
            "severity": "HIGH",
            "category": "PCI"
        })

    # ---------------- BANK ACCOUNT (CONTEXT) ----------------
    for m in re.finditer(BANK_ACCOUNT_REGEX, text):
        window = text[max(0, m.start() - 40): m.end() + 40].lower()
        if any(k in window for k in BANK_CONTEXT):
            findings.append({
                "type": "BANK_ACCOUNT",
                "value": m.group(),
                "severity": "HIGH",
                "category": "FINANCIAL"
            })

    # ---------------- PHI (TOKEN LEVEL) ----------------
    for r in results:
        if r.entity_type in ["MEDICAL_CONDITION", "DIAGNOSIS", "TREATMENT"]:
            value = text[r.start:r.end]
            window = text[max(0, r.start - 60): r.end + 60].lower()
            if any(name.lower() in window for name in detected_names):
                findings.append({
                    "type": "PHI",
                    "value": value,
                    "severity": "CRITICAL",
                    "category": "PHI"
                })

    return findings
