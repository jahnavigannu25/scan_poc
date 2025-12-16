import re
from scanners.detectors import RegexDetector, KeywordDetector

def luhn_check(num):
    digits = re.sub(r"\D", "", num)
    total = 0
    for i, d in enumerate(digits[::-1]):
        n = int(d)
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


RULES = [

    # -------- PII --------
    RegexDetector("email", "PII", r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    RegexDetector("phone", "PII", r"\b[6-9]\d{9}\b"),

    # -------- PERSONAL IDs --------
    RegexDetector("aadhaar", "PII", r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
    RegexDetector("pan", "PII", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    RegexDetector("ssn", "PII", r"\b\d{3}-\d{2}-\d{4}\b"),

    # -------- PCI --------
    RegexDetector("credit_card", "PCI", r"\b(?:\d[ -]?){13,16}\b", luhn_check),
    RegexDetector("cvv", "PCI", r"\bCVV\s*[:=]?\s*\d{3,4}\b"),
    RegexDetector("expiry", "PCI", r"\b(0[1-9]|1[0-2])\/\d{2}\b"),

    # -------- FINANCIAL --------
    RegexDetector("bank_account", "FINANCE", r"\b\d{9,18}\b"),
    RegexDetector("policy_number", "FINANCE", r"\bPOLICY\s*[:=]?\s*[A-Z0-9\-]{6,}\b"),

    # -------- PHI (HIPAA) --------
    KeywordDetector("medical_info", "PHI", [
        "diagnosis", "treatment", "prescription",
        "lab result", "blood report", "x-ray",
        "mri", "patient", "doctor", "hospital"
    ]),

    # -------- FERPA --------
    KeywordDetector("student_identifier", "FERPA", [
        "student id", "roll number", "admission number",
        "university", "college"
    ]),

    # -------- SOURCE CODE / IP --------
    RegexDetector("api_key", "IP", r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,80})"),
    RegexDetector("password", "IP", r"(password\s*[:=]\s*\S+)"),
    RegexDetector("sql_dump", "IP", r"\b(CREATE TABLE|INSERT INTO|SELECT .* FROM)\b"),
    RegexDetector("code_snippet", "IP", r"\b(def |class |function |public static |console\.log)\b"),
]
