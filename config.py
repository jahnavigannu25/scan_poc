# ===============================
# Global Configuration (STRICT)
# ===============================

STRICT_VALIDATION = True
CODE_DENSITY_THRESHOLD = 0.4

# -------------------------------
# PII
# -------------------------------
COUNTRY_PHONE_REGEX = r"\b[6-9]\d{9}\b"
EMAIL_REGEX = r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
PAN_REGEX = r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"

# Aadhaar (raw may contain spaces)
AADHAAR_RAW_REGEX = r"\b\d{4}\s?\d{4}\s?\d{4}\b"

# Student ID
STUDENT_ID_REGEX = r"\bSTU[0-9A-Z]{6,}\b"

# -------------------------------
# Financial / PCI
# -------------------------------
CREDIT_CARD_REGEX = r"\b(?:\d[ -]?){13,19}\b"
BANK_ACCOUNT_REGEX = r"\b\d{9,18}\b"
BANK_CONTEXT = ["account", "bank", "a/c", "acct"]

# -------------------------------
# Secrets
# -------------------------------
AWS_ACCESS_KEY_REGEX = r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"
AWS_SECRET_KEY_REGEX = r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"
JWT_REGEX = r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
