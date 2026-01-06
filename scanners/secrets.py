import re
from config import *

def scan_secrets(text: str):
    findings = []

    for m in re.finditer(AWS_ACCESS_KEY_REGEX, text):
        findings.append({"type": "AWS_ACCESS_KEY", "value": m.group(), "severity": "CRITICAL", "category": "CREDENTIAL"})

    for m in re.finditer(AWS_SECRET_KEY_REGEX, text):
        findings.append({"type": "AWS_SECRET_KEY", "value": m.group(), "severity": "CRITICAL", "category": "CREDENTIAL"})

    for m in re.finditer(JWT_REGEX, text):
        findings.append({"type": "JWT", "value": m.group(), "severity": "CRITICAL", "category": "CREDENTIAL"})

    return findings
