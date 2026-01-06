from scanners.recognizers import scan_pii_phi
from scanners.secrets import scan_secrets
from scanners.context_detector import detect_source_code

def dedupe(findings):
    seen = set()
    out = []
    for f in findings:
        key = (f["type"], f.get("value"))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out

def scan(text: str):
    findings = []
    findings.extend(scan_pii_phi(text))
    findings.extend(scan_secrets(text))
    findings.extend(detect_source_code(text))
    return dedupe(findings)
