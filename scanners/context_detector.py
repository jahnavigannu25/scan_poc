import re
from config import CODE_DENSITY_THRESHOLD

# Generic language-agnostic indicators
CODE_SYMBOLS = re.compile(r"[{}();=<>]")
CODE_KEYWORDS = re.compile(
    r"\b(def|class|import|function|return|SELECT|INSERT|CREATE|UPDATE|DELETE)\b",
    re.IGNORECASE
)

def detect_source_code(text: str):
    findings = []
    lines = text.splitlines()
    code_lines = 0

    for line in lines:
        if CODE_SYMBOLS.search(line) or CODE_KEYWORDS.search(line):
            code_lines += 1
            findings.append({
                "type": "SOURCE_CODE",
                "value": line.strip(),
                "severity": "CRITICAL",
                "category": "IP",
                "mask": False
            })

    # Full file fallback
    if lines and (code_lines / len(lines)) >= CODE_DENSITY_THRESHOLD:
        findings.append({
            "type": "FULL_SOURCE_CODE",
            "value": "__FULL_FILE__",
            "severity": "CRITICAL",
            "category": "IP",
            "mask": False
        })

    return findings
