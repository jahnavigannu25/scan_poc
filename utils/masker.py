import re

def mask_value(value: str) -> str:
    return "X" * len(value)

def mask_text(text: str, findings: list) -> str:
    for f in sorted(findings, key=lambda x: len(x.get("value", "")), reverse=True):
        val = f.get("value")
        if not val:
            continue
        text = re.sub(re.escape(val), mask_value(val), text)
    return text
