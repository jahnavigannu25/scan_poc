import re
from scanners.rules import RULES

def scan_sensitive(text):
    findings = []
    for rule in RULES:
        findings.extend(rule.detect(text))
    return findings


def mask_value(value):
    value = str(value)
    if len(value) <= 4:
        return "XXXX"
    return "X" * (len(value) - 4) + value[-4:]


def mask_sensitive(text):
    masked_items = []
    masked_map = {}

    for rule in RULES:
        if not hasattr(rule, "pattern"):
            continue

        def replacer(match):
            original = match.group(0)
            masked = mask_value(original)

            masked_items.append({
                "type": rule.name,
                "original": original,
                "masked": masked
            })
            masked_map[original] = masked
            return masked

        text = re.sub(rule.pattern, replacer, text, flags=re.IGNORECASE)

    return text, masked_items, masked_map


def highlight_masked_ui(text, masked_items):
    for item in masked_items:
        text = text.replace(
            item["masked"],
            f"<mark class='bg-yellow-300 px-1 rounded'>{item['masked']}</mark>"
        )
    return text
