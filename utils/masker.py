def mask_text(text, findings):
    for f in sorted(findings, key=lambda x: len(x["value"]), reverse=True):
        text = text.replace(f["value"], "X" * len(f["value"]))
    return text
