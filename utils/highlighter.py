def highlight_text(text, findings):
    for f in sorted(findings, key=lambda x: len(x["value"]), reverse=True):
        v = f["value"]
        text = text.replace(
            v,
            f"<mark class='bg-yellow-300 px-1 rounded'>{v}</mark>"
        )
    return text
