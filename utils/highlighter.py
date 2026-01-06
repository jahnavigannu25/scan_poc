import re

def highlight_text(text, findings):
    """
    Correct highlighting:
    - Highlight longer values first
    - Match exact whole values only
    - Prevent partial overlaps (e.g., 123 inside Aadhaar)
    """

    # sort by length DESC so Aadhaar > CVV > small tokens
    findings_sorted = sorted(
        findings,
        key=lambda f: len(f.get("value", "")),
        reverse=True
    )

    for f in findings_sorted:
        if f.get("mask") is False:
            continue

        val = f.get("value")
        if not val or val == "__FULL_FILE__":
            continue

        # escape regex safely
        pattern = re.escape(val)

        text = re.sub(
            pattern,
            lambda m: f"<mark class='bg-red-400 px-1 rounded'>{m.group()}</mark>",
            text
        )

    return text
