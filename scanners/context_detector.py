def has_context(text, index, keywords, window=100):
    start = max(0, index - window)
    end = min(len(text), index + window)
    ctx = text[start:end].lower()
    return any(k in ctx for k in keywords)
