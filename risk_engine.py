SEVERITY_SCORE = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 10
}

def calculate_risk(findings):
    score = sum(SEVERITY_SCORE.get(f["severity"], 0) for f in findings)
    return min(score, 100)
