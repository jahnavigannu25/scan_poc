WEIGHTS = {
    "CREDENTIAL": 1.5,
    "PHI": 1.4,
    "PCI": 1.3,
    "FINANCIAL": 1.2,
    "PII": 1.0
}

def calculate_risk(findings):
    if not findings:
        return 0

    max_risk = 0
    total = 0

    for f in findings:
        weighted = f["score"] * WEIGHTS.get(f["category"], 1)
        max_risk = max(max_risk, weighted)
        total += weighted

    return min(int(0.6 * max_risk + 0.4 * (total / len(findings))), 100)
