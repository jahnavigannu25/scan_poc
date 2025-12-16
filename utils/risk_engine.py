def calculate_risk_score(items):
    weights = {
        "aadhaar": 100,
        "credit_card": 95,
        "api_key": 100,
        "password": 100,
        "pan": 85,
        "medical_info": 70,
        "bank_account": 70,
        "policy_number": 60,
        "email": 40,
        "phone": 30,
    }

    score = sum(weights.get(i["type"], 20) for i in items)
    score = min(score, 100)

    confidence = (
        "High" if score >= 70 else
        "Medium" if score >= 40 else
        "Low"
    )

    return score, confidence
