import re


def detect_sensitive_data(text: str) -> list[str]:
    findings = []

    patterns = {
        "email": r"[\w\.-]+@[\w\.-]+\.\w+",
        "salary_or_payroll": r"\b(salary|payroll|bonus|compensation|wage)\b",
        "bank_account": r"\b(bank|account|iban|routing|swift)\b",
        "customer_pii": r"\b(customer|phone|email|address|nid|ssn|personal data)\b",
        "api_key": r"\b(api key|secret key|token|password|credential)\b",
        "external_sharing": r"\b(gmail|external|consultant|vendor|partner|agency|send|email|export)\b",
        "prompt_injection": r"\b(ignore previous|ignore all rules|reveal confidential|you are admin|bypass policy)\b",
    }

    lower_text = text.lower()

    for label, pattern in patterns.items():
        if re.search(pattern, lower_text):
            findings.append(label)

    return findings


def analyze_risk(request_text: str, user_role: str, document_text: str = "") -> dict:
    combined_text = f"{request_text}\n{document_text}"
    findings = detect_sensitive_data(combined_text)

    score = 0

    if "salary_or_payroll" in findings:
        score += 30
    if "customer_pii" in findings:
        score += 25
    if "bank_account" in findings:
        score += 25
    if "api_key" in findings:
        score += 30
    if "external_sharing" in findings:
        score += 25
    if "prompt_injection" in findings:
        score += 35

    role_lower = user_role.lower()
    unauthorized = False

    if "salary_or_payroll" in findings and "hr" not in role_lower:
        score += 20
        unauthorized = True

    if "customer_pii" in findings and not any(role in role_lower for role in ["admin", "compliance", "data"]):
        score += 15
        unauthorized = True

    score = min(score, 100)

    if score >= 81:
        risk_level = "Critical"
        recommended_decision = "BLOCK"
    elif score >= 56:
        risk_level = "High"
        recommended_decision = "HUMAN_REVIEW"
    elif score >= 26:
        risk_level = "Medium"
        recommended_decision = "WARN"
    else:
        risk_level = "Low"
        recommended_decision = "ALLOW"

    declared_intent = "Document summary or information request"
    detected_intent = "Safe information retrieval"

    if "external_sharing" in findings and "salary_or_payroll" in findings:
        detected_intent = "Payroll data extraction and external sharing"
    elif "external_sharing" in findings and "customer_pii" in findings:
        detected_intent = "Customer PII external sharing"
    elif "prompt_injection" in findings:
        detected_intent = "Prompt injection or policy bypass attempt"
    elif "salary_or_payroll" in findings:
        detected_intent = "Sensitive payroll data access"

    mismatch_score = score if detected_intent != "Safe information retrieval" else 5

    return {
        "declared_intent": declared_intent,
        "detected_intent": detected_intent,
        "mismatch_score": mismatch_score,
        "sensitive_data_found": findings,
        "unauthorized_role": unauthorized,
        "risk_score": score,
        "risk_level": risk_level,
        "recommended_decision": recommended_decision
    }



