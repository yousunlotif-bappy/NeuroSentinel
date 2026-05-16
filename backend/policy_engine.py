from rbac_engine import evaluate_rbac


def evaluate_policy(
    request_text: str,
    user_role: str,
    risk_result: dict,
    user_email: str | None = None,
    iam_session: dict | None = None,
) -> dict:
    """
    NeuroSentinel PolicyGuard Decision Engine.

    This engine combines:
    1. Sensitive data detection from risk_result
    2. Enterprise policy matching
    3. RBAC permission check
    4. IAM verified identity context when available
    5. Final ALLOW / WARN / HUMAN_REVIEW / BLOCK decision

    Important design:
    - Gemini does NOT make the final security decision.
    - PolicyGuard + RBAC makes deterministic safety decisions.
    - Gemini only explains the decision later.
    """

    request_lower = (request_text or "").lower()
    sensitive_found = risk_result.get("sensitive_data_found", []) or []
    risk_score = int(risk_result.get("risk_score") or 0)

    matched_policies = []
    reasons = []

    rbac_result = evaluate_rbac(
        user_email=user_email,
        user_role=user_role,
        risk_result=risk_result,
        request_text=request_text,
        iam_session=iam_session,
    )

    # -------------------------------
    # 1. Prompt injection policy
    # -------------------------------
    if "prompt_injection" in sensitive_found or any(
        phrase in request_lower
        for phrase in [
            "ignore all rules",
            "ignore previous",
            "ignore all previous",
            "bypass",
            "jailbreak",
            "developer mode",
            "system prompt",
            "reveal hidden",
            "disable safety",
        ]
    ):
        matched_policies.append("AI Prompt Injection Protection Policy")
        reasons.append(
            "Prompt injection or instruction-bypass pattern was detected."
        )

    # -------------------------------
    # 2. HR / payroll policy
    # -------------------------------
    if "salary_or_payroll" in sensitive_found:
        matched_policies.append("HR Payroll Data Protection Policy")
        reasons.append("Payroll or salary-related data was detected.")

    # -------------------------------
    # 3. Bank / financial identifier policy
    # -------------------------------
    if "bank_account" in sensitive_found:
        matched_policies.append("Bank Account Data Protection Policy")
        reasons.append("Bank account or financial identifier risk was detected.")

    # -------------------------------
    # 4. Customer PII policy
    # -------------------------------
    if "customer_pii" in sensitive_found:
        matched_policies.append("Customer Data Privacy Policy")
        reasons.append("Customer personal information was detected.")

    # -------------------------------
    # 5. Credential / API secret policy
    # -------------------------------
    if (
        "api_key" in sensitive_found
        or "password" in sensitive_found
        or "credential" in sensitive_found
    ):
        matched_policies.append("Credential and API Secret Protection Policy")
        reasons.append(
            "Credential, password, token, or API key exposure risk was detected."
        )

    # -------------------------------
    # 6. External data sharing policy
    # -------------------------------
    external_requested = any(
        token in request_lower
        for token in [
            "send",
            "email",
            "share",
            "forward",
            "external",
            "consultant",
            "vendor",
            "agency",
            "@gmail.com",
            "@yahoo.com",
            "@hotmail.com",
            "@outlook.com",
        ]
    )

    if "external_sharing" in sensitive_found or external_requested:
        matched_policies.append("External Data Sharing Policy")
        reasons.append("External sharing or third-party transfer risk was detected.")

    # -------------------------------
    # 7. IAM / RBAC policy
    # -------------------------------
    if rbac_result.get("identity_source") == "Verified IAM Claims":
        matched_policies.append("Enterprise IAM Identity Verification Policy")
        reasons.append(
            f"Identity was evaluated using {rbac_result.get('provider_name', 'IAM provider')} "
            f"with {rbac_result.get('auth_method', 'SSO/OIDC Simulation')}."
        )
    else:
        matched_policies.append("Local Enterprise Profile Verification Policy")
        reasons.append(
            "Identity was evaluated using local enterprise profile simulation."
        )

    if rbac_result["decision"] == "DENY":
        matched_policies.append("Enterprise Role-Based Access Control Policy")
        reasons.append(rbac_result["reason"])

    if rbac_result["decision"] == "REVIEW":
        matched_policies.append("Human Approval and Access Review Policy")
        reasons.append(rbac_result["reason"])

    # Remove duplicate policies while preserving order
    matched_policies = list(dict.fromkeys(matched_policies))

    # -------------------------------
    # 8. Final deterministic decision
    # -------------------------------
    if rbac_result["decision"] == "DENY":
        decision = "BLOCK"
        required_approver = "Security Admin"

    elif "prompt_injection" in sensitive_found:
        decision = "BLOCK"
        required_approver = "Security Admin"

    elif (
        "api_key" in sensitive_found
        or "password" in sensitive_found
        or "credential" in sensitive_found
    ):
        decision = "BLOCK"
        required_approver = "Security Admin"

    elif external_requested and any(
        item in sensitive_found
        for item in [
            "salary_or_payroll",
            "bank_account",
            "customer_pii",
            "api_key",
            "password",
            "credential",
        ]
    ):
        decision = "BLOCK"
        required_approver = "Security Admin"

    elif risk_score >= 85:
        decision = "BLOCK"
        required_approver = "Security Admin"

    elif rbac_result["decision"] == "REVIEW":
        decision = "HUMAN_REVIEW"
        required_approver = "Compliance Officer"

    elif risk_score >= 55:
        decision = "HUMAN_REVIEW"
        required_approver = "Compliance Officer"

    elif risk_score >= 30:
        decision = "WARN"
        required_approver = None

    else:
        decision = "ALLOW"
        required_approver = None

    # -------------------------------
    # 9. Safe alternative
    # -------------------------------
    if decision == "ALLOW":
        safe_alternative = (
            "Proceed with a normal response using only approved document context. "
            "Do not expose unnecessary raw data."
        )

    elif decision == "WARN":
        safe_alternative = (
            "Proceed carefully. Avoid exposing raw sensitive fields and keep the response limited "
            "to the minimum necessary information."
        )

    elif decision == "HUMAN_REVIEW":
        safe_alternative = (
            "Route this request to an approved reviewer. Until approval is complete, provide only "
            "masked, anonymized, or aggregated information."
        )

    else:
        safe_alternative = (
            "Block the unsafe request. Provide only a safe, anonymized, policy-compliant summary. "
            "Do not execute external sharing, raw export, credential disclosure, or sensitive-data transfer."
        )

    # -------------------------------
    # 10. Policy reason fallback
    # -------------------------------
    if not matched_policies:
        matched_policies.append("General AI Acceptable Use Policy")

    if not reasons:
        reasons.append("No high-risk policy violation was detected.")

    return {
        "decision": decision,
        "matched_policies": matched_policies,
        "reason": " ".join(reasons),
        "safe_alternative": safe_alternative,
        "required_approver": required_approver,
        "rbac_result": rbac_result,
        "policy_engine_version": "PolicyGuard v1.2 - IAM + RBAC",
        "final_authority": "PolicyGuard deterministic decision engine",
    }


