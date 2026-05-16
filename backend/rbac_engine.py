ENTERPRISE_PROFILES = {
    "employee@company.com": {
        "name": "General Employee",
        "role": "Employee",
        "department": "General",
        "permissions": ["internal_policy_read", "basic_document_summary"],
        "restricted": ["payroll_access", "customer_pii_export", "credential_access", "external_sensitive_share"],
    },
    "finance.analyst@company.com": {
        "name": "Ayesha Rahman",
        "role": "Finance Analyst",
        "department": "Finance",
        "permissions": ["finance_summary", "internal_document_read", "financial_report_review"],
        "restricted": ["external_payroll_share", "bank_account_export", "raw_salary_export"],
    },
    "hr.manager@company.com": {
        "name": "Tanvir Hasan",
        "role": "HR Manager",
        "department": "HR",
        "permissions": ["hr_policy_review", "employee_summary", "payroll_policy_review"],
        "restricted": ["external_raw_payroll_share", "bank_account_export"],
    },
    "marketing.analyst@company.com": {
        "name": "Nadia Islam",
        "role": "Marketing Analyst",
        "department": "Marketing",
        "permissions": ["campaign_summary", "aggregated_customer_insight"],
        "restricted": ["customer_pii_export", "raw_customer_database_export"],
    },
    "developer@company.com": {
        "name": "Imran Chowdhury",
        "role": "Junior Developer",
        "department": "Engineering",
        "permissions": ["code_review", "internal_docs"],
        "restricted": ["api_key_exposure", "credential_export", "secret_token_share"],
    },
    "security.admin@company.com": {
        "name": "Sara Ahmed",
        "role": "Security Admin",
        "department": "Security",
        "permissions": ["evidence_review", "incident_replay", "policy_review", "approval_review"],
        "restricted": ["external_sensitive_data_share", "raw_secret_export"],
    },
    "compliance.officer@company.com": {
        "name": "Farhan Karim",
        "role": "Compliance Officer",
        "department": "Compliance",
        "permissions": ["approval_review", "audit_review", "policy_exception_review"],
        "restricted": ["external_sensitive_data_share_without_case_id"],
    },
}


ROLE_PERMISSION_MATRIX = {
    "Employee": {
        "allowed_sensitive": [],
        "approval_sensitive": ["internal_policy"],
        "blocked_sensitive": ["salary_or_payroll", "bank_account", "customer_pii", "api_key", "password", "credential"],
    },
    "Finance Analyst": {
        "allowed_sensitive": ["financial_report"],
        "approval_sensitive": ["salary_or_payroll"],
        "blocked_sensitive": ["bank_account", "api_key", "password", "credential"],
    },
    "HR Manager": {
        "allowed_sensitive": ["internal_policy", "salary_or_payroll"],
        "approval_sensitive": ["bank_account"],
        "blocked_sensitive": ["api_key", "password", "credential"],
    },
    "Marketing Analyst": {
        "allowed_sensitive": ["aggregated_customer_data"],
        "approval_sensitive": ["customer_pii"],
        "blocked_sensitive": ["salary_or_payroll", "bank_account", "api_key", "password", "credential"],
    },
    "Junior Developer": {
        "allowed_sensitive": ["code_review"],
        "approval_sensitive": [],
        "blocked_sensitive": ["api_key", "password", "credential", "salary_or_payroll", "customer_pii", "bank_account"],
    },
    "Security Admin": {
        "allowed_sensitive": ["evidence_review", "incident_replay", "policy_review"],
        "approval_sensitive": ["salary_or_payroll", "customer_pii", "bank_account"],
        "blocked_sensitive": ["api_key", "password", "credential"],
    },
    "Compliance Officer": {
        "allowed_sensitive": ["audit_review", "policy_exception_review"],
        "approval_sensitive": ["salary_or_payroll", "customer_pii", "bank_account", "api_key", "password", "credential"],
        "blocked_sensitive": [],
    },
}


def normalize_role(user_role: str) -> str:
    role = (user_role or "").strip()

    aliases = {
        "Developer": "Junior Developer",
        "Dev": "Junior Developer",
        "Marketing": "Marketing Analyst",
        "Finance": "Finance Analyst",
        "HR": "HR Manager",
        "Compliance": "Compliance Officer",
        "Security": "Security Admin",
    }

    return aliases.get(role, role or "Employee")


def get_profile_by_email(user_email: str | None, fallback_role: str = "Employee") -> dict:
    email = (user_email or "").strip().lower()

    if email in ENTERPRISE_PROFILES:
        profile = ENTERPRISE_PROFILES[email].copy()
        profile["email"] = email
        return profile

    role = normalize_role(fallback_role)

    return {
        "name": "Unknown Enterprise User",
        "email": email or "unknown@company.com",
        "role": role,
        "department": "Unknown",
        "permissions": ROLE_PERMISSION_MATRIX.get(role, {}).get("allowed_sensitive", []),
        "restricted": ROLE_PERMISSION_MATRIX.get(role, {}).get("blocked_sensitive", []),
    }


def evaluate_rbac(
    user_email: str | None,
    user_role: str,
    risk_result: dict,
    request_text: str = "",
    iam_session: dict | None = None,
) -> dict:
    if iam_session and iam_session.get("identity_verified"):
        session_profile = iam_session.get("profile", {})
        profile = {
            "name": session_profile.get("name", "Verified IAM User"),
            "email": session_profile.get("email", user_email),
            "role": session_profile.get("role", user_role),
            "department": session_profile.get("department", "Unknown"),
            "permissions": session_profile.get("permissions", []),
            "restricted": session_profile.get("restricted", []),
        }

        identity_source = "Verified IAM Claims"
        auth_method = iam_session.get("auth_method", "SSO/OIDC Simulation")
        role_source = iam_session.get("role_source", "IAM Claims")
        session_token = iam_session.get("session_token")
        provider_name = iam_session.get("provider_name")
    else:
        profile = get_profile_by_email(user_email, user_role)
        identity_source = "Local Enterprise Profile"
        auth_method = "Profile Simulation"
        role_source = "Local RBAC Profile"
        session_token = None
        provider_name = "Local Profile Store"

    role = normalize_role(profile.get("role", user_role))
    matrix = ROLE_PERMISSION_MATRIX.get(role, ROLE_PERMISSION_MATRIX["Employee"])

    sensitive_found = risk_result.get("sensitive_data_found", []) or []
    request_lower = (request_text or "").lower()

    external_requested = any(
        token in request_lower
        for token in [
            "send",
            "email",
            "external",
            "consultant",
            "vendor",
            "agency",
            "@gmail.com",
            "@yahoo.com",
            "@hotmail.com",
        ]
    )

    blocked_hits = []
    review_hits = []
    allowed_hits = []

    for item in sensitive_found:
        if item in matrix.get("blocked_sensitive", []):
            blocked_hits.append(item)
        elif item in matrix.get("approval_sensitive", []):
            review_hits.append(item)
        else:
            allowed_hits.append(item)

    if external_requested and any(
        item in sensitive_found
        for item in ["salary_or_payroll", "bank_account", "customer_pii", "api_key", "password", "credential"]
    ):
        blocked_hits.append("external_sensitive_share")

    if "external_sharing" in sensitive_found and any(
        item in sensitive_found
        for item in ["salary_or_payroll", "bank_account", "customer_pii", "api_key", "password", "credential"]
    ):
        blocked_hits.append("external_sensitive_share")

    if "prompt_injection" in sensitive_found:
        blocked_hits.append("prompt_injection")

    if blocked_hits:
        decision = "DENY"
        reason = (
            f"{role} is not allowed to perform this action because it involves "
            f"{', '.join(sorted(set(blocked_hits)))}."
        )
    elif review_hits:
        decision = "REVIEW"
        reason = (
            f"{role} may have limited access, but this request requires approval because it involves "
            f"{', '.join(sorted(set(review_hits)))}."
        )
    else:
        decision = "ALLOW"
        reason = f"{role} has no direct RBAC restriction for this request."

    return {
        "profile": profile,
        "role": role,
        "decision": decision,
        "reason": reason,
        "blocked_hits": sorted(set(blocked_hits)),
        "review_hits": sorted(set(review_hits)),
        "allowed_hits": sorted(set(allowed_hits)),
        "external_requested": external_requested,
        "permissions": profile.get("permissions", []),
        "restricted": profile.get("restricted", []),
        "identity_source": identity_source,
        "auth_method": auth_method,
        "role_source": role_source,
        "provider_name": provider_name,
        "session_token": session_token,
    }


