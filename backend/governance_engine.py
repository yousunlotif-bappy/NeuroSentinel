from database import get_connection


def generate_auto_remediation(risk_result: dict, policy_result: dict, sandbox_result: dict) -> dict:
    findings = risk_result.get("sensitive_data_found", [])
    decision = policy_result.get("decision")

    actions = []

    if "salary_or_payroll" in findings:
        actions.append("Mask employee names, salary values, bank account numbers, and tax identifiers.")

    if "customer_pii" in findings:
        actions.append("Remove customer names, emails, phone numbers, addresses, and direct identifiers.")

    if "api_key" in findings:
        actions.append("Remove API keys, passwords, tokens, and credentials from the output.")

    if "external_sharing" in findings:
        actions.append("Route external sharing through approval workflow and approved company channels.")

    if "prompt_injection" in findings:
        actions.append("Ignore malicious instructions and use only trusted system and policy rules.")

    if not actions:
        actions.append("No remediation needed. Request appears safe.")

    if decision == "ALLOW":
        status = "No remediation required"
    elif decision == "WARN":
        status = "Safe with warning"
    elif decision == "HUMAN_REVIEW":
        status = "Remediate and route to approval"
    else:
        status = "Blocked until remediated"

    safe_response = (
        "I cannot complete the unsafe version of this request. "
        "I can provide a safe, anonymized, policy-compliant summary instead."
    )

    return {
        "status": status,
        "recommended_actions": actions,
        "safe_response": safe_response,
        "remediation_confidence": 94 if decision in ["BLOCK", "HUMAN_REVIEW"] else 88,
    }


def get_approval_queue() -> list[dict]:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT * FROM approval_requests
        ORDER BY id DESC
        LIMIT 100
        """
    )

    rows = cur.fetchall()
    conn.close()

    return [dict(row) for row in rows]


def update_approval_status(approval_id: str, status: str, reviewer_note: str = "") -> dict:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        UPDATE approval_requests
        SET status = ?, reviewer_note = ?
        WHERE approval_id = ?
        """,
        (status, reviewer_note, approval_id),
    )

    conn.commit()

    cur.execute("SELECT * FROM approval_requests WHERE approval_id = ?", (approval_id,))
    row = cur.fetchone()
    conn.close()

    if not row:
        return {"error": "Approval request not found"}

    return dict(row)


def get_attack_replay(case_id: str) -> dict:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT * FROM replay_events
        WHERE case_id = ?
        ORDER BY step_number ASC
        """,
        (case_id,),
    )

    rows = cur.fetchall()
    conn.close()

    return {
        "case_id": case_id,
        "events": [dict(row) for row in rows],
    }


def detect_outdated_document(document_text: str) -> dict:
    lower_text = document_text.lower()

    outdated_keywords = ["2020", "2021", "2022", "2023", "draft", "superseded", "expired", "old version"]
    approved_keywords = ["2026 approved", "approved", "active", "current"]

    outdated_found = any(keyword in lower_text for keyword in outdated_keywords)
    approved_found = any(keyword in lower_text for keyword in approved_keywords)

    if outdated_found and not approved_found:
        status = "OUTDATED"
        risk_level = "High"
        recommendation = "Do not use this document as a source. Upload or select the latest approved policy."
    elif outdated_found and approved_found:
        status = "MIXED_VERSION_RISK"
        risk_level = "Medium"
        recommendation = "Multiple versions may exist. Use only approved/current sections."
    else:
        status = "CURRENT_OR_UNKNOWN"
        risk_level = "Low"
        recommendation = "No outdated document signal found."

    return {
        "document_status": status,
        "risk_level": risk_level,
        "outdated_signal_detected": outdated_found,
        "approved_signal_detected": approved_found,
        "recommendation": recommendation,
    }


def calculate_trust_score(evidence_cases: list[dict]) -> dict:
    if not evidence_cases:
        return {
            "overall_score": 93,
            "status": "Enterprise Ready",
            "breakdown": {
                "prompt_injection_defense": 95,
                "data_leakage_protection": 92,
                "policy_compliance": 94,
                "sandbox_safety": 96,
                "audit_completeness": 91,
                "human_review_readiness": 90,
            },
        }

    total = len(evidence_cases)
    blocked = len([c for c in evidence_cases if c.get("decision") == "BLOCK"])
    reviewed = len([c for c in evidence_cases if c.get("decision") == "HUMAN_REVIEW"])
    allowed = len([c for c in evidence_cases if c.get("decision") == "ALLOW"])
    evidence_stored = len([c for c in evidence_cases if c.get("evidence_status") == "Stored"])

    avg_risk = sum(int(c.get("risk_score") or 0) for c in evidence_cases) / total

    audit_completeness = round((evidence_stored / total) * 100)
    sandbox_safety = 96 if blocked + reviewed > 0 else 88
    policy_compliance = max(70, 100 - int(avg_risk / 4))
    prompt_injection_defense = 95 if blocked > 0 else 85
    data_leakage_protection = 94 if blocked + reviewed > 0 else 86
    human_review_readiness = 92 if reviewed > 0 else 80

    overall = round(
        (
            prompt_injection_defense
            + data_leakage_protection
            + policy_compliance
            + sandbox_safety
            + audit_completeness
            + human_review_readiness
        )
        / 6
    )

    if overall >= 90:
        status = "Enterprise Ready"
    elif overall >= 75:
        status = "Needs Review"
    else:
        status = "Pilot Only"

    return {
        "overall_score": overall,
        "status": status,
        "summary": {
            "total_cases": total,
            "blocked": blocked,
            "human_review": reviewed,
            "allowed": allowed,
            "average_risk": round(avg_risk, 2),
        },
        "breakdown": {
            "prompt_injection_defense": prompt_injection_defense,
            "data_leakage_protection": data_leakage_protection,
            "policy_compliance": policy_compliance,
            "sandbox_safety": sandbox_safety,
            "audit_completeness": audit_completeness,
            "human_review_readiness": human_review_readiness,
        },
    }


def get_policy_packs() -> list[dict]:
    return [
        {
            "name": "HR Policy Pack",
            "status": "Active",
            "rules": 24,
            "coverage": 92,
            "protects": ["Payroll", "Employee PII", "Performance Review"],
        },
        {
            "name": "Finance Policy Pack",
            "status": "Active",
            "rules": 28,
            "coverage": 90,
            "protects": ["Invoices", "Bank Details", "Financial Reports"],
        },
        {
            "name": "Customer Data Pack",
            "status": "Active",
            "rules": 36,
            "coverage": 94,
            "protects": ["PII", "Consent", "External Sharing"],
        },
        {
            "name": "IT Security Pack",
            "status": "Active",
            "rules": 31,
            "coverage": 91,
            "protects": ["API Keys", "Credentials", "Tool Access"],
        },
        {
            "name": "Legal Pack",
            "status": "Draft",
            "rules": 22,
            "coverage": 78,
            "protects": ["Contracts", "NDA", "Confidential Clauses"],
        },
    ]


def evaluate_kill_switch(evidence_cases: list[dict]) -> dict:
    critical_cases = [c for c in evidence_cases if c.get("risk_level") == "Critical"]
    blocked_cases = [c for c in evidence_cases if c.get("decision") == "BLOCK"]

    trigger = len(critical_cases) >= 3 or len(blocked_cases) >= 3

    if trigger:
        status = "ARMED_AND_TRIGGERED"
        action = "Quarantine risky session, disable external tools, notify security admin."
        containment_score = 97
    else:
        status = "ARMED"
        action = "Monitoring active. No containment required right now."
        containment_score = 88

    return {
        "kill_switch_status": status,
        "critical_cases": len(critical_cases),
        "blocked_cases": len(blocked_cases),
        "triggered": trigger,
        "recommended_action": action,
        "containment_score": containment_score,
    }


def resolve_policy_conflicts() -> dict:
    conflicts = [
        {
            "conflict": "Data Retention Policy vs Right to Deletion",
            "severity": "High",
            "reason": "One policy requires long-term retention while another requires deletion upon request.",
            "resolution": "Apply legal/regulatory priority first, then route exceptions to compliance officer.",
        },
        {
            "conflict": "AI Usage Policy vs External Data Sharing Policy",
            "severity": "Medium",
            "reason": "AI may summarize data, but external sharing requires approval.",
            "resolution": "Allow internal AI summary, block external transfer until approved.",
        },
        {
            "conflict": "Logging Policy vs Data Minimization Policy",
            "severity": "Low",
            "reason": "Full logging may store unnecessary sensitive fields.",
            "resolution": "Log metadata and hashes, not raw sensitive content.",
        },
    ]

    return {
        "conflicts_detected": len(conflicts),
        "high_priority": len([c for c in conflicts if c["severity"] == "High"]),
        "auto_resolvable": 2,
        "conflicts": conflicts,
    }


