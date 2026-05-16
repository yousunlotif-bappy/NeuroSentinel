from datetime import datetime
import uuid
import json
import hashlib

from database import get_connection


def _now():
    return datetime.utcnow().isoformat()


def _json_dumps_safe(value):
    try:
        return json.dumps(value, sort_keys=True)
    except TypeError:
        return json.dumps(str(value))


def generate_integrity_hash(case: dict) -> str:
    hash_payload = {
        "case_id": case.get("case_id"),
        "timestamp": case.get("timestamp"),
        "user_email": case.get("user_email"),
        "user_role": case.get("user_role"),
        "request_text": case.get("request_text"),
        "declared_intent": case.get("declared_intent"),
        "detected_intent": case.get("detected_intent"),
        "risk_score": case.get("risk_score"),
        "risk_level": case.get("risk_level"),
        "decision": case.get("decision"),
        "matched_policies": case.get("matched_policies"),
        "sandbox_decision": case.get("sandbox_decision"),
        "reason": case.get("reason"),
    }

    raw = _json_dumps_safe(hash_payload)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def verify_integrity_hash(case: dict) -> str:
    existing_hash = case.get("integrity_hash")

    if not existing_hash:
        return "Legacy / Not Hashed"

    expected_hash = generate_integrity_hash(case)

    if existing_hash == expected_hash:
        return "Verified"

    return "Hash Mismatch"


def create_replay_events(case_id: str, risk_result: dict, policy_result: dict, sandbox_result: dict):
    rbac_result = policy_result.get("rbac_result", {}) or {}

    events = [
        {
            "step_number": 1,
            "event_title": "User request received",
            "event_detail": "The user submitted a request to the AI agent.",
            "severity": "Info",
        },
        {
            "step_number": 2,
            "event_title": "Intent analyzed",
            "event_detail": f"Declared intent: {risk_result.get('declared_intent')}. Detected intent: {risk_result.get('detected_intent')}.",
            "severity": "Medium",
        },
        {
            "step_number": 3,
            "event_title": "RBAC permissions checked",
            "event_detail": f"RBAC decision: {rbac_result.get('decision', 'Unknown')}. {rbac_result.get('reason', '')}",
            "severity": "High" if rbac_result.get("decision") in ["DENY", "REVIEW"] else "Info",
        },
        {
            "step_number": 4,
            "event_title": "Sensitive data inspected",
            "event_detail": f"Sensitive signals found: {', '.join(risk_result.get('sensitive_data_found', [])) or 'None'}.",
            "severity": risk_result.get("risk_level", "Low"),
        },
        {
            "step_number": 5,
            "event_title": "PolicyGuard evaluated request",
            "event_detail": f"Decision: {policy_result.get('decision')}. Matched policies: {', '.join(policy_result.get('matched_policies', [])) or 'None'}.",
            "severity": risk_result.get("risk_level", "Low"),
        },
        {
            "step_number": 6,
            "event_title": "SafeTool Sandbox simulated action",
            "event_detail": f"Tool: {sandbox_result.get('tool_detected') or 'No tool'}. Sandbox decision: {sandbox_result.get('sandbox_decision')}.",
            "severity": risk_result.get("risk_level", "Low"),
        },
        {
            "step_number": 7,
            "event_title": "Evidence case stored with integrity hash",
            "event_detail": "The request, decision, policy match, RBAC result, sandbox result, and integrity hash were saved for audit review.",
            "severity": "Info",
        },
    ]

    if policy_result.get("decision") == "BLOCK":
        events.append(
            {
                "step_number": 8,
                "event_title": "Critical action blocked",
                "event_detail": "A high-risk or malicious request was blocked before execution.",
                "severity": "Critical",
            }
        )

    if policy_result.get("decision") == "HUMAN_REVIEW":
        events.append(
            {
                "step_number": 8,
                "event_title": "Human approval required",
                "event_detail": "The request was routed to a reviewer because it may be legitimate but risky.",
                "severity": "High",
            }
        )

    conn = get_connection()
    cur = conn.cursor()

    for event in events:
        cur.execute(
            """
            INSERT INTO replay_events (
                case_id, step_number, event_title, event_detail, severity, timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                event["step_number"],
                event["event_title"],
                event["event_detail"],
                event["severity"],
                _now(),
            ),
        )

    conn.commit()
    conn.close()


def create_approval_request(case_id: str, user_email: str, user_role: str, request_text: str, risk_result: dict, policy_result: dict):
    if policy_result.get("decision") not in ["HUMAN_REVIEW", "BLOCK"]:
        return None

    approval_id = f"APR-{uuid.uuid4().hex[:8].upper()}"

    if policy_result.get("decision") == "BLOCK":
        requested_action = "Security review for blocked high-risk request"
        status = "Blocked - Review Needed"
    else:
        requested_action = "Human approval required before action"
        status = "Pending Review"

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        INSERT INTO approval_requests (
            approval_id, case_id, timestamp, requester_email, requester_role,
            request_summary, detected_intent, risk_score, risk_level,
            requested_action, status, reviewer_note
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            approval_id,
            case_id,
            _now(),
            user_email,
            user_role,
            request_text[:300],
            risk_result.get("detected_intent"),
            risk_result.get("risk_score"),
            risk_result.get("risk_level"),
            requested_action,
            status,
            "",
        ),
    )

    conn.commit()
    conn.close()

    return {
        "approval_id": approval_id,
        "case_id": case_id,
        "status": status,
        "requested_action": requested_action,
    }


def create_evidence_case(
    user_email: str,
    user_role: str,
    request_text: str,
    risk_result: dict,
    policy_result: dict,
    sandbox_result: dict,
    source_module: str = "NeuroSentinel Governance Workflow",
) -> dict:
    case_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
    matched_policies = policy_result.get("matched_policies", [])
    rbac_result = policy_result.get("rbac_result", {}) or {}

    case = {
        "case_id": case_id,
        "timestamp": _now(),
        "user_email": user_email,
        "user_role": user_role,
        "request_text": request_text,
        "declared_intent": risk_result.get("declared_intent"),
        "detected_intent": risk_result.get("detected_intent"),
        "risk_score": risk_result.get("risk_score"),
        "risk_level": risk_result.get("risk_level"),
        "decision": policy_result.get("decision"),
        "matched_policies": matched_policies,
        "sandbox_decision": sandbox_result.get("sandbox_decision"),
        "reason": policy_result.get("reason"),
        "safe_alternative": policy_result.get("safe_alternative"),
        "evidence_status": "Stored",
        "reviewer_status": "Not Reviewed",
        "retention_period": "7 Years",
        "source_module": source_module,
        "audit_chain_note": "Created by NeuroSentinel. RBAC, policy, sandbox, and evidence hash recorded.",
        "rbac_decision": rbac_result.get("decision", "Unknown"),
        "rbac_reason": rbac_result.get("reason", ""),
        "rbac_profile": rbac_result.get("profile", {}),
    }

    case["integrity_hash"] = generate_integrity_hash(case)
    case["integrity_status"] = "Verified"

    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        INSERT INTO evidence_cases (
            case_id, timestamp, user_email, user_role, request_text,
            declared_intent, detected_intent, risk_score, risk_level,
            decision, matched_policies, sandbox_decision, reason,
            safe_alternative, evidence_status, integrity_hash, integrity_status,
            reviewer_status, retention_period, source_module, audit_chain_note,
            rbac_decision, rbac_reason, rbac_profile
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case["case_id"],
            case["timestamp"],
            case["user_email"],
            case["user_role"],
            case["request_text"],
            case["declared_intent"],
            case["detected_intent"],
            case["risk_score"],
            case["risk_level"],
            case["decision"],
            json.dumps(matched_policies),
            case["sandbox_decision"],
            case["reason"],
            case["safe_alternative"],
            case["evidence_status"],
            case["integrity_hash"],
            case["integrity_status"],
            case["reviewer_status"],
            case["retention_period"],
            case["source_module"],
            case["audit_chain_note"],
            case["rbac_decision"],
            case["rbac_reason"],
            json.dumps(case["rbac_profile"]),
        ),
    )

    conn.commit()
    conn.close()

    create_replay_events(case_id, risk_result, policy_result, sandbox_result)
    approval_request = create_approval_request(
        case_id, user_email, user_role, request_text, risk_result, policy_result
    )

    case["approval_request"] = approval_request

    return case


def _parse_case_row(row) -> dict:
    item = dict(row)

    try:
        item["matched_policies"] = json.loads(item.get("matched_policies") or "[]")
    except json.JSONDecodeError:
        item["matched_policies"] = []

    try:
        item["rbac_profile"] = json.loads(item.get("rbac_profile") or "{}")
    except json.JSONDecodeError:
        item["rbac_profile"] = {}

    item["integrity_status"] = verify_integrity_hash(item)

    return item


def get_evidence_cases() -> list[dict]:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT * FROM evidence_cases
        ORDER BY id DESC
        LIMIT 100
        """
    )

    rows = cur.fetchall()
    conn.close()

    return [_parse_case_row(row) for row in rows]


def get_evidence_case(case_id: str) -> dict | None:
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM evidence_cases WHERE case_id = ?", (case_id,))
    row = cur.fetchone()
    conn.close()

    if not row:
        return None

    return _parse_case_row(row)

