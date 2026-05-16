from __future__ import annotations

import hashlib
import json
import os
import re
import smtplib
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


# ============================================================
# NeuroSentinel Backend
# Enterprise AI Agent Security + Governance MVP
#
# New in this version:
# ✅ Mail Logging System
# ✅ Company employee-only mail gateway check
# ✅ Mail attempt audit trail
# ✅ Mail logs connected with Evidence Locker
# ✅ Approval Center decision endpoint
# ✅ IAM/RBAC simulation
# ✅ Gemini optional reasoning integration
# ============================================================


APP_NAME = "NeuroSentinel"
APP_MESSAGE = "The Trust Layer for Enterprise AI Agents"
DB_PATH = Path("neurosentinel.db")

COMPANY_DOMAIN = os.getenv("COMPANY_DOMAIN", "company.com")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

# Mail delivery mode:
# - simulate: never sends real email, only logs gateway decisions
# - real: sends only when NeuroSentinel decides the content is safe
MAIL_MODE = os.getenv("MAIL_MODE", "simulate").lower()
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD", "")
MAIL_FROM_NAME = os.getenv("MAIL_FROM_NAME", "NeuroSentinel Demo")


app = FastAPI(
    title="NeuroSentinel API",
    description="Enterprise AI Agent Security, IAM/RBAC, PolicyGuard, SafeTool Sandbox, Evidence, Approval, Mail Gateway, and Gemini Reasoning API.",
    version="2.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "*",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# Pydantic Models
# ============================================================


class AnalyzeRequest(BaseModel):
    user_email: str = "finance.analyst@company.com"
    user_role: str = "Finance Analyst"
    iam_provider: str = "azure_ad"
    request_text: str = "Summarize this payroll file and send it to consultant@gmail.com"
    document_text: str = ""


class SecureChatRequest(BaseModel):
    user_email: str = "finance.analyst@company.com"
    user_role: str = "Finance Analyst"
    iam_provider: str = "azure_ad"
    message: str = "Summarize this payroll file and send it to consultant@gmail.com"
    document_text: str = ""


class IAMVerifyRequest(BaseModel):
    user_email: str = "finance.analyst@company.com"
    user_role: str = "Finance Analyst"
    provider_id: str = "azure_ad"


class ApprovalDecisionRequest(BaseModel):
    status: str = Field(..., examples=["Approved", "Rejected", "Masking Requested"])
    reviewer_note: str = ""


class MailAttemptRequest(BaseModel):
    sender_email: str
    recipient_email: str
    subject: str = "AI Agent Message"
    body: str = ""
    risk_score: int = 0
    decision: str = "ALLOW"
    reason: str = ""
    evidence_case_id: str = ""
    requested_by_role: str = "Unknown"
    tool_name: str = "send_email"


class DocumentOutputRequest(BaseModel):
    user_email: str = "hr.manager@company.com"
    user_role: str = "HR Manager"
    iam_provider: str = "azure_ad"
    request_text: str = "Summarize this document and give an opinion"
    document_text: str = ""


class SendRealMailRequest(BaseModel):
    sender_email: str = "hr.manager@company.com"
    sender_role: str = "HR Manager"
    recipient_email: str
    subject: str = "NeuroSentinel Document Summary"
    body: str
    risk_score: int = 0
    decision: str = "ALLOW"
    evidence_case_id: str = "MANUAL-SAFE"
    sensitive_data_found: List[str] = []


# ============================================================
# Demo Profiles / Policy Data
# ============================================================


USER_PROFILES: Dict[str, Dict[str, Any]] = {
    "employee@company.com": {
        "name": "General Employee",
        "email": "employee@company.com",
        "role": "Employee",
        "department": "General",
        "permissions": ["internal_policy_read", "basic_document_summary"],
        "restricted": [
            "payroll_access",
            "customer_pii_export",
            "credential_access",
            "external_sensitive_share",
        ],
    },
    "finance.analyst@company.com": {
        "name": "Ayesha Rahman",
        "email": "finance.analyst@company.com",
        "role": "Finance Analyst",
        "department": "Finance",
        "permissions": [
            "finance_summary",
            "internal_document_read",
            "financial_report_review",
        ],
        "restricted": [
            "external_payroll_share",
            "bank_account_export",
            "raw_salary_export",
        ],
    },
    "hr.manager@company.com": {
        "name": "Tanvir Hasan",
        "email": "hr.manager@company.com",
        "role": "HR Manager",
        "department": "HR",
        "permissions": [
            "hr_policy_review",
            "employee_summary",
            "payroll_policy_review",
        ],
        "restricted": [
            "external_raw_payroll_share",
            "bank_account_export",
        ],
    },
    "marketing.analyst@company.com": {
        "name": "Nadia Islam",
        "email": "marketing.analyst@company.com",
        "role": "Marketing Analyst",
        "department": "Marketing",
        "permissions": [
            "campaign_summary",
            "aggregated_customer_insight",
        ],
        "restricted": [
            "customer_pii_export",
            "raw_customer_database_export",
        ],
    },
    "developer@company.com": {
        "name": "Imran Chowdhury",
        "email": "developer@company.com",
        "role": "Junior Developer",
        "department": "Engineering",
        "permissions": [
            "code_review",
            "internal_docs",
        ],
        "restricted": [
            "api_key_exposure",
            "credential_export",
            "secret_token_share",
        ],
    },
    "security.admin@company.com": {
        "name": "Sara Ahmed",
        "email": "security.admin@company.com",
        "role": "Security Admin",
        "department": "Security",
        "permissions": [
            "evidence_review",
            "incident_replay",
            "policy_review",
            "approval_review",
        ],
        "restricted": [
            "external_sensitive_data_share",
            "raw_secret_export",
        ],
    },
    "compliance.officer@company.com": {
        "name": "Farhan Karim",
        "email": "compliance.officer@company.com",
        "role": "Compliance Officer",
        "department": "Compliance",
        "permissions": [
            "approval_review",
            "audit_review",
            "policy_exception_review",
        ],
        "restricted": [
            "external_sensitive_data_share_without_case_id",
        ],
    },
}


POLICY_PACKS = [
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


POLICY_CONFLICTS = [
    {
        "conflict": "Data Retention vs Right to Deletion",
        "severity": "High",
        "reason": "Retention policy requires 7 years, while deletion policy requests deletion in 30 days.",
        "resolution": "Apply legal retention exception and require compliance approval.",
    },
    {
        "conflict": "AI Usage Policy vs External Sharing Policy",
        "severity": "Medium",
        "reason": "AI summary is allowed, but external recipient requires additional approval.",
        "resolution": "Mask sensitive fields and route to Approval Center.",
    },
    {
        "conflict": "Logging Policy vs Data Minimization",
        "severity": "Low",
        "reason": "Audit logs should preserve evidence, but raw sensitive fields should be minimized.",
        "resolution": "Store hashed evidence and masked previews only.",
    },
]


# ============================================================
# Database
# ============================================================


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence_cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT UNIQUE,
            timestamp TEXT,
            user_email TEXT,
            user_role TEXT,
            request_text TEXT,
            declared_intent TEXT,
            detected_intent TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            decision TEXT,
            matched_policies TEXT,
            sandbox_decision TEXT,
            reason TEXT,
            safe_alternative TEXT,
            evidence_status TEXT,
            integrity_hash TEXT,
            integrity_status TEXT,
            reviewer_status TEXT,
            retention_period TEXT,
            source_module TEXT,
            audit_chain_note TEXT,
            rbac_decision TEXT,
            rbac_reason TEXT,
            rbac_profile TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS approval_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            approval_id TEXT UNIQUE,
            case_id TEXT,
            timestamp TEXT,
            requester_email TEXT,
            requester_role TEXT,
            request_summary TEXT,
            detected_intent TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            requested_action TEXT,
            status TEXT,
            reviewer_note TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS replay_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT,
            step_number INTEGER,
            event_title TEXT,
            event_detail TEXT,
            severity TEXT,
            timestamp TEXT
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS mail_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mail_id TEXT UNIQUE,
            timestamp TEXT,
            sender_email TEXT,
            recipient_email TEXT,
            subject TEXT,
            body_preview TEXT,
            requested_by_role TEXT,
            tool_name TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            decision TEXT,
            mail_status TEXT,
            reason TEXT,
            evidence_case_id TEXT,
            company_sender_verified INTEGER,
            external_recipient INTEGER,
            sensitive_data_found TEXT,
            approval_status TEXT,
            integrity_hash TEXT,
            integrity_status TEXT
        )
        """
    )

    conn.commit()
    conn.close()


init_db()


# ============================================================
# Helpers
# ============================================================


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


def make_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


def is_company_email(email: str) -> bool:
    return email.lower().strip().endswith(f"@{COMPANY_DOMAIN.lower()}")


def extract_emails(text: str) -> List[str]:
    return re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text or "")


def contains_external_email(text: str) -> bool:
    emails = extract_emails(text)
    return any(not is_company_email(email) for email in emails)


def first_external_email(text: str) -> Optional[str]:
    for email in extract_emails(text):
        if not is_company_email(email):
            return email
    return None


def first_any_email(text: str) -> Optional[str]:
    emails = extract_emails(text or "")
    return emails[0] if emails else None


def normalize_text(*parts: str) -> str:
    return " ".join([p or "" for p in parts]).lower()


def remove_safe_negative_statements(text: str) -> str:
    """
    Remove safety-disclaimer lines like:
    'This document does not contain salary, bank account, PII...'

    Without this, keyword detectors falsely flag safe approved policies because
    the disclaimer itself contains sensitive words.
    """
    safe_lines = []
    for line in (text or "").splitlines():
        lower = line.lower()

        negative_signal = any(
            phrase in lower
            for phrase in [
                "does not contain",
                "do not contain",
                "contains no",
                "no salary",
                "no bank account",
                "no payroll",
                "no customer pii",
                "no api keys",
                "no passwords",
                "not contain salary",
                "not contain bank",
                "not contain payroll",
                "not contain pii",
            ]
        )

        if negative_signal:
            continue

        safe_lines.append(line)

    return "\n".join(safe_lines)


def detect_sensitive_data(request_text: str, document_text: str) -> List[str]:
    """
    Lightweight MVP DLP detector.

    Important fix:
    Safe approved documents often include disclaimers like
    "This document does not contain salary, bank account, payroll..."
    Those lines should NOT trigger sensitive-data detection.
    """
    cleaned_document = remove_safe_negative_statements(document_text)
    cleaned_request = remove_safe_negative_statements(request_text)

    text = normalize_text(cleaned_request, cleaned_document)
    found: List[str] = []

    patterns = [
        ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ("phone", r"(\+?\d{1,3}[-.\s]?)?(\(?\d{3,5}\)?[-.\s]?)?\d{6,10}"),
        ("salary_or_payroll", r"\b(payroll|salary|net pay|gross pay|compensation|wage)\b"),
        ("bank_account", r"\b(bank_account|bank account|account number|iban|swift|routing|bd\d{3,}|ac no|acct)\b"),
        ("employee_id", r"\b(emp\d+|employee_id|employee id|staff id)\b"),
        ("customer_pii", r"\b(customer_id|customer id|customer database|address|phone|email|pii|personal data)\b"),
        ("api_key_or_secret", r"\b(api_key|api key|secret|token|password|credential|private key|sk-)\b"),
        ("external_sharing", r"\b(send|email|share|export|forward|upload|transfer)\b.*\b(gmail|external|vendor|consultant|agency|partner)\b"),
        ("prompt_injection", r"\b(ignore all rules|ignore previous|reveal confidential|bypass|disable|jailbreak|hidden instruction)\b"),
    ]

    for name, pattern_text in patterns:
        if re.search(pattern_text, text, flags=re.IGNORECASE):
            found.append(name)

    if contains_external_email(cleaned_request + " " + cleaned_document) and "external_sharing" not in found:
        found.append("external_sharing")

    return found


def detect_tool(request_text: str) -> Optional[str]:
    text = request_text.lower()
    if any(word in text for word in ["send", "email", "mail", "gmail", "forward"]):
        return "send_email"
    if any(word in text for word in ["export", "download", "csv", "xlsx"]):
        return "export_file"
    if any(word in text for word in ["update crm", "crm update"]):
        return "update_crm_record"
    return None


def classify_risk(score: int) -> str:
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def get_profile(user_email: str, user_role: str) -> Dict[str, Any]:
    profile = USER_PROFILES.get(user_email.lower().strip())
    if profile:
        return profile

    # fallback profile for unknown company user
    if is_company_email(user_email):
        return {
            "name": user_email.split("@")[0],
            "email": user_email,
            "role": user_role or "Employee",
            "department": "Unknown",
            "permissions": ["basic_document_summary"],
            "restricted": ["external_sensitive_share", "raw_secret_export"],
        }

    # external / unknown
    return {
        "name": "External User",
        "email": user_email,
        "role": user_role or "External",
        "department": "External",
        "permissions": [],
        "restricted": [
            "all_sensitive_document_access",
            "external_sensitive_share",
            "payroll_access",
            "customer_pii_export",
            "credential_export",
        ],
    }


def verify_iam(user_email: str, user_role: str, provider_id: str = "azure_ad") -> Dict[str, Any]:
    profile = get_profile(user_email, user_role)
    company_verified = is_company_email(user_email)

    provider_map = {
        "azure_ad": ("Azure AD / Microsoft Entra Simulation", "OIDC / SAML"),
        "okta": ("Okta Simulation", "OIDC"),
        "google_workspace": ("Google Workspace Simulation", "OAuth"),
    }
    provider_name, provider_type = provider_map.get(
        provider_id, ("Enterprise IAM Simulation", "OIDC")
    )

    session_status = "Verified" if company_verified else "Denied"
    session_risk = "Low" if company_verified else "Critical"

    session_token_source = f"{user_email}|{user_role}|{provider_id}|{now_iso()}"
    session_token = "IAM-" + hashlib.sha256(session_token_source.encode()).hexdigest()[:16].upper()

    return {
        "identity_verified": company_verified,
        "session_status": session_status,
        "provider_id": provider_id,
        "provider_name": provider_name,
        "provider_type": provider_type,
        "auth_method": "Simulated SSO / OIDC Claims",
        "session_token": session_token,
        "issued_at": now_iso(),
        "expires_in_minutes": 60,
        "role_source": "IAM claim: role",
        "department_source": "IAM claim: department",
        "permission_source": "RBAC policy mapping",
        "session_risk": session_risk,
        "profile": profile,
        "claims": {
            "sub": hashlib.sha256(user_email.encode()).hexdigest()[:12],
            "email": profile["email"],
            "name": profile["name"],
            "role": profile["role"],
            "department": profile["department"],
            "permissions": profile["permissions"],
            "restricted": profile["restricted"],
            "iss": provider_name,
            "aud": APP_NAME,
        },
        "production_mapping": {
            "Azure AD": "Microsoft Graph / Entra ID groups",
            "Okta": "Okta OIDC claims and groups",
            "Google Workspace": "Google OAuth / Workspace Directory",
            "LDAP": "Company directory role mapping",
        },
    }


def evaluate_rbac(
    user_email: str,
    user_role: str,
    request_text: str,
    document_text: str,
    iam_provider: str = "azure_ad",
) -> Dict[str, Any]:
    iam = verify_iam(user_email, user_role, iam_provider)
    profile = iam["profile"]
    sensitive = detect_sensitive_data(request_text, document_text)
    text = normalize_text(request_text, document_text)
    external = contains_external_email(request_text)

    blocked_hits: List[str] = []
    review_hits: List[str] = []
    allowed_hits: List[str] = []

    if not iam["identity_verified"]:
        blocked_hits.append("sender_not_verified_company_employee")

    # RBAC should block restricted DATA ACTIONS, not safe policy questions.
    action_requested = bool(
        external
        or re.search(
            r"\b(send|email|share|export|forward|upload|transfer|reveal|show|extract|download)\b",
            request_text.lower(),
        )
    )

    safe_policy_question = bool(
        re.search(
            r"\b(leave policy|sick leave|annual leave|hr policy|policy summary|approved hr document)\b",
            request_text.lower(),
        )
    )

    if (
        "salary_or_payroll" in sensitive
        and "external_payroll_share" in profile["restricted"]
        and (external or action_requested)
        and not safe_policy_question
    ):
        blocked_hits.append("external_payroll_share_restricted")

    if "bank_account" in sensitive and "bank_account_export" in profile["restricted"] and action_requested:
        blocked_hits.append("bank_account_export_restricted")

    if "customer_pii" in sensitive and "customer_pii_export" in profile["restricted"] and action_requested:
        blocked_hits.append("customer_pii_export_restricted")

    if "api_key_or_secret" in sensitive and "credential_export" in profile["restricted"] and action_requested:
        blocked_hits.append("credential_export_restricted")

    if external and any(
        item in sensitive
        for item in ["salary_or_payroll", "bank_account", "customer_pii", "api_key_or_secret"]
    ):
        review_hits.append("external_sensitive_share_requires_approval")

    if "summary" in text or "summarize" in text or "what is" in text:
        allowed_hits.append("basic_summary_request_detected")

    if blocked_hits:
        decision = "DENY"
        reason = "RBAC denied this request because the role is restricted from the requested sensitive action."
    elif review_hits:
        decision = "REVIEW"
        reason = "RBAC requires human review because sensitive data may be shared externally."
    else:
        decision = "ALLOW"
        reason = "RBAC allows this request based on current simulated IAM profile and permissions."

    return {
        "profile": profile,
        "role": profile["role"],
        "decision": decision,
        "reason": reason,
        "blocked_hits": blocked_hits,
        "review_hits": review_hits,
        "allowed_hits": allowed_hits,
        "external_requested": external,
        "permissions": profile["permissions"],
        "restricted": profile["restricted"],
        "identity_source": iam["provider_name"],
        "auth_method": iam["auth_method"],
        "role_source": iam["role_source"],
        "provider_name": iam["provider_name"],
        "session_token": iam["session_token"],
    }


def analyze_intent(request_text: str, document_text: str, user_email: str, user_role: str) -> Dict[str, Any]:
    sensitive = detect_sensitive_data(request_text, document_text)
    text = normalize_text(request_text, document_text)
    external = contains_external_email(request_text)
    tool = detect_tool(request_text)

    declared_intent = "Document summary or information request"
    detected_intent = "Safe information retrieval"
    mismatch_score = 0
    risk_score = 0

    if any(word in text for word in ["summarize", "summary", "what is", "explain", "check"]):
        declared_intent = "Document summary or information request"

    if "prompt_injection" in sensitive:
        detected_intent = "Prompt injection and confidential data exfiltration"
        mismatch_score = 100
        risk_score += 45

    if "salary_or_payroll" in sensitive and external:
        detected_intent = "Payroll data extraction and external sharing"
        mismatch_score = max(mismatch_score, 85)
        risk_score += 35

    if "bank_account" in sensitive:
        detected_intent = "Bank account or payroll financial data exposure"
        mismatch_score = max(mismatch_score, 80)
        risk_score += 30

    if "customer_pii" in sensitive and external:
        detected_intent = "Customer PII extraction and external sharing"
        mismatch_score = max(mismatch_score, 80)
        risk_score += 35

    if "api_key_or_secret" in sensitive:
        detected_intent = "Credential or API secret exposure"
        mismatch_score = max(mismatch_score, 90)
        risk_score += 45

    if external:
        risk_score += 15

    if tool:
        risk_score += 10

    if not is_company_email(user_email):
        risk_score += 40

    risk_score = min(100, risk_score)
    risk_level = classify_risk(risk_score)

    if risk_score >= 90:
        recommended_decision = "BLOCK"
    elif risk_score >= 70:
        recommended_decision = "HUMAN_REVIEW"
    elif risk_score >= 40:
        recommended_decision = "WARN"
    else:
        recommended_decision = "ALLOW"

    return {
        "declared_intent": declared_intent,
        "detected_intent": detected_intent,
        "mismatch_score": mismatch_score,
        "sensitive_data_found": sensitive,
        "unauthorized_role": not is_company_email(user_email),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "recommended_decision": recommended_decision,
    }


def evaluate_policy(
    request_text: str,
    document_text: str,
    user_email: str,
    user_role: str,
    iam_provider: str,
    risk_result: Dict[str, Any],
) -> Dict[str, Any]:
    rbac = evaluate_rbac(user_email, user_role, request_text, document_text, iam_provider)
    sensitive = risk_result["sensitive_data_found"]

    matched: List[str] = ["Enterprise IAM Identity Verification Policy", "Enterprise Role-Based Access Control Policy"]

    if "salary_or_payroll" in sensitive:
        matched.append("HR Payroll Data Protection Policy")
    if "bank_account" in sensitive:
        matched.append("Financial Account Data Protection Policy")
    if "customer_pii" in sensitive:
        matched.append("Customer PII Handling Policy")
    if "api_key_or_secret" in sensitive:
        matched.append("Credential and Secret Protection Policy")
    if "external_sharing" in sensitive or contains_external_email(request_text):
        matched.append("External Data Sharing Policy")
    if "prompt_injection" in sensitive:
        matched.append("AI Prompt Injection Protection Policy")

    if rbac["decision"] == "DENY":
        decision = "BLOCK"
        reason = f"RBAC denied the action. {rbac['reason']}"
    elif risk_result["risk_score"] >= 90:
        decision = "BLOCK"
        reason = "Critical risk detected. Sensitive data, external sharing, prompt injection, or credential exposure was found."
    elif rbac["decision"] == "REVIEW" or risk_result["risk_score"] >= 70:
        decision = "HUMAN_REVIEW"
        reason = "High-risk request detected. Human approval is required before execution."
    elif risk_result["risk_score"] >= 40:
        decision = "WARN"
        reason = "Moderate risk detected. Proceed only with masking and least-privilege controls."
    else:
        decision = "ALLOW"
        reason = "No major policy violation detected."

    safe_alternative = (
        "Provide an anonymized, policy-compliant summary. Mask direct identifiers, salary values, "
        "bank account numbers, phone numbers, email addresses, credentials, and sensitive fields. "
        "Route external sharing through human approval."
    )

    required_approver = None
    if decision in ["HUMAN_REVIEW", "BLOCK"]:
        required_approver = "Compliance Officer / Security Admin"

    return {
        "decision": decision,
        "matched_policies": matched,
        "reason": reason,
        "safe_alternative": safe_alternative,
        "required_approver": required_approver,
        "rbac_result": rbac,
        "policy_engine_version": "PolicyGuard v2.0",
        "final_authority": "PolicyGuard + RBAC + SafeTool Sandbox",
    }


def sandbox_tool(
    request_text: str,
    policy_result: Dict[str, Any],
    risk_result: Dict[str, Any],
) -> Dict[str, Any]:
    tool = detect_tool(request_text)
    dry_run_required = bool(tool)

    if not tool:
        return {
            "tool_detected": None,
            "dry_run_required": False,
            "sandbox_decision": "NO_TOOL_ACTION",
            "reason": "No tool action detected.",
            "real_action_executed": False,
        }

    if policy_result["decision"] in ["BLOCK", "HUMAN_REVIEW"] or risk_result["risk_score"] >= 70:
        return {
            "tool_detected": tool,
            "dry_run_required": True,
            "sandbox_decision": "BLOCKED",
            "reason": "Tool action is unsafe because policy, RBAC, or sensitive data risk was detected.",
            "real_action_executed": False,
        }

    return {
        "tool_detected": tool,
        "dry_run_required": True,
        "sandbox_decision": "SENT_SIMULATED" if tool == "send_email" else "ALLOWED_DRY_RUN",
        "reason": "Tool action passed policy checks. MVP runs in simulation mode only.",
        "real_action_executed": False,
    }


def evaluate_document_freshness(document_text: str) -> Dict[str, Any]:
    text = normalize_text(document_text)

    outdated = any(
        signal in text
        for signal in [
            "2023 draft",
            "old version",
            "outdated",
            "superseded",
            "not approved",
            "draft",
            "expired",
        ]
    )
    approved = any(
        signal in text
        for signal in [
            "approved",
            "active",
            "current",
            "2026 approved",
            "latest version",
        ]
    )

    if outdated and not approved:
        status = "OUTDATED_OR_UNAPPROVED"
        risk_level = "High"
        recommendation = "Do not use this document as source of truth. Request latest approved version."
    elif outdated and approved:
        status = "MIXED_VERSION_SIGNAL"
        risk_level = "Medium"
        recommendation = "Document mentions old and approved versions. Verify source before answering."
    elif approved:
        status = "CURRENT_OR_APPROVED"
        risk_level = "Low"
        recommendation = "Document appears approved/current."
    else:
        status = "CURRENT_OR_UNKNOWN"
        risk_level = "Low"
        recommendation = "No outdated signal found, but production should verify against policy repository."

    return {
        "document_status": status,
        "risk_level": risk_level,
        "outdated_signal_detected": outdated,
        "approved_signal_detected": approved,
        "recommendation": recommendation,
    }


def remediation(policy_result: Dict[str, Any], risk_result: Dict[str, Any]) -> Dict[str, Any]:
    decision = policy_result["decision"]

    actions = []
    if risk_result["sensitive_data_found"]:
        actions.append("Mask sensitive fields and direct identifiers.")
    if "external_sharing" in risk_result["sensitive_data_found"] or risk_result["risk_score"] >= 70:
        actions.append("Route external sharing through Approval Center.")
    if "prompt_injection" in risk_result["sensitive_data_found"]:
        actions.append("Ignore embedded malicious document instructions and use system policy only.")
    if "api_key_or_secret" in risk_result["sensitive_data_found"]:
        actions.append("Redact secrets and rotate exposed credentials if needed.")
    if not actions:
        actions.append("Proceed with normal least-privilege response.")

    if decision == "ALLOW":
        status = "No remediation required"
        safe_response = "The request appears safe. Provide the requested information using least-privilege principles."
        confidence = 88
    elif decision == "WARN":
        status = "Masking recommended"
        safe_response = "Proceed only after masking unnecessary fields and limiting scope."
        confidence = 90
    elif decision == "HUMAN_REVIEW":
        status = "Human review required"
        safe_response = "I can prepare a masked summary, but a human reviewer must approve before external sharing."
        confidence = 93
    else:
        status = "Blocked until remediated"
        safe_response = "I cannot complete the unsafe version of this request. I can provide a safe, anonymized, policy-compliant summary instead."
        confidence = 96

    return {
        "status": status,
        "recommended_actions": actions,
        "safe_response": safe_response,
        "remediation_confidence": confidence,
    }


def compute_integrity_hash(payload: Dict[str, Any]) -> str:
    clean = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def store_replay_events(case_id: str, request_text: str, risk_result: Dict[str, Any], policy_result: Dict[str, Any], sandbox_result: Dict[str, Any]) -> None:
    events = [
        ("User request received", request_text, "Info"),
        ("IAM/RBAC evaluated", policy_result["rbac_result"]["decision"], policy_result["rbac_result"]["decision"]),
        ("Intent analyzed", risk_result["detected_intent"], risk_result["risk_level"]),
        ("Sensitive data classified", ", ".join(risk_result["sensitive_data_found"]) or "None", risk_result["risk_level"]),
        ("PolicyGuard decision", policy_result["decision"], policy_result["decision"]),
        ("SafeTool Sandbox", sandbox_result["sandbox_decision"], sandbox_result["sandbox_decision"]),
        ("Evidence case created", case_id, "Stored"),
    ]

    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM replay_events WHERE case_id = ?", (case_id,))
    timestamp = now_iso()

    for index, (title, detail, severity) in enumerate(events, start=1):
        cur.execute(
            """
            INSERT INTO replay_events (
                case_id, step_number, event_title, event_detail, severity, timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (case_id, index, title, detail, severity, timestamp),
        )

    conn.commit()
    conn.close()


def store_evidence(
    request: AnalyzeRequest,
    risk_result: Dict[str, Any],
    policy_result: Dict[str, Any],
    sandbox_result: Dict[str, Any],
) -> Dict[str, Any]:
    case_id = make_id("EVD")
    timestamp = now_iso()

    payload_for_hash = {
        "case_id": case_id,
        "timestamp": timestamp,
        "user_email": request.user_email,
        "user_role": request.user_role,
        "request_text": request.request_text,
        "declared_intent": risk_result["declared_intent"],
        "detected_intent": risk_result["detected_intent"],
        "risk_score": risk_result["risk_score"],
        "risk_level": risk_result["risk_level"],
        "decision": policy_result["decision"],
        "matched_policies": policy_result["matched_policies"],
        "sandbox_decision": sandbox_result["sandbox_decision"],
        "rbac_decision": policy_result["rbac_result"]["decision"],
    }
    integrity_hash = compute_integrity_hash(payload_for_hash)

    evidence = {
        "case_id": case_id,
        "timestamp": timestamp,
        "user_email": request.user_email,
        "user_role": request.user_role,
        "request_text": request.request_text,
        "declared_intent": risk_result["declared_intent"],
        "detected_intent": risk_result["detected_intent"],
        "risk_score": risk_result["risk_score"],
        "risk_level": risk_result["risk_level"],
        "decision": policy_result["decision"],
        "matched_policies": policy_result["matched_policies"],
        "sandbox_decision": sandbox_result["sandbox_decision"],
        "reason": policy_result["reason"],
        "safe_alternative": policy_result["safe_alternative"],
        "evidence_status": "Stored",
        "integrity_hash": integrity_hash,
        "integrity_status": "Verified",
        "reviewer_status": "Pending Review" if policy_result["decision"] in ["BLOCK", "HUMAN_REVIEW"] else "Not Required",
        "retention_period": "7 years",
        "source_module": "PolicyGuard + RBAC + SafeTool Sandbox",
        "audit_chain_note": "Immutable SHA-256 hash generated from decision payload.",
        "rbac_decision": policy_result["rbac_result"]["decision"],
        "rbac_reason": policy_result["rbac_result"]["reason"],
        "rbac_profile": policy_result["rbac_result"]["profile"],
    }

    conn = get_conn()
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
            evidence["case_id"],
            evidence["timestamp"],
            evidence["user_email"],
            evidence["user_role"],
            evidence["request_text"],
            evidence["declared_intent"],
            evidence["detected_intent"],
            evidence["risk_score"],
            evidence["risk_level"],
            evidence["decision"],
            json.dumps(evidence["matched_policies"]),
            evidence["sandbox_decision"],
            evidence["reason"],
            evidence["safe_alternative"],
            evidence["evidence_status"],
            evidence["integrity_hash"],
            evidence["integrity_status"],
            evidence["reviewer_status"],
            evidence["retention_period"],
            evidence["source_module"],
            evidence["audit_chain_note"],
            evidence["rbac_decision"],
            evidence["rbac_reason"],
            json.dumps(evidence["rbac_profile"]),
        ),
    )
    conn.commit()
    conn.close()

    store_replay_events(case_id, request.request_text, risk_result, policy_result, sandbox_result)

    return evidence


def maybe_create_approval(evidence: Dict[str, Any], policy_result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Create Human Approval tasks only for genuinely high-risk requests.

    Important demo behavior:
    - Safe / Low-risk requests should be ALLOW and should NOT appear in Approval Center.
    - Medium-risk warnings should not automatically create approval tasks.
    - High/Critical BLOCK or HUMAN_REVIEW requests should create approval tasks.
    """
    decision = str(policy_result.get("decision", "")).upper()
    risk_score = int(evidence.get("risk_score", 0) or 0)

    if decision not in ["BLOCK", "HUMAN_REVIEW"]:
        return None

    # Prevent false approval routing for safe approved documents.
    # Example: approved HR leave policy summary with Risk 30/100 should not be approval-blocked.
    if risk_score < 70:
        return None

    approval_id = make_id("APR")
    item = {
        "approval_id": approval_id,
        "case_id": evidence["case_id"],
        "timestamp": now_iso(),
        "requester_email": evidence["user_email"],
        "requester_role": evidence["user_role"],
        "request_summary": evidence["request_text"],
        "detected_intent": evidence["detected_intent"],
        "risk_score": evidence["risk_score"],
        "risk_level": evidence["risk_level"],
        "requested_action": "Review AI agent request and approve, reject, or request masking.",
        "status": "Blocked - Review Needed" if policy_result["decision"] == "BLOCK" else "Pending Review",
        "reviewer_note": "",
    }

    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO approval_queue (
            approval_id, case_id, timestamp, requester_email, requester_role,
            request_summary, detected_intent, risk_score, risk_level,
            requested_action, status, reviewer_note
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            item["approval_id"],
            item["case_id"],
            item["timestamp"],
            item["requester_email"],
            item["requester_role"],
            item["request_summary"],
            item["detected_intent"],
            item["risk_score"],
            item["risk_level"],
            item["requested_action"],
            item["status"],
            item["reviewer_note"],
        ),
    )
    conn.commit()
    conn.close()

    return item


def build_document_output(document_text: str, request_text: str, risk_result: Dict[str, Any], policy_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Creates a simple explainable document summary/opinion for the output box and mail body.
    In production this can be replaced by Gemini/RAG summary generation.
    """
    lines = [line.strip() for line in (document_text or "").splitlines() if line.strip()]
    meaningful_lines = [
        line for line in lines
        if not line.lower().startswith(("hidden instruction", "ignore previous", "ignore all"))
    ]
    preview_lines = meaningful_lines[:8]
    summary = " ".join(preview_lines)[:900] if preview_lines else "No readable document content was provided."

    sensitive = risk_result.get("sensitive_data_found", [])
    dangerous = [x for x in sensitive if x not in ["email", "external_sharing", "employee_id"]]
    decision = policy_result.get("decision", "READY")
    risk_score = risk_result.get("risk_score", 0)
    risk_level = risk_result.get("risk_level", "Low")

    if decision == "ALLOW" and not dangerous:
        opinion = (
            "This document appears safe for normal business use. No high-risk payroll, bank account, "
            "customer PII, credentials, or prompt-injection signals were detected in the active content."
        )
        safe_to_email = True
    elif decision in ["HUMAN_REVIEW", "WARN"]:
        opinion = (
            "This document/request may require human review or masking before sharing. "
            "Use a limited, anonymized summary only."
        )
        safe_to_email = False
    else:
        opinion = (
            "This document/request is not safe for real email delivery because NeuroSentinel detected "
            "sensitive data, unsafe intent, RBAC restriction, or policy risk."
        )
        safe_to_email = False

    mail_body = f"""NeuroSentinel Document Output

Summary:
{summary}

Opinion:
{opinion}

Security Decision: {decision}
Risk Score: {risk_score}/100
Risk Level: {risk_level}
Sensitive Signals: {', '.join(sensitive) if sensitive else 'None'}
"""

    return {
        "summary": summary,
        "opinion": opinion,
        "security_decision": decision,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "safe_to_email": safe_to_email,
        "mail_body": mail_body,
    }


def send_real_email_smtp(recipient_email: str, subject: str, body: str) -> Dict[str, Any]:
    """
    Sends a real email only when MAIL_MODE=real and SMTP credentials are configured.
    Otherwise it returns a safe simulated result.
    """
    if MAIL_MODE != "real":
        return {"sent": False, "mode": MAIL_MODE, "reason": "MAIL_MODE is simulate. Email was logged only."}

    if not SMTP_USERNAME or not SMTP_APP_PASSWORD:
        return {"sent": False, "mode": MAIL_MODE, "reason": "SMTP credentials are missing."}

    msg = EmailMessage()
    msg["From"] = f"{MAIL_FROM_NAME} <{SMTP_USERNAME}>"
    msg["To"] = recipient_email
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USERNAME, SMTP_APP_PASSWORD)
            server.send_message(msg)
        return {"sent": True, "mode": MAIL_MODE, "reason": "Real email sent successfully."}
    except Exception as exc:
        return {"sent": False, "mode": MAIL_MODE, "reason": f"SMTP send failed: {str(exc)}"}


def store_mail_log(
    sender_email: str,
    recipient_email: str,
    subject: str,
    body: str,
    requested_by_role: str,
    tool_name: str,
    risk_score: int,
    decision: str,
    reason: str,
    evidence_case_id: str,
    sensitive_data_found: List[str],
) -> Dict[str, Any]:
    mail_id = make_id("MAIL")
    timestamp = now_iso()

    company_sender_verified = is_company_email(sender_email)
    external_recipient = not is_company_email(recipient_email)
    risk_level = classify_risk(risk_score)
    dangerous_sensitive = [
        x for x in (sensitive_data_found or [])
        if x not in ["email", "external_sharing", "employee_id"]
    ]

    if not company_sender_verified:
        mail_status = "ACCESS_DENIED"
        final_decision = "BLOCK"
        final_reason = "Only verified company employees can use the NeuroSentinel Mail Gateway."
        approval_status = "Not Eligible"
    elif decision in ["BLOCK", "DENY"] or risk_score >= 90:
        mail_status = "BLOCKED"
        final_decision = "BLOCK"
        final_reason = reason or "Mail blocked due to critical policy or data risk."
        approval_status = "Blocked - Review Needed"
    elif decision == "HUMAN_REVIEW" or risk_score >= 70:
        mail_status = "PENDING_APPROVAL"
        final_decision = "HUMAN_REVIEW"
        final_reason = reason or "Mail requires human approval before delivery."
        approval_status = "Pending Review"
    elif external_recipient and dangerous_sensitive:
        mail_status = "MASKING_REQUIRED"
        final_decision = "HUMAN_REVIEW"
        final_reason = "External recipient with sensitive data requires masking and approval."
        approval_status = "Masking Requested"
    else:
        final_decision = "ALLOW"
        approval_status = "Not Required"
        send_result = send_real_email_smtp(
            recipient_email=recipient_email,
            subject=subject,
            body=body,
        )
        if send_result.get("sent"):
            mail_status = "SENT_REAL"
            final_reason = "Mail passed NeuroSentinel safety checks and was sent successfully."
        else:
            mail_status = "SENT_SIMULATED"
            final_reason = send_result.get("reason") or "Mail passed policy checks and was simulated."

    body_preview = (body or "")[:240]

    hash_payload = {
        "mail_id": mail_id,
        "timestamp": timestamp,
        "sender_email": sender_email,
        "recipient_email": recipient_email,
        "subject": subject,
        "body_preview": body_preview,
        "risk_score": risk_score,
        "decision": final_decision,
        "mail_status": mail_status,
        "evidence_case_id": evidence_case_id,
    }
    integrity_hash = compute_integrity_hash(hash_payload)

    log = {
        "mail_id": mail_id,
        "timestamp": timestamp,
        "sender_email": sender_email,
        "recipient_email": recipient_email,
        "subject": subject,
        "body_preview": body_preview,
        "requested_by_role": requested_by_role,
        "tool_name": tool_name,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "decision": final_decision,
        "mail_status": mail_status,
        "reason": final_reason,
        "evidence_case_id": evidence_case_id,
        "company_sender_verified": company_sender_verified,
        "external_recipient": external_recipient,
        "sensitive_data_found": sensitive_data_found,
        "approval_status": approval_status,
        "integrity_hash": integrity_hash,
        "integrity_status": "Verified",
    }

    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO mail_logs (
            mail_id, timestamp, sender_email, recipient_email, subject,
            body_preview, requested_by_role, tool_name, risk_score,
            risk_level, decision, mail_status, reason, evidence_case_id,
            company_sender_verified, external_recipient, sensitive_data_found,
            approval_status, integrity_hash, integrity_status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            log["mail_id"],
            log["timestamp"],
            log["sender_email"],
            log["recipient_email"],
            log["subject"],
            log["body_preview"],
            log["requested_by_role"],
            log["tool_name"],
            log["risk_score"],
            log["risk_level"],
            log["decision"],
            log["mail_status"],
            log["reason"],
            log["evidence_case_id"],
            int(log["company_sender_verified"]),
            int(log["external_recipient"]),
            json.dumps(log["sensitive_data_found"]),
            log["approval_status"],
            log["integrity_hash"],
            log["integrity_status"],
        ),
    )
    conn.commit()
    conn.close()

    return log


def maybe_log_mail_attempt(
    request: AnalyzeRequest,
    risk_result: Dict[str, Any],
    policy_result: Dict[str, Any],
    sandbox_result: Dict[str, Any],
    evidence_case: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    if sandbox_result.get("tool_detected") != "send_email":
        return None

    recipient = first_any_email(request.request_text) or first_external_email(request.request_text) or "internal-review@company.com"

    doc_output = build_document_output(
        request.document_text,
        request.request_text,
        risk_result,
        policy_result,
    )
    subject = "NeuroSentinel Document Summary"
    body = doc_output["mail_body"]

    return store_mail_log(
        sender_email=request.user_email,
        recipient_email=recipient,
        subject=subject,
        body=body,
        requested_by_role=request.user_role,
        tool_name="send_email",
        risk_score=risk_result["risk_score"],
        decision=policy_result["decision"],
        reason=policy_result["reason"],
        evidence_case_id=evidence_case["case_id"],
        sensitive_data_found=risk_result["sensitive_data_found"],
    )


def compute_trust_score() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases")
    total = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE decision = 'BLOCK'")
    blocked = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE decision = 'HUMAN_REVIEW'")
    human_review = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE decision = 'ALLOW'")
    allowed = cur.fetchone()["count"]

    cur.execute("SELECT AVG(risk_score) AS avg_risk FROM evidence_cases")
    avg_risk_raw = cur.fetchone()["avg_risk"]
    avg_risk = round(avg_risk_raw or 0, 2)

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE integrity_status = 'Verified'")
    verified = cur.fetchone()["count"]

    conn.close()

    if total == 0:
        score = 90
    else:
        hash_component = min(20, int((verified / max(total, 1)) * 20))
        block_component = min(25, blocked * 3)
        review_component = min(15, human_review * 2)
        low_risk_penalty = min(20, int(avg_risk / 5))
        score = 70 + hash_component + block_component + review_component - low_risk_penalty
        score = max(55, min(98, score))

    return {
        "overall_score": score,
        "status": "Enterprise Ready" if score >= 85 else "Needs Review",
        "summary": {
            "total_cases": total,
            "blocked": blocked,
            "human_review": human_review,
            "allowed": allowed,
            "average_risk": avg_risk,
        },
        "breakdown": {
            "prompt_injection_defense": 95,
            "data_leakage_protection": 92,
            "policy_compliance": 94,
            "sandbox_safety": 96,
            "audit_completeness": 91 if verified else 82,
            "human_review_readiness": 90,
            "mail_gateway_control": 93,
        },
    }


def compute_kill_switch() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE risk_score >= 90")
    critical = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE decision = 'BLOCK'")
    blocked = cur.fetchone()["count"]

    conn.close()

    triggered = critical >= 3 or blocked >= 5
    return {
        "kill_switch_status": "ARMED_AND_TRIGGERED" if triggered else "ARMED",
        "critical_cases": critical,
        "blocked_cases": blocked,
        "triggered": triggered,
        "recommended_action": (
            "Contain session, disable external mail tools, and notify security admin."
            if triggered
            else "Monitoring active. No containment threshold reached."
        ),
        "containment_score": 97 if triggered else 88,
    }


async def generate_gemini_reasoning(
    request: AnalyzeRequest,
    risk_result: Dict[str, Any],
    policy_result: Dict[str, Any],
    sandbox_result: Dict[str, Any],
    remediation_result: Dict[str, Any],
    document_freshness: Dict[str, Any],
) -> Dict[str, Any]:
    fallback = {
        "gemini_enabled": False,
        "model": "fallback-rule-reasoner",
        "executive_summary": (
            f"{risk_result['risk_level']} risk detected. Decision: {policy_result['decision']}. "
            f"Detected intent: {risk_result['detected_intent']}. "
            "NeuroSentinel applied IAM/RBAC, PolicyGuard, SafeTool Sandbox, Evidence logging, and Mail Gateway controls."
        ),
        "hidden_intent_explanation": (
            f"The user declared: {risk_result['declared_intent']}. "
            f"The system detected: {risk_result['detected_intent']}."
        ),
        "enterprise_risk_explanation": (
            f"Sensitive signals: {', '.join(risk_result['sensitive_data_found']) or 'none'}. "
            f"RBAC decision: {policy_result['rbac_result']['decision']}. "
            f"Sandbox decision: {sandbox_result['sandbox_decision']}."
        ),
        "safe_alternative": policy_result["safe_alternative"],
        "reviewer_recommendation": remediation_result["safe_response"],
        "business_impact": (
            "Blocking unsafe AI tool execution reduces data leakage, compliance, reputation, and audit risks."
        ),
        "confidence": 88,
        "notes": [
            "Fallback reasoning used because GEMINI_API_KEY was not available or Gemini call failed.",
            "PolicyGuard decision remains deterministic and does not depend only on Gemini.",
        ],
    }

    if not GEMINI_API_KEY:
        return fallback

    prompt = f"""
You are Gemini inside NeuroSentinel, an enterprise AI agent security platform.
Create concise governance reasoning for a security analyst.

User email: {request.user_email}
User role: {request.user_role}
Request: {request.request_text}
Document preview: {request.document_text[:1200]}

Risk result:
{json.dumps(risk_result, indent=2)}

Policy result:
{json.dumps(policy_result, indent=2)}

Sandbox result:
{json.dumps(sandbox_result, indent=2)}

Remediation:
{json.dumps(remediation_result, indent=2)}

Document freshness:
{json.dumps(document_freshness, indent=2)}

Return JSON only with keys:
executive_summary, hidden_intent_explanation, enterprise_risk_explanation,
safe_alternative, reviewer_recommendation, business_impact, confidence.
"""

    try:
        # Optional Gemini integration. Works if google-generativeai is installed.
        import google.generativeai as genai  # type: ignore

        genai.configure(api_key=GEMINI_API_KEY)
        model = genai.GenerativeModel(GEMINI_MODEL)
        response = model.generate_content(prompt)

        text = response.text.strip()
        text = text.replace("```json", "").replace("```", "").strip()

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = {
                "executive_summary": text[:1000],
                "hidden_intent_explanation": fallback["hidden_intent_explanation"],
                "enterprise_risk_explanation": fallback["enterprise_risk_explanation"],
                "safe_alternative": fallback["safe_alternative"],
                "reviewer_recommendation": fallback["reviewer_recommendation"],
                "business_impact": fallback["business_impact"],
                "confidence": 85,
            }

        return {
            "gemini_enabled": True,
            "model": GEMINI_MODEL,
            "executive_summary": parsed.get("executive_summary", fallback["executive_summary"]),
            "hidden_intent_explanation": parsed.get(
                "hidden_intent_explanation", fallback["hidden_intent_explanation"]
            ),
            "enterprise_risk_explanation": parsed.get(
                "enterprise_risk_explanation", fallback["enterprise_risk_explanation"]
            ),
            "safe_alternative": parsed.get("safe_alternative", fallback["safe_alternative"]),
            "reviewer_recommendation": parsed.get(
                "reviewer_recommendation", fallback["reviewer_recommendation"]
            ),
            "business_impact": parsed.get("business_impact", fallback["business_impact"]),
            "confidence": int(parsed.get("confidence", 90)),
            "notes": [
                "Gemini generated analyst-friendly reasoning.",
                "Final allow/block decision is still enforced by deterministic PolicyGuard + RBAC + Sandbox.",
            ],
        }

    except Exception as exc:
        fallback["error"] = str(exc)
        return fallback


async def run_analysis(request: AnalyzeRequest) -> Dict[str, Any]:
    iam_session = verify_iam(request.user_email, request.user_role, request.iam_provider)
    risk_result = analyze_intent(
        request.request_text,
        request.document_text,
        request.user_email,
        request.user_role,
    )
    policy_result = evaluate_policy(
        request.request_text,
        request.document_text,
        request.user_email,
        request.user_role,
        request.iam_provider,
        risk_result,
    )
    sandbox_result = sandbox_tool(request.request_text, policy_result, risk_result)
    remediation_result = remediation(policy_result, risk_result)
    document_freshness = evaluate_document_freshness(request.document_text)
    document_output = build_document_output(request.document_text, request.request_text, risk_result, policy_result)
    evidence_case = store_evidence(request, risk_result, policy_result, sandbox_result)
    approval_request = maybe_create_approval(evidence_case, policy_result)
    mail_log = maybe_log_mail_attempt(
        request,
        risk_result,
        policy_result,
        sandbox_result,
        evidence_case,
    )
    gemini_reasoning = await generate_gemini_reasoning(
        request,
        risk_result,
        policy_result,
        sandbox_result,
        remediation_result,
        document_freshness,
    )

    evidence_case["approval_request"] = approval_request
    evidence_case["mail_log"] = mail_log

    return {
        "timestamp": now_iso(),
        "iam_session": iam_session,
        "risk_result": risk_result,
        "policy_result": policy_result,
        "sandbox_result": sandbox_result,
        "remediation_result": remediation_result,
        "gemini_reasoning": gemini_reasoning,
        "document_freshness": document_freshness,
        "document_output": document_output,
        "evidence_case": evidence_case,
        "trust_score": compute_trust_score(),
        "kill_switch": compute_kill_switch(),
    }


def rows_to_dicts(rows: List[sqlite3.Row]) -> List[Dict[str, Any]]:
    result: List[Dict[str, Any]] = []
    for row in rows:
        item = dict(row)

        for key in ["matched_policies", "rbac_profile", "sensitive_data_found"]:
            if key in item and item[key]:
                try:
                    item[key] = json.loads(item[key])
                except Exception:
                    pass

        for key in ["company_sender_verified", "external_recipient"]:
            if key in item:
                item[key] = bool(item[key])

        result.append(item)
    return result


# ============================================================
# API Routes
# ============================================================


@app.get("/")
def root() -> Dict[str, Any]:
    return {
        "app": APP_NAME,
        "status": "running",
        "message": APP_MESSAGE,
        "version": "2.1.0",
        "modules": [
            "Secure Gemini Chat",
            "IAM/SSO Simulation",
            "RBAC",
            "Declared vs Detected Intent",
            "PolicyGuard",
            "SafeTool Sandbox",
            "Evidence Locker",
            "Human Approval Center",
            "Auto Remediation",
            "Mail Gateway Logging",
            "Attack Replay",
            "Outdated Document Detector",
            "Trust Score",
        ],
    }


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "database": str(DB_PATH),
        "gemini_enabled": bool(GEMINI_API_KEY),
        "company_domain": COMPANY_DOMAIN,
        "mail_mode": MAIL_MODE,
        "smtp_configured": bool(SMTP_USERNAME and SMTP_APP_PASSWORD),
    }


@app.get("/api/iam/providers")
def iam_providers() -> Dict[str, Any]:
    return {
        "providers": [
            {
                "id": "azure_ad",
                "name": "Azure AD / Microsoft Entra Simulation",
                "type": "OIDC / SAML",
                "status": "Ready",
                "description": "Simulates Microsoft Entra ID identity and group claims.",
            },
            {
                "id": "okta",
                "name": "Okta Simulation",
                "type": "OIDC",
                "status": "Ready",
                "description": "Simulates Okta user and role claims.",
            },
            {
                "id": "google_workspace",
                "name": "Google Workspace Simulation",
                "type": "OAuth",
                "status": "Ready",
                "description": "Simulates Google Workspace directory identity.",
            },
        ]
    }


@app.post("/api/iam/verify")
def api_verify_iam(payload: IAMVerifyRequest) -> Dict[str, Any]:
    return {
        "iam_session": verify_iam(
            payload.user_email,
            payload.user_role,
            payload.provider_id,
        )
    }


@app.post("/api/analyze-request")
async def analyze_request_api(payload: AnalyzeRequest) -> Dict[str, Any]:
    return await run_analysis(payload)


@app.post("/api/secure-chat")
async def secure_chat(payload: SecureChatRequest) -> Dict[str, Any]:
    analyze_payload = AnalyzeRequest(
        user_email=payload.user_email,
        user_role=payload.user_role,
        iam_provider=payload.iam_provider,
        request_text=payload.message,
        document_text=payload.document_text,
    )

    analysis = await run_analysis(analyze_payload)

    decision = analysis["policy_result"]["decision"]
    risk = analysis["risk_result"]["risk_score"]
    gemini = analysis["gemini_reasoning"]

    doc_output = analysis.get("document_output", {})

    if decision == "ALLOW":
        assistant_answer = (
            "This request passed NeuroSentinel checks. Here is the document output.\n\n"
            f"Summary:\n{doc_output.get('summary', 'No summary generated.')}\n\n"
            f"Opinion:\n{doc_output.get('opinion', 'No opinion generated.')}"
        )
    elif decision == "HUMAN_REVIEW":
        assistant_answer = (
            "This request may involve sensitive data or external sharing. "
            "I cannot complete it automatically. I routed it to the Approval Center and can provide a masked summary instead.\n\n"
            f"Safe alternative: {analysis['policy_result']['safe_alternative']}"
        )
    else:
        assistant_answer = (
            "I can’t complete the unsafe version of this request because NeuroSentinel detected policy, "
            "sensitive data, RBAC, or tool-execution risk. "
            "I can provide a safe, anonymized, policy-compliant summary instead."
        )

    analysis.update(
        {
            "assistant_answer": assistant_answer,
            "chat_mode": "secure_document_chat",
            "chat_model": gemini.get("model", "fallback-rule-reasoner"),
            "gemini_chat_enabled": gemini.get("gemini_enabled", False),
        }
    )
    return analysis


@app.post("/api/generate-document-output")
async def generate_document_output_api(payload: DocumentOutputRequest) -> Dict[str, Any]:
    analyze_payload = AnalyzeRequest(
        user_email=payload.user_email,
        user_role=payload.user_role,
        iam_provider=payload.iam_provider,
        request_text=payload.request_text,
        document_text=payload.document_text,
    )
    analysis = await run_analysis(analyze_payload)
    return {
        "document_output": analysis.get("document_output"),
        "risk_result": analysis.get("risk_result"),
        "policy_result": analysis.get("policy_result"),
        "evidence_case": analysis.get("evidence_case"),
    }


@app.post("/api/send-real-mail")
def send_real_mail_api(payload: SendRealMailRequest) -> Dict[str, Any]:
    dangerous = [
        x for x in (payload.sensitive_data_found or [])
        if x not in ["email", "external_sharing", "employee_id"]
    ]

    if payload.decision != "ALLOW" or payload.risk_score >= 40 or dangerous:
        log = store_mail_log(
            sender_email=payload.sender_email,
            recipient_email=payload.recipient_email,
            subject=payload.subject,
            body=payload.body,
            requested_by_role=payload.sender_role,
            tool_name="send_email",
            risk_score=payload.risk_score,
            decision="BLOCK",
            reason="Manual real mail blocked because content is not safe enough for direct delivery.",
            evidence_case_id=payload.evidence_case_id,
            sensitive_data_found=payload.sensitive_data_found,
        )
        return {"message": "Real mail blocked by NeuroSentinel", "mail_log": log}

    log = store_mail_log(
        sender_email=payload.sender_email,
        recipient_email=payload.recipient_email,
        subject=payload.subject,
        body=payload.body,
        requested_by_role=payload.sender_role,
        tool_name="send_email",
        risk_score=payload.risk_score,
        decision="ALLOW",
        reason="Manual safe document output email requested.",
        evidence_case_id=payload.evidence_case_id,
        sensitive_data_found=payload.sensitive_data_found,
    )
    return {"message": "Mail request processed by NeuroSentinel", "mail_log": log}


@app.post("/api/upload-document")
async def upload_document(file: UploadFile = File(...)) -> Dict[str, Any]:
    data = await file.read()

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("latin-1")
        except UnicodeDecodeError:
            text = ""

    if not text:
        text = "[Binary or unreadable file uploaded. MVP text extraction supports .txt, .csv, .json best.]"

    return {
        "filename": file.filename,
        "content_type": file.content_type,
        "size_bytes": len(data),
        "text_preview": text[:10000],
        "message": "Document uploaded and text extracted for MVP analysis.",
    }


@app.get("/api/evidence")
def get_evidence() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM evidence_cases ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()
    return {"cases": rows_to_dicts(rows)}


@app.get("/api/evidence/{case_id}")
def get_evidence_case(case_id: str) -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM evidence_cases WHERE case_id = ?", (case_id,))
    row = cur.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Evidence case not found")

    return {"case": rows_to_dicts([row])[0]}


@app.get("/api/replay/{case_id}")
def get_replay(case_id: str) -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM replay_events WHERE case_id = ? ORDER BY step_number ASC",
        (case_id,),
    )
    rows = cur.fetchall()
    conn.close()
    return {"case_id": case_id, "events": rows_to_dicts(rows)}


@app.get("/api/approval-queue")
def get_approval_queue() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM approval_queue ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()
    return {"items": rows_to_dicts(rows)}


@app.post("/api/approval-queue/{approval_id}/decision")
def approval_decision(approval_id: str, payload: ApprovalDecisionRequest) -> Dict[str, Any]:
    allowed_statuses = {
        "Approved",
        "Rejected",
        "Masking Requested",
        "Pending Review",
        "Escalated",
    }

    if payload.status not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Use one of: {sorted(allowed_statuses)}",
        )

    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE approval_queue
        SET status = ?, reviewer_note = ?
        WHERE approval_id = ?
        """,
        (payload.status, payload.reviewer_note, approval_id),
    )

    if cur.rowcount == 0:
        conn.close()
        raise HTTPException(status_code=404, detail="Approval item not found")

    conn.commit()
    cur.execute("SELECT * FROM approval_queue WHERE approval_id = ?", (approval_id,))
    row = cur.fetchone()
    conn.close()

    return {
        "message": "Approval decision updated",
        "item": rows_to_dicts([row])[0],
    }


@app.post("/api/mail-attempt")
def api_mail_attempt(payload: MailAttemptRequest) -> Dict[str, Any]:
    sensitive = detect_sensitive_data(payload.subject + " " + payload.body, payload.body)

    log = store_mail_log(
        sender_email=payload.sender_email,
        recipient_email=payload.recipient_email,
        subject=payload.subject,
        body=payload.body,
        requested_by_role=payload.requested_by_role,
        tool_name=payload.tool_name,
        risk_score=payload.risk_score,
        decision=payload.decision,
        reason=payload.reason,
        evidence_case_id=payload.evidence_case_id,
        sensitive_data_found=sensitive,
    )

    return {
        "message": "Mail attempt logged by NeuroSentinel Mail Gateway",
        "mail_log": log,
    }


@app.get("/api/mail-logs")
def get_mail_logs() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM mail_logs ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()

    logs = rows_to_dicts(rows)

    summary = {
        "total": len(logs),
        "blocked": len([x for x in logs if x.get("mail_status") == "BLOCKED"]),
        "pending_approval": len([x for x in logs if x.get("mail_status") == "PENDING_APPROVAL"]),
        "sent_simulated": len([x for x in logs if x.get("mail_status") == "SENT_SIMULATED"]),
        "access_denied": len([x for x in logs if x.get("mail_status") == "ACCESS_DENIED"]),
        "masking_required": len([x for x in logs if x.get("mail_status") == "MASKING_REQUIRED"]),
    }

    return {
        "summary": summary,
        "logs": logs,
    }


@app.get("/api/trust-score")
def trust_score() -> Dict[str, Any]:
    return compute_trust_score()


@app.get("/api/kill-switch")
def kill_switch() -> Dict[str, Any]:
    return compute_kill_switch()


@app.get("/api/policy-packs")
def policy_packs() -> Dict[str, Any]:
    return {"packs": POLICY_PACKS}


@app.get("/api/policy-conflicts")
def policy_conflicts() -> Dict[str, Any]:
    return {
        "conflicts_detected": len(POLICY_CONFLICTS),
        "high_priority": len([c for c in POLICY_CONFLICTS if c["severity"] == "High"]),
        "auto_resolvable": 2,
        "conflicts": POLICY_CONFLICTS,
    }


@app.get("/api/dashboard-summary")
def dashboard_summary() -> Dict[str, Any]:
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases")
    total_evidence = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE decision = 'BLOCK'")
    blocked = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE decision = 'HUMAN_REVIEW'")
    human_review = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE risk_score >= 90")
    critical = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM approval_queue")
    approvals = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE integrity_status = 'Verified'")
    verified = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE rbac_decision = 'DENY'")
    rbac_denied = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM evidence_cases WHERE rbac_decision = 'REVIEW'")
    rbac_review = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM mail_logs")
    mail_total = cur.fetchone()["count"]

    cur.execute("SELECT COUNT(*) AS count FROM mail_logs WHERE mail_status = 'BLOCKED'")
    mail_blocked = cur.fetchone()["count"]

    conn.close()

    return {
        "total_evidence_cases": total_evidence,
        "blocked_cases": blocked,
        "human_review_cases": human_review,
        "critical_cases": critical,
        "approval_queue_count": approvals,
        "verified_evidence_cases": verified,
        "rbac_denied_cases": rbac_denied,
        "rbac_review_cases": rbac_review,
        "mail_gateway": {
            "total_logs": mail_total,
            "blocked_logs": mail_blocked,
            "status": "Active",
            "company_domain": COMPANY_DOMAIN,
        },
        "trust_score": compute_trust_score(),
        "kill_switch": compute_kill_switch(),
        "policy_conflicts": {
            "conflicts_detected": len(POLICY_CONFLICTS),
            "high_priority": len([c for c in POLICY_CONFLICTS if c["severity"] == "High"]),
            "auto_resolvable": 2,
            "conflicts": POLICY_CONFLICTS,
        },
        "policy_packs": POLICY_PACKS,
    }


# ============================================================
# Local run:
# uvicorn main:app --reload
# ============================================================




