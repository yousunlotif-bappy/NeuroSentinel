from datetime import datetime
import uuid

from rbac_engine import get_profile_by_email


IAM_PROVIDERS = [
    {
        "id": "azure_ad",
        "name": "Azure AD Simulation",
        "type": "OIDC / SAML",
        "status": "Ready",
        "description": "Simulates Microsoft Entra ID / Azure AD verified enterprise identity claims.",
    },
    {
        "id": "okta",
        "name": "Okta Simulation",
        "type": "OIDC / SAML",
        "status": "Ready",
        "description": "Simulates Okta SSO identity and role claims.",
    },
    {
        "id": "google_workspace",
        "name": "Google Workspace Simulation",
        "type": "OIDC",
        "status": "Ready",
        "description": "Simulates Google Workspace identity claims for enterprise users.",
    },
    {
        "id": "ldap",
        "name": "LDAP / Active Directory Simulation",
        "type": "LDAP",
        "status": "Ready",
        "description": "Simulates legacy directory-based identity and group membership.",
    },
]


def get_iam_providers() -> dict:
    return {
        "providers": IAM_PROVIDERS,
        "production_ready_note": (
            "This MVP simulates enterprise IAM providers. In production, this layer can be replaced "
            "with Okta, Azure AD / Entra ID, Google Workspace, LDAP, or any OIDC/SAML provider."
        ),
    }


def _select_provider(provider_id: str | None) -> dict:
    selected = provider_id or "azure_ad"

    for provider in IAM_PROVIDERS:
        if provider["id"] == selected:
            return provider

    return IAM_PROVIDERS[0]


def generate_iam_session(
    user_email: str,
    user_role: str = "Employee",
    provider_id: str | None = "azure_ad",
) -> dict:
    profile = get_profile_by_email(user_email, user_role)
    provider = _select_provider(provider_id)

    session_token = f"NS-IAM-{uuid.uuid4().hex[:10].upper()}"
    now = datetime.utcnow().isoformat()

    permissions = profile.get("permissions", [])
    restricted = profile.get("restricted", [])

    session_risk = "Low"

    if "external_sensitive_share" in restricted or "credential_access" in restricted:
        session_risk = "Medium"

    if profile.get("role") in ["Security Admin", "Compliance Officer"]:
        session_risk = "Privileged"

    return {
        "identity_verified": True,
        "session_status": "Verified",
        "provider_id": provider["id"],
        "provider_name": provider["name"],
        "provider_type": provider["type"],
        "auth_method": "SSO/OIDC Simulation",
        "session_token": session_token,
        "issued_at": now,
        "expires_in_minutes": 60,
        "role_source": "IAM Claims",
        "department_source": "IAM Claims",
        "permission_source": "IAM Claims",
        "session_risk": session_risk,
        "profile": {
            "name": profile.get("name"),
            "email": profile.get("email"),
            "role": profile.get("role"),
            "department": profile.get("department"),
            "permissions": permissions,
            "restricted": restricted,
        },
        "claims": {
            "sub": profile.get("email"),
            "email": profile.get("email"),
            "name": profile.get("name"),
            "role": profile.get("role"),
            "department": profile.get("department"),
            "permissions": permissions,
            "restricted": restricted,
            "iss": provider["name"],
            "aud": "NeuroSentinel",
        },
        "production_mapping": {
            "okta": "Map Okta groups to NeuroSentinel roles and permission claims.",
            "azure_ad": "Map Entra ID groups/app roles to NeuroSentinel RBAC policies.",
            "google_workspace": "Map Workspace groups to document access and AI tool permissions.",
            "ldap": "Map LDAP groups to legacy enterprise access permissions.",
        },
    }


def verify_iam_session(
    user_email: str,
    user_role: str = "Employee",
    provider_id: str | None = "azure_ad",
) -> dict:
    session = generate_iam_session(
        user_email=user_email,
        user_role=user_role,
        provider_id=provider_id,
    )

    return {
        "verified": True,
        "message": "Enterprise IAM session verified successfully.",
        "iam_session": session,
    }

