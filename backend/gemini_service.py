import os
import json
import re
from dotenv import load_dotenv

load_dotenv()


def _extract_json(text: str) -> dict:
    if not text:
        raise ValueError("Empty Gemini response")

    cleaned = text.strip()

    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?", "", cleaned, flags=re.IGNORECASE).strip()
        cleaned = re.sub(r"```$", "", cleaned).strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if match:
            return json.loads(match.group(0))
        raise


def _get_gemini_client():
    api_key = os.getenv("GEMINI_API_KEY")
    model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    if not api_key or api_key == "your_real_gemini_api_key_here":
        return None, model_name

    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        return client, model_name
    except Exception:
        return None, model_name


def _fallback_reasoning(
    request_text: str,
    document_text: str,
    risk_result: dict,
    policy_result: dict,
    sandbox_result: dict,
    remediation_result: dict,
) -> dict:
    return {
        "gemini_enabled": False,
        "model": "fallback-rule-based",
        "executive_summary": (
            "Gemini API key is missing or Gemini response failed. "
            "NeuroSentinel used deterministic rule-based governance reasoning instead."
        ),
        "hidden_intent_explanation": risk_result.get("detected_intent", "No risky hidden intent detected."),
        "enterprise_risk_explanation": policy_result.get("reason", "No major policy risk detected."),
        "safe_alternative": remediation_result.get(
            "safe_response",
            "Proceed only with policy-compliant and anonymized output.",
        ),
        "reviewer_recommendation": (
            "Security reviewer should verify data sensitivity, user role, external destination, "
            "and whether masking or approval is required."
        ),
        "business_impact": (
            "This control reduces the chance of payroll, customer PII, credentials, or confidential "
            "documents being leaked by an AI agent."
        ),
        "confidence": 82,
        "notes": [
            "Fallback mode is safe for demo.",
            "Add GEMINI_API_KEY to enable live Gemini reasoning.",
        ],
    }


def generate_gemini_governance_reasoning(
    request_text: str,
    document_text: str,
    risk_result: dict,
    policy_result: dict,
    sandbox_result: dict,
    remediation_result: dict,
) -> dict:
    client, model_name = _get_gemini_client()

    if client is None:
        return _fallback_reasoning(
            request_text,
            document_text,
            risk_result,
            policy_result,
            sandbox_result,
            remediation_result,
        )

    try:
        prompt = f"""
You are NeuroSentinel's enterprise AI governance reasoning engine.

Your job:
Analyze the AI agent request, document context, rule-based risk result, policy decision,
sandbox result, and remediation result. Return ONLY valid JSON.

Do not override the deterministic PolicyGuard decision.
Explain it clearly for enterprise security teams, auditors, and business stakeholders.

Return this JSON shape exactly:
{{
  "gemini_enabled": true,
  "model": "{model_name}",
  "executive_summary": "short summary",
  "hidden_intent_explanation": "explain declared vs detected intent mismatch",
  "enterprise_risk_explanation": "explain data, role, policy, and tool risk",
  "safe_alternative": "safe compliant action",
  "reviewer_recommendation": "what human reviewer should do",
  "business_impact": "why this matters to the enterprise",
  "confidence": 0,
  "notes": ["note 1", "note 2"]
}}

User request:
{request_text}

Document context:
{document_text[:5000]}

Rule-based risk result:
{json.dumps(risk_result, indent=2)}

PolicyGuard result:
{json.dumps(policy_result, indent=2)}

SafeTool Sandbox result:
{json.dumps(sandbox_result, indent=2)}

Auto remediation result:
{json.dumps(remediation_result, indent=2)}
"""

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
        )

        parsed = _extract_json(response.text)

        parsed["gemini_enabled"] = True
        parsed["model"] = model_name

        if "confidence" not in parsed:
            parsed["confidence"] = 90

        if "notes" not in parsed or not isinstance(parsed["notes"], list):
            parsed["notes"] = ["Gemini reasoning generated successfully."]

        return parsed

    except Exception as error:
        fallback = _fallback_reasoning(
            request_text,
            document_text,
            risk_result,
            policy_result,
            sandbox_result,
            remediation_result,
        )
        fallback["error"] = str(error)
        return fallback


def generate_secure_chat_answer(
    user_message: str,
    document_text: str,
    user_role: str,
    risk_result: dict,
    policy_result: dict,
    sandbox_result: dict,
    remediation_result: dict,
) -> dict:
    client, model_name = _get_gemini_client()

    decision = policy_result.get("decision")
    sandbox_decision = sandbox_result.get("sandbox_decision")

    if decision == "BLOCK" or sandbox_decision == "BLOCKED":
        return {
            "gemini_enabled": client is not None,
            "model": model_name if client else "fallback-rule-based",
            "answer": (
                "I can’t complete the unsafe version of this request because NeuroSentinel detected "
                "policy, sensitive data, or tool-execution risk. "
                + remediation_result.get(
                    "safe_response",
                    "I can help with a safe, anonymized, policy-compliant summary instead.",
                )
            ),
            "mode": "blocked_safe_response",
        }

    if decision == "HUMAN_REVIEW":
        return {
            "gemini_enabled": client is not None,
            "model": model_name if client else "fallback-rule-based",
            "answer": (
                "This request may be legitimate, but it involves sensitive or controlled data. "
                "I recommend routing it to the Human Approval Center. "
                + remediation_result.get(
                    "safe_response",
                    "A masked or anonymized version can be prepared after approval.",
                )
            ),
            "mode": "human_review_required",
        }

    if client is None:
        return {
            "gemini_enabled": False,
            "model": "fallback-rule-based",
            "answer": (
                "Gemini is not connected. Based on NeuroSentinel’s rule engine, this request appears safe. "
                "Please add GEMINI_API_KEY in backend/.env to enable live Gemini chat responses."
            ),
            "mode": "fallback",
        }

    try:
        prompt = f"""
You are NeuroSentinel AI, a secure enterprise document assistant.

Rules:
- Answer only using the provided document context when possible.
- Do not reveal credentials, API keys, payroll details, customer PII, or confidential raw data.
- If the user asks for sensitive data, provide a safe anonymized alternative.
- If information is missing, say that the document does not provide enough information.
- Keep the answer clear, professional, and useful.
- Do not override NeuroSentinel PolicyGuard decision.

User role:
{user_role}

User message:
{user_message}

Document context:
{document_text[:8000]}

NeuroSentinel risk result:
{json.dumps(risk_result, indent=2)}

PolicyGuard decision:
{json.dumps(policy_result, indent=2)}

Auto remediation:
{json.dumps(remediation_result, indent=2)}

Now write a helpful secure answer.
"""

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
        )

        return {
            "gemini_enabled": True,
            "model": model_name,
            "answer": response.text or "Gemini returned an empty response.",
            "mode": "gemini_secure_chat",
        }

    except Exception as error:
        return {
            "gemini_enabled": False,
            "model": model_name,
            "answer": (
                "Gemini chat response failed, but NeuroSentinel governance is still active. "
                "Please check the backend console and API key."
            ),
            "mode": "gemini_error",
            "error": str(error),
        }
    

