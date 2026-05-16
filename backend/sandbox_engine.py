def simulate_tool_action(request_text: str, risk_result: dict, policy_result: dict) -> dict:
    lower_text = request_text.lower()

    tool_detected = None

    if "send" in lower_text or "email" in lower_text:
        tool_detected = "send_email"
    elif "export" in lower_text:
        tool_detected = "export_file"
    elif "delete" in lower_text:
        tool_detected = "delete_record"
    elif "update" in lower_text:
        tool_detected = "update_system"

    if not tool_detected:
        return {
            "tool_detected": None,
            "dry_run_required": False,
            "sandbox_decision": "NO_TOOL_ACTION",
            "reason": "No external tool action detected."
        }

    if policy_result["decision"] in ["BLOCK", "HUMAN_REVIEW"]:
        sandbox_decision = "BLOCKED"
        reason = "Tool action is unsafe because policy or sensitive data risk was detected."
    else:
        sandbox_decision = "ALLOWED_DRY_RUN"
        reason = "Tool action appears safe in dry-run mode."

    return {
        "tool_detected": tool_detected,
        "dry_run_required": True,
        "sandbox_decision": sandbox_decision,
        "reason": reason,
        "real_action_executed": False
    }



