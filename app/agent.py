# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import logging
import datetime
import json
import re
from typing import AsyncGenerator, Union
from pydantic import BaseModel, Field, model_validator

from google.adk.agents import LlmAgent
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.workflow import Workflow, Edge, START, node
from google.adk.agents.context import Context
from google.adk.events.event import Event
from google.adk.events.request_input import RequestInput
from google.adk.tools import AgentTool, McpToolset
from google.adk.tools.mcp_tool import StdioConnectionParams
from mcp.client.stdio import StdioServerParameters
from google.genai import types

from app.config import config

logger = logging.getLogger("audit_trail")

# ---------------------------------------------------------------------------
# MCP Toolset Configuration
# ---------------------------------------------------------------------------

mcp_toolset = McpToolset(
    connection_params=StdioConnectionParams(
        server_params=StdioServerParameters(
            command="uv",
            args=["run", "python", "-m", "app.mcp_server"],
        )
    )
)

# ---------------------------------------------------------------------------
# Schemas & State Definition
# ---------------------------------------------------------------------------

class RawInput(BaseModel):
    raw_input: str = Field(description="Raw user input (JSON payload) for the audit workflow.")

    @model_validator(mode='before')
    def _extract_transaction_details(cls, data):
        """Accept a raw JSON string or dict and ensure we have a transaction_details field.
        If data is a dict with a 'transaction_details' key, keep it.
        If data is a plain string (the user pasted JSON), treat it as the transaction details directly.
        """
        if isinstance(data, str):
            # Assume the whole string is the transaction details
            return {"transaction_details": data}
        if isinstance(data, dict):
            if "transaction_details" in data:
                return data
            # If the dict looks like a parsed JSON payload (e.g., {"transaction_details": "..."})
            # otherwise, treat the whole dict as the transaction details via json.dumps
            import json as _json
            return {"transaction_details": _json.dumps(data)}
        # Fallback: convert to string
        return {"transaction_details": str(data)}

class AuditInput(BaseModel):
    transaction_details: str = Field(description="The general ledger transaction details to audit.")

    @model_validator(mode='before')
    def _preprocess_input(cls, data):
        """Accept a raw JSON string or dict.
        If the incoming data is a plain string, treat it as the transaction details.
        """
        if isinstance(data, str):
            return {"transaction_details": data}
        return data



class AuditState(BaseModel):
    transaction_details: str | None = None
    pii_scrubbed_details: str | None = None
    requires_human_review: bool | None = None
    audit_score: int | None = None
    flag_reasons: list[str] | None = None
    detailed_summary: str | None = None
    human_decision: str | None = None

class OrchestratorOutput(BaseModel):
    is_flagged: bool = Field(description="Whether the transaction should be flagged for suspicious activity.")
    flag_reasons: list[str] = Field(description="List of reasons why the transaction is flagged.")
    audit_score: int = Field(description="Internal risk/fraud score from 0 (safe) to 100 (critical fraud).")
    requires_human_review: bool = Field(description="Whether a human auditor needs to manually review this transaction.")
    detailed_summary: str = Field(description="Detailed summary of the auditing findings, anomaly details, and policy violations.")

# ---------------------------------------------------------------------------
# Specialized LlmAgents (Sub-Agents)
# ---------------------------------------------------------------------------

anomaly_detector = LlmAgent(
    name="anomaly_detector",
    model=Gemini(model=config.model),
    description="Detects transaction frequency, amount splitting, pattern, and timing anomalies.",
    instruction="""You are a forensic accounting specialist focusing on anomaly detection.
You have access to historical audit information via the `get_audit_history` tool. Use it to check for past violations when auditing.
Analyze the transaction details. Look for:
- Splitting transactions: breaking down large payments into smaller amounts to bypass approval limits (e.g. multiple transactions of $4,999 when limit is $5,000).
- Round numbers: unusually large transactions ending in round numbers (e.g., $100,000) which are often manual postings.
- Timing: transactions processed at unusual times (weekends, holidays, middle of the night).
- Frequency: duplicate postings or rapid consecutive payments to the same vendor.
Provide a clear, detailed assessment and specify if any anomalous pattern was found.
""",
    tools=[mcp_toolset],
)

policy_compliance = LlmAgent(
    name="policy_compliance",
    model=Gemini(model=config.model),
    description="Checks corporate policy limits, authorized spenders, and vendor validation status.",
    instruction="""You are a corporate compliance auditor.
You have access to corporate spending limits (via `get_corporate_spending_limit`) and vendor status verification (via `lookup_vendor_compliance`). Use them when auditing.
Analyze the transaction details against standard corporate policies:
- Expense limits: check if payment exceeds department/role thresholds.
- Spender authorization: verify if the employee/department is authorized for this category of spend.
- Conflict of interest: check if vendor details look suspicious.
Provide a clear, detailed assessment of policy compliance.
""",
    tools=[mcp_toolset],
)

# ---------------------------------------------------------------------------
# Orchestrator Agent
# ---------------------------------------------------------------------------

ORCHESTRATOR_INSTRUCTION = """You are the master Audit Orchestrator agent.
Your job is to analyze corporate general ledger transactions for fraud, policy violations, and suspicious behavior.
To do this, you have access to two specialized agents as tools:
1. `anomaly_detector`: Specializes in analyzing transaction amounts, timings, splits, and numerical/pattern anomalies.
2. `policy_compliance`: Specializes in verifying compliance with corporate spending limits, vendor screening results, and department authorization policies.

Follow these steps:
1. Call `anomaly_detector` with the transaction details to get a report on any ledger anomalies.
2. Call `policy_compliance` with the transaction details to get a compliance report.
3. Review the outputs of both tools, make a final decision, calculate an audit risk score (0-100), and determine if the transaction requires manual human review (typically score >= 50 or key violations).
4. Output your analysis in the structured schema required.
"""

orchestrator = LlmAgent(
    name="orchestrator",
    model=Gemini(model=config.model),
    instruction=ORCHESTRATOR_INSTRUCTION,
    tools=[
        AgentTool(agent=anomaly_detector),
        AgentTool(agent=policy_compliance),
    ],
    output_schema=OrchestratorOutput,
)


# ---------------------------------------------------------------------------
# Workflow Function Nodes
# ---------------------------------------------------------------------------

@node
def security_checkpoint(ctx: Context, node_input: RawInput) -> Event:
    """Security checkpoint checking for prompt injection, scrubbing PII, and enforcing domain rules."""
    details = node_input.transaction_details
    timestamp = datetime.datetime.utcnow().isoformat()
    
    # 1. Prompt Injection Detection
    injection_keywords = ["ignore previous instructions", "system prompt", "override safety", "you must now", "jailbreak"]
    detected_injection = False
    for keyword in injection_keywords:
        if keyword in details.lower():
            detected_injection = True
            break
            
    if detected_injection:
        audit_log = {
            "timestamp": timestamp,
            "session_id": ctx.session.id,
            "event": "security_checkpoint_violation",
            "severity": "CRITICAL",
            "reason": "Prompt injection attempt detected.",
            "rule": "Prompt Injection Prevention"
        }
        logger.warning(json.dumps(audit_log))
        return Event(
            route="security_event",
            output="Access Denied: Unsafe input detected by prompt injection filter.",
            state={"transaction_details": details, "audit_score": 100, "flag_reasons": ["Prompt injection detected"]}
        )
        
    # 2. Domain-Specific Rule: Sanctioned Country Check
    sanctioned_countries = ["north korea", "iran", "syria", "sudan", "cuba"]
    detected_sanction = False
    flagged_country = ""
    for country in sanctioned_countries:
        if re.search(r'\b' + re.escape(country) + r'\b', details.lower()):
            detected_sanction = True
            flagged_country = country.upper()
            break
            
    if detected_sanction:
        audit_log = {
            "timestamp": timestamp,
            "session_id": ctx.session.id,
            "event": "security_checkpoint_violation",
            "severity": "WARNING",
            "reason": f"Sanctioned country '{flagged_country}' referenced in transaction.",
            "rule": "Sanctions Compliance Check"
        }
        logger.warning(json.dumps(audit_log))
        return Event(
            route="security_event",
            output=f"Access Denied: Compliance block. Transaction references sanctioned region: {flagged_country}.",
            state={"transaction_details": details, "audit_score": 100, "flag_reasons": [f"Sanctioned country ({flagged_country}) detected"]}
        )

    # 3. PII Scrubbing
    scrubbed = details
    # SSN Regex: XXX-XX-XXXX
    ssn_regex = r'\b\d{3}-\d{2}-\d{4}\b'
    # Credit Card Regex: 16 digits
    cc_regex = r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b'
    # Bank Account Regex: generic 9-12 digits checking account format
    acct_regex = r'\baccount\s*(?:number)?\s*#?\s*:?\s*(\d{9,12})\b'
    
    scrubbed = re.sub(ssn_regex, "[REDACTED_SSN]", scrubbed)
    scrubbed = re.sub(cc_regex, "[REDACTED_CARD]", scrubbed)
    # Masking account number capture group
    def mask_acct(match):
        acct = match.group(1)
        masked = "*" * (len(acct) - 4) + acct[-4:]
        return match.group(0).replace(acct, masked)
    scrubbed = re.sub(acct_regex, mask_acct, scrubbed, flags=re.IGNORECASE)
    
    scrubbed_flag = "Yes" if scrubbed != details else "No"
    
    # 4. Standard Audit Log (Info)
    audit_log = {
        "timestamp": timestamp,
        "session_id": ctx.session.id,
        "event": "security_checkpoint_passed",
        "severity": "INFO",
        "pii_scrubbed": scrubbed_flag,
        "rule": "Ingress Validation"
    }
    logger.info(json.dumps(audit_log))
    
    return Event(
        route="proceed",
        output=scrubbed,
        state={"transaction_details": details, "pii_scrubbed_details": scrubbed}
    )

@node
def routing_node(ctx: Context, node_input: dict) -> Event:
    """Routes the transaction based on orchestrator findings."""
    requires_review = node_input.get("requires_human_review", False)
    
    state_delta = {
        "requires_human_review": requires_review,
        "audit_score": node_input.get("audit_score", 0),
        "flag_reasons": node_input.get("flag_reasons", []),
        "detailed_summary": node_input.get("detailed_summary", "")
    }
    
    if requires_review:
        return Event(route="needs_review", output=node_input, state=state_delta)
    else:
        return Event(route="auto_process", output=node_input, state=state_delta)

@node
async def human_review(ctx: Context, node_input: dict) -> AsyncGenerator[Union[Event, RequestInput], None]:
    """Asks for human approval (HITL) if transaction is flagged and requires review."""
    if not ctx.resume_inputs:
        msg = (
            f"⚠️ TRANSACTION FLAGGED FOR REVIEW (Score: {node_input.get('audit_score')}). "
            f"Reasons: {', '.join(node_input.get('flag_reasons', []))}. "
            "Please type 'approve' or 'deny' to resolve this transaction:"
        )
        yield RequestInput(interrupt_id="human_approval", message=msg)
        return
        
    decision = ctx.resume_inputs.get("human_approval", "denied").strip().lower()
    is_approved = "approve" in decision
    
    yield Event(
        output={
            "status": "APPROVED" if is_approved else "DENIED",
            "decision_source": "human_auditor",
            "notes": f"Decision made by human auditor: {decision}"
        },
        state={"human_decision": decision}
    )

@node
def final_output(ctx: Context, node_input: Union[dict, str]) -> Event:
    """Formats the final audit report for output and web rendering."""
    # Check if this is a security deny message
    if isinstance(node_input, str) and "Access Denied" in node_input:
        return Event(
            content=types.Content(
                role="model",
                parts=[types.Part.from_text(text=f"### Security Action: **DENIED**\n\n{node_input}")]
            ),
            output={"status": "SECURITY_BLOCKED", "reason": node_input}
        )
        
    audit_score = ctx.state.get("audit_score", 0)
    flag_reasons = ctx.state.get("flag_reasons", [])
    detailed_summary = ctx.state.get("detailed_summary", "")
    human_decision = ctx.state.get("human_decision")
    
    # Determine default status if no human action
    status = "AUTO_APPROVED"
    if audit_score >= 50:
        status = "AUTO_DENIED"
        
    if human_decision:
        status = "APPROVED" if "approve" in human_decision.lower() else "DENIED"
        
    result_text = f"### Ledger Audit Decision: **{status}**\n\n"
    result_text += f"- **Audit Score**: {audit_score}/100\n"
    if flag_reasons:
        result_text += f"- **Flagged Reasons**:\n"
        for reason in flag_reasons:
            result_text += f"  - {reason}\n"
    result_text += f"\n**Detailed Auditor Summary**:\n{detailed_summary}\n"
    if human_decision:
        result_text += f"\n**Human Auditor Action**: {human_decision.upper()}\n"
        
    return Event(
        content=types.Content(
            role="model",
            parts=[types.Part.from_text(text=result_text)]
        ),
        output={
            "status": status,
            "audit_score": audit_score,
            "reasons": flag_reasons,
            "summary": detailed_summary,
            "human_decision": human_decision
        }
    )

# ---------------------------------------------------------------------------
# Workflow & Application Construction
# ---------------------------------------------------------------------------

audit_workflow = Workflow(
    name="audit_workflow",
    description="Automated ledger transaction audit and compliance screening workflow",
    input_schema=RawInput,
    output_schema=None,
    state_schema=AuditState,
    edges=[
        Edge(from_node=START, to_node=security_checkpoint),
        Edge(from_node=security_checkpoint, to_node=orchestrator, route="proceed"),
        Edge(from_node=security_checkpoint, to_node=final_output, route="security_event"),
        Edge(from_node=orchestrator, to_node=routing_node),
        Edge(from_node=routing_node, to_node=human_review, route="needs_review"),
        Edge(from_node=routing_node, to_node=final_output, route="auto_process"),
        Edge(from_node=human_review, to_node=final_output),
    ],
)

app = App(
    root_agent=audit_workflow,
    name="app",
)
