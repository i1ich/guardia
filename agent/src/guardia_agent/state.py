"""Shared graph state for the triage graph (T9 onward)."""

from __future__ import annotations

from typing import Any, TypedDict

INCIDENT_CLASSES = (
    "ml-api-403-search",
    "ml-token-expiry",
    "deploy-regression",
    "lambda-timeout-cold-start",
    "cost-throttling-anomaly",
)
# Routing value for "the envelope alone cannot tell": gets the broad plan.
UNDETERMINED = "undetermined"


class IncidentState(TypedDict, total=False):
    incident_id: str  # the guardia-incidents key; absent in unit tests
    envelope: dict[str, Any]  # from T5 intake
    incident_class: str  # one of INCIDENT_CLASSES or UNDETERMINED
    severity: str  # low | medium | high | critical
    classification_source: str  # rules | llm | fallback:<reason>
    evidence_plan: list[dict[str, Any]]  # [{"tool", "args", "purpose"}]
    evidence: list[dict[str, Any]]
    iteration: int  # gather rounds completed (T10)
    executed_steps: list[str]  # canonical keys of tool calls already run
    pending_steps: list[dict[str, Any]]  # model-requested follow-up reads
    new_evidence_count: int
    hypotheses: list[dict[str, Any]]  # ranked, every claim cited
    dropped_claims: list[dict[str, Any]]  # uncited/unknown-id claims removed by the parser (M3 input)
    tokens_used: int
    cost_usd: float  # as the provider reported it (OpenRouter usage.cost); 0 if not reported
    sufficient: bool  # decided by assess_sufficiency (S1-S4), not by the model
    sufficiency_reason: str  # "ok" or the failed rule's code, e.g. top-not-high-confidence
    model_sufficient: bool  # the model's own flag, recorded for diagnostics only
    rejected_steps: list[dict[str, Any]]  # model-requested steps that failed validation
    handoff_reason: str  # token-budget | max-iterations | invalid-steps | no-new-evidence
    outcome: str  # hypotheses-ready | needs-human
    record: dict[str, Any]  # the T14 incident record built by `postmortem`
    record_written: bool  # the sink accepted it
    now_epoch: float  # test seam; defaults to time.time()
    redaction: dict[str, Any]  # Redactor.to_state(): placeholder mapping, no secret values
