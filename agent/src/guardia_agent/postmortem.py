"""The `postmortem` node (T14): every run leaves a record.

The node is the last one on every path (finish and handoff both end here).
It builds one structured incident record from the final graph state, runs a
last redaction pass over every string in it, renders a Markdown mirror, and
hands both to a `RecordSink` (the `guardia-incidents` row in production).

Record layout (RECORD_SCHEMA_VERSION 1, JSON Schema in
evals/schema/record.schema.json):

* identity: incident_id, source_system, alarm_name, opened_at, closed_at;
* envelope: the T5 alarm envelope, redacted;
* classification: class, source (rules | llm | fallback:*), severity;
* investigation: rounds, executed steps, numbered evidence with refs,
  hypotheses with cited evidence ids, dropped claims (M3 input), rejected
  steps, sufficiency reason, the model's own flag, outcome, hand-off reason;
* proposal, human_response, execution, verification: null until T11-T13
  exist; `stage_reached` says how far the run got;
* usage: tokens, cost in USD as the provider reported it, model id.

The record is shaped so evals/promote.py can turn it into a labelled corpus
row with only the human labels added (class, root cause, expected top 3).
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

from guardia_agent.redact import Redactor
from guardia_agent.state import IncidentState

logger = logging.getLogger(__name__)

RECORD_SCHEMA_VERSION = 1
MAX_MD_EXCERPT = 240
# Later stages of the safety story. Each stays null until its task exists.
NOT_YET_BUILT = ("proposal", "human_response", "execution", "verification")


class RecordSink(Protocol):
    def write(self, incident_id: str, record: dict[str, Any], markdown: str) -> None: ...


class DynamoRecordSink:
    """Writes the record onto the incident's own row in guardia-incidents.

    The JSON is stored as a string (not a DynamoDB map) so floats need no
    Decimal conversion and the record round-trips byte for byte."""

    def __init__(self, table):
        self.table = table

    def write(self, incident_id: str, record: dict[str, Any], markdown: str) -> None:
        self.table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET postmortem_json = :j, postmortem_md = :m, graph_status = :g, closed_at = :c",
            ExpressionAttributeValues={
                ":j": json.dumps(record, sort_keys=True),
                ":m": markdown,
                ":g": f"done:{record['investigation']['outcome']}",
                ":c": record["closed_at"],
            },
        )


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize(value: Any, redactor: Redactor) -> Any:
    """Redact every string in a JSON-like value. Keys stay as they are, and so does an evidence
    `ref`: it is the citation's retrievable pointer, passed through untouched as in T7."""
    if isinstance(value, str):
        return redactor.redact(value)
    if isinstance(value, dict):
        return {k: (v if k == "ref" else sanitize(v, redactor)) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v, redactor) for v in value]
    return value


def _step(key: str) -> dict[str, Any]:
    tool, args = json.loads(key)
    return {"tool": tool, "args": args}


def stage_reached(state: IncidentState) -> str:
    return "investigation" if state.get("outcome") else "classification"


def build_record(state: IncidentState, closed_epoch: float, model_id: str | None = None) -> dict[str, Any]:
    envelope = state.get("envelope", {})
    record = {
        "schema_version": RECORD_SCHEMA_VERSION,
        "incident_id": state.get("incident_id") or "unregistered",
        "source_system": envelope.get("source_system"),
        "alarm_name": envelope.get("alarm_name"),
        "opened_at": envelope.get("timestamp"),
        "closed_at": _iso(closed_epoch),
        "stage_reached": stage_reached(state),
        "envelope": envelope,
        "classification": {
            "incident_class": state.get("incident_class"),
            "source": state.get("classification_source"),
            "severity": state.get("severity"),
        },
        "investigation": {
            "rounds": state.get("iteration", 0),
            "executed_steps": [_step(k) for k in state.get("executed_steps", [])],
            "evidence": [
                {"id": e["id"], "type": e["type"], "ref": e["ref"], "excerpt": e.get("excerpt", "")}
                for e in state.get("evidence", [])
            ],
            "hypotheses": state.get("hypotheses", []),
            "dropped_claims": state.get("dropped_claims", []),
            "rejected_steps": state.get("rejected_steps", []),
            "sufficiency_reason": state.get("sufficiency_reason"),
            "model_sufficient": state.get("model_sufficient"),
            "outcome": state.get("outcome"),
            "handoff_reason": state.get("handoff_reason"),
        },
        **{stage: None for stage in NOT_YET_BUILT},
        "usage": {
            "tokens": state.get("tokens_used", 0),
            "cost_usd": round(state.get("cost_usd", 0.0), 6),
            "model": model_id,
        },
    }
    # Evidence was redacted before the model saw it; this second pass also covers the envelope,
    # the model's own text and anything a later stage adds. Same redactor, same placeholders.
    return sanitize(record, state.get("_redactor") or Redactor())


def _cell(text: Any) -> str:
    text = " ".join(str(text if text is not None else "").split())
    if len(text) > MAX_MD_EXCERPT:
        text = text[: MAX_MD_EXCERPT - 1] + "…"
    return text.replace("|", "\\|")


def render_markdown(record: dict[str, Any]) -> str:
    inv, cls, usage = record["investigation"], record["classification"], record["usage"]
    outcome = inv["outcome"] or "not reached"
    if inv["handoff_reason"]:
        outcome += f" ({inv['handoff_reason']})"
    lines = [
        f"# Incident {record['incident_id']}",
        "",
        "| | |",
        "|---|---|",
        f"| System | {_cell(record['source_system'])} |",
        f"| Alarm | `{_cell(record['alarm_name'])}` |",
        f"| Opened / closed | {record['opened_at']} / {record['closed_at']} |",
        f"| Class | {cls['incident_class']} ({cls['source']}), severity {cls['severity']} |",
        f"| Outcome | {outcome} |",
        f"| Sufficiency | {inv['sufficiency_reason']} (model said {inv['model_sufficient']}) |",
        f"| Rounds | {inv['rounds']}, {len(inv['executed_steps'])} reads, {len(inv['evidence'])} evidence items |",
        f"| Usage | {usage['tokens']} tokens, ${usage['cost_usd']:.4f}, {usage['model'] or 'model n/a'} |",
        f"| Stage reached | {record['stage_reached']} |",
        "",
        "## Hypotheses",
        "",
    ]
    if not inv["hypotheses"]:
        lines.append("None survived the citation check.")
    for h in inv["hypotheses"]:
        lines.append(f"{h['rank']}. **{_cell(h['cause'])}** ({h['confidence']})")
        for c in h.get("claims", []):
            lines.append(f"   - {_cell(c['text'])} [{', '.join(c['evidence_ids'])}]")
    if inv["dropped_claims"]:
        lines += ["", f"Dropped by the citation check: {len(inv['dropped_claims'])} claim(s)."]
    lines += ["", "## Evidence", "", "| Id | Type | Excerpt |", "|---|---|---|"]
    lines += [f"| {e['id']} | {e['type']} | {_cell(e['excerpt'])} |" for e in inv["evidence"]]
    lines += ["", "## Reads", ""]
    lines += [f"- `{s['tool']}` {_cell(json.dumps(s['args'], sort_keys=True))}" for s in inv["executed_steps"]]
    if inv["rejected_steps"]:
        lines.append(f"- rejected as invalid: {len(inv['rejected_steps'])}")
    not_built = [s for s in NOT_YET_BUILT if record[s] is None]
    if not_built:
        lines += ["", f"Not reached in this version: {', '.join(not_built)}."]
    return "\n".join(lines) + "\n"


def make_postmortem_node(
    sink: RecordSink | None = None,
    model_id: str | None = None,
    clock: Callable[[], float] = time.time,
):
    def postmortem(state: IncidentState) -> dict[str, Any]:
        record = build_record(state, clock(), model_id)
        markdown = render_markdown(record)
        written = False
        if sink is not None and state.get("incident_id"):
            try:
                sink.write(state["incident_id"], record, markdown)
                written = True
            except Exception:  # a failed write must not lose the run's result
                logger.exception("postmortem write failed for %s", state["incident_id"])
        return {"record": record, "record_written": written}

    return postmortem
