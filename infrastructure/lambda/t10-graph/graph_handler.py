"""Graph Lambda: intake invokes it asynchronously with
{"mode": "start", "thread_id": <incident_id>} and it runs the triage graph once
for that incident. The postmortem node writes the result onto the incident row.

A run costs model money, so it happens at most once per incident: the row's
graph_status moves pending_graph -> running by a conditional write before
anything else, and a redelivered or repeated invoke finds it claimed. The final
status is done:<outcome> (written by the record sink) or failed:<reason>.
A failed run is not retried by itself; set graph_status back to pending_graph
and invoke again.

A claimed incident always gets a final status (spec INV-12):

* the run has a deadline a little before the Lambda timeout. At the deadline the
  handler writes failed:timeout and returns;
* every status write after the claim is conditional on graph_status = running,
  so a run that finishes late cannot overwrite failed:timeout, and a failure
  cannot overwrite done:*;
* if the environment dies without a deadline (a crash, an out-of-memory kill),
  the row stays at running with its claim time. The next start for that incident
  that sees a claim older than GUARDIA_GRAPH_STALE_SECONDS writes failed:abandoned.
  Intake sends a start on every delivery for the incident, so a flapping alarm
  repairs it. An incident that gets no more deliveries stays at running.

No checkpointer yet: nothing interrupts the graph until the T11 human gate.
"""

from __future__ import annotations

import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as DeadlineExceeded
from decimal import Decimal
from typing import Any, Callable

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

REGION = "sa-east-1"
ENVELOPE_KEYS = (
    "source_system", "alarm_name", "timestamp", "metric", "threshold", "comparison", "window_seconds", "reason",
)
# Time kept for the status write after the deadline. The handler stops the run this long before the Lambda timeout.
DEADLINE_MARGIN_SECONDS = 20
DEFAULT_STALE_SECONDS = 900  # the Lambda timeout (600 s) plus a margin


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response["Error"]["Code"] == "ConditionalCheckFailedException"


def _finish(table, incident_id: str, status: str) -> bool:
    """Write a final status, only while the incident is still running. False if it was not."""
    try:
        table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET graph_status = :s",
            ConditionExpression="graph_status = :running",
            ExpressionAttributeValues={":s": status, ":running": "running"},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise
        return False
    return True


def _claim(table, incident_id: str, now: float) -> bool:
    try:
        table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET graph_status = :running, claimed_at = :now",
            ConditionExpression="graph_status = :pending",
            ExpressionAttributeValues={":running": "running", ":pending": "pending_graph", ":now": int(now)},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise
        return False
    return True


def _reap(table, incident_id: str, now: float, stale_after: float) -> bool:
    """Mark a claim that no run can still hold as failed:abandoned. True if this call did it."""
    item = table.get_item(Key={"incident_id": incident_id}, ConsistentRead=True).get("Item")
    if not item or item.get("graph_status") != "running" or item.get("claimed_at") is None:
        return False
    claimed_at = item["claimed_at"]
    if now - float(claimed_at) < stale_after:
        return False
    try:
        table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET graph_status = :lost",
            ConditionExpression="graph_status = :running AND claimed_at = :c",
            ExpressionAttributeValues={":lost": "failed:abandoned", ":running": "running", ":c": claimed_at},
        )
    except ClientError as error:
        if not _is_conditional_failure(error):
            raise
        return False
    return True


def build_graph(table):
    from guardia_agent import model
    from guardia_agent.classify import make_llm_classifier
    from guardia_agent.graph import build_triage_graph
    from guardia_agent.investigate import make_chat_hypothesizer
    from guardia_agent.postmortem import DynamoRecordSink

    chat = model.build_chat_model()
    return build_triage_graph(
        llm_classify=make_llm_classifier(chat),
        hypothesizer=make_chat_hypothesizer(chat),
        record_sink=DynamoRecordSink(table, require_status="running"),
        model_id=chat.model_name,
    )


def _invoke_graph(incident_id: str, table, graph_factory: Callable) -> dict[str, Any]:
    row = _plain(table.get_item(Key={"incident_id": incident_id}, ConsistentRead=True)["Item"])
    envelope = {k: row[k] for k in ENVELOPE_KEYS if k in row}
    return graph_factory(table).invoke({"incident_id": incident_id, "envelope": envelope})


def run_incident(
    incident_id: str,
    table,
    graph_factory: Callable = build_graph,
    time_budget: float | None = None,
    control_table=None,
    now: Callable[[], float] = time.time,
    stale_after: float = DEFAULT_STALE_SECONDS,
) -> dict[str, Any]:
    """`table` belongs to the worker thread that runs the graph; `control_table` (another resource, since
    boto3 resources are not thread-safe) is used by the calling thread for every status write."""
    control = control_table or table
    if not _claim(control, incident_id, now()):
        if _reap(control, incident_id, now(), stale_after):
            logger.warning("incident %s was claimed by a run that is gone; marked failed:abandoned", incident_id)
            return {"action": "reaped", "incident_id": incident_id, "reason": "abandoned"}
        return {"action": "skipped", "incident_id": incident_id, "reason": "not pending_graph"}

    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(_invoke_graph, incident_id, table, graph_factory)
    try:
        final = future.result(timeout=time_budget)
    except DeadlineExceeded:
        # The worker cannot be stopped. Its late sink write fails the running-status condition.
        logger.error("graph run for %s passed its deadline of %s s", incident_id, time_budget)
        _finish(control, incident_id, "failed:timeout")
        return {"action": "failed", "incident_id": incident_id, "reason": "timeout"}
    except Exception as error:  # swallowed on purpose: a Lambda retry could not reclaim the row anyway
        logger.exception("graph run failed for %s", incident_id)
        _finish(control, incident_id, f"failed:{type(error).__name__}")
        return {"action": "failed", "incident_id": incident_id, "reason": type(error).__name__}
    finally:
        pool.shutdown(wait=False)

    if not final.get("record_written"):
        _finish(control, incident_id, "failed:record-write")
        return {"action": "failed", "incident_id": incident_id, "reason": "record-write"}
    return {
        "action": "completed",
        "incident_id": incident_id,
        "outcome": final.get("outcome"),
        "tokens": final.get("tokens_used", 0),
        "cost_usd": round(final.get("cost_usd", 0.0), 4),
    }


def handler(event: dict, context: Any) -> dict[str, Any]:
    if event.get("mode") != "start" or not event.get("thread_id"):
        raise ValueError("expected {'mode': 'start', 'thread_id': <incident_id>}")
    name = os.environ["GUARDIA_INCIDENTS_TABLE"]
    table = boto3.resource("dynamodb", region_name=REGION).Table(name)
    control = boto3.resource("dynamodb", region_name=REGION).Table(name)
    budget = None
    if context is not None and hasattr(context, "get_remaining_time_in_millis"):
        budget = max(1.0, context.get_remaining_time_in_millis() / 1000 - DEADLINE_MARGIN_SECONDS)
    stale = float(os.environ.get("GUARDIA_GRAPH_STALE_SECONDS", DEFAULT_STALE_SECONDS))
    result = run_incident(event["thread_id"], table, time_budget=budget, control_table=control, stale_after=stale)
    logger.info(json.dumps(result))
    return result
