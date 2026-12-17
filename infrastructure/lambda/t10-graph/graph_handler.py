"""Graph Lambda: intake invokes it asynchronously with
{"mode": "start", "thread_id": <incident_id>} and it runs the triage graph once
for that incident. The postmortem node writes the result onto the incident row.

A run costs model money, so it happens at most once per incident: the row's
graph_status moves pending_graph -> running by a conditional write before
anything else, and a redelivered or repeated invoke finds it claimed. The final
status is done:<outcome> (written by the record sink) or failed:<reason>.
A failed run is not retried by itself; set graph_status back to pending_graph
and invoke again.

No checkpointer yet: nothing interrupts the graph until the T11 human gate.
"""

from __future__ import annotations

import json
import logging
import os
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


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _set_status(table, incident_id: str, status: str) -> None:
    table.update_item(
        Key={"incident_id": incident_id},
        UpdateExpression="SET graph_status = :s",
        ExpressionAttributeValues={":s": status},
    )


def _claim(table, incident_id: str) -> bool:
    try:
        table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET graph_status = :running",
            ConditionExpression="graph_status = :pending",
            ExpressionAttributeValues={":running": "running", ":pending": "pending_graph"},
        )
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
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
        record_sink=DynamoRecordSink(table),
        model_id=chat.model_name,
    )


def run_incident(incident_id: str, table, graph_factory: Callable = build_graph) -> dict[str, Any]:
    if not _claim(table, incident_id):
        return {"action": "skipped", "incident_id": incident_id, "reason": "not pending_graph"}
    try:
        row = _plain(table.get_item(Key={"incident_id": incident_id}, ConsistentRead=True)["Item"])
        envelope = {k: row[k] for k in ENVELOPE_KEYS if k in row}
        final = graph_factory(table).invoke({"incident_id": incident_id, "envelope": envelope})
    except Exception as error:  # swallowed on purpose: a Lambda retry could not reclaim the row anyway
        logger.exception("graph run failed for %s", incident_id)
        _set_status(table, incident_id, f"failed:{type(error).__name__}")
        return {"action": "failed", "incident_id": incident_id, "reason": type(error).__name__}

    if not final.get("record_written"):
        _set_status(table, incident_id, "failed:record-write")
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
    table = boto3.resource("dynamodb", region_name=REGION).Table(os.environ["GUARDIA_INCIDENTS_TABLE"])
    result = run_incident(event["thread_id"], table)
    logger.info(json.dumps(result))
    return result
