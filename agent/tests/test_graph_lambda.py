import sys
from decimal import Decimal
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "infrastructure" / "lambda" / "t10-graph"))
import graph_handler  # noqa: E402

from guardia_agent.graph import build_triage_graph  # noqa: E402
from guardia_agent.investigate import HypothesisOutput  # noqa: E402
from guardia_agent.postmortem import DynamoRecordSink  # noqa: E402

INCIDENT = "photolist-test"


@pytest.fixture
def table():
    with mock_aws():
        incidents = boto3.resource("dynamodb", region_name="sa-east-1").create_table(
            TableName="guardia-incidents",
            KeySchema=[{"AttributeName": "incident_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "incident_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        incidents.put_item(
            Item={
                "incident_id": INCIDENT,
                "graph_status": "pending_graph",
                "source_system": "photolist-latam",
                "alarm_name": "photolist-analyze-photo-throttles",
                "timestamp": "2026-09-29T15:41:00Z",
                "metric": {"name": "Throttles", "dimensions": {"FunctionName": "photolist-analyze-photo"}},
                "threshold": Decimal("1.0"),
                "reason": "Threshold Crossed",
            }
        )
        yield incidents


def scripted_graph(table):
    return build_triage_graph(
        hypothesizer=lambda payload: (HypothesisOutput(), 10),
        tool_runner=lambda tool, args: {},
        record_sink=DynamoRecordSink(table),
    )


def row(table):
    return table.get_item(Key={"incident_id": INCIDENT})["Item"]


def test_runs_the_graph_and_leaves_the_record_on_the_row(table):
    result = graph_handler.run_incident(INCIDENT, table, scripted_graph)
    assert result["action"] == "completed"
    assert row(table)["graph_status"] == "done:needs-human"
    assert "postmortem_json" in row(table)


def test_a_second_start_does_not_run_the_graph_again(table):
    calls = []

    def factory(t):
        calls.append(1)
        return scripted_graph(t)

    graph_handler.run_incident(INCIDENT, table, factory)
    assert graph_handler.run_incident(INCIDENT, table, factory)["action"] == "skipped"
    assert len(calls) == 1


def test_a_failed_run_is_marked_on_the_row(table):
    def factory(t):
        raise RuntimeError("model is down")

    assert graph_handler.run_incident(INCIDENT, table, factory)["action"] == "failed"
    assert row(table)["graph_status"] == "failed:RuntimeError"


def test_unknown_incident_is_skipped_without_creating_a_row(table):
    assert graph_handler.run_incident("nope", table, scripted_graph)["action"] == "skipped"
    assert "Item" not in table.get_item(Key={"incident_id": "nope"})


def test_handler_rejects_an_unknown_event():
    with pytest.raises(ValueError):
        graph_handler.handler({"mode": "resume", "thread_id": INCIDENT}, None)


# --------------------------------------------------- INV-12: a claimed incident gets a final status

import threading  # noqa: E402

from guardia_agent.postmortem import DynamoRecordSink as _Sink  # noqa: E402


class BlockedGraph:
    """A graph whose hypothesize call waits until released, and that reports when invoke has returned."""

    def __init__(self, table, release, finished):
        self.inner = build_triage_graph(
            hypothesizer=lambda payload: (release.wait(10), (HypothesisOutput(), 10))[1],
            tool_runner=lambda tool, args: {},
            record_sink=_Sink(table, require_status="running"),
        )
        self.finished = finished

    def invoke(self, state):
        try:
            return self.inner.invoke(state)
        finally:
            self.finished.set()


def test_a_run_past_its_deadline_is_marked_failed_and_cannot_be_overwritten_later(table):
    release, finished = threading.Event(), threading.Event()
    result = graph_handler.run_incident(
        INCIDENT, table, lambda t: BlockedGraph(t, release, finished), time_budget=0.3
    )
    assert result == {"action": "failed", "incident_id": INCIDENT, "reason": "timeout"}
    assert row(table)["graph_status"] == "failed:timeout"

    release.set()  # the late run now finishes and tries to write its record
    assert finished.wait(10)
    assert row(table)["graph_status"] == "failed:timeout"
    assert "postmortem_json" not in row(table)


def test_a_failure_does_not_overwrite_a_finished_incident(table):
    graph_handler.run_incident(INCIDENT, table, scripted_graph)
    assert row(table)["graph_status"] == "done:needs-human"
    assert graph_handler._finish(table, INCIDENT, "failed:timeout") is False
    assert row(table)["graph_status"] == "done:needs-human"


def test_handler_gives_the_run_less_time_than_the_lambda_has(table, monkeypatch):
    seen = {}
    monkeypatch.setenv("GUARDIA_INCIDENTS_TABLE", "guardia-incidents")
    monkeypatch.setattr(
        graph_handler, "run_incident", lambda incident_id, t, **kw: seen.update(kw) or {"action": "completed"}
    )

    class Context:
        def get_remaining_time_in_millis(self):
            return 600_000

    graph_handler.handler({"mode": "start", "thread_id": INCIDENT}, Context())
    assert seen["time_budget"] == 600 - graph_handler.DEADLINE_MARGIN_SECONDS


def claim_at(table, claimed_at):
    table.update_item(
        Key={"incident_id": INCIDENT},
        UpdateExpression="SET graph_status = :r" + (", claimed_at = :c" if claimed_at is not None else ""),
        ExpressionAttributeValues={":r": "running", **({":c": claimed_at} if claimed_at is not None else {})},
    )


def test_a_claim_with_no_live_run_is_marked_abandoned_by_the_next_start(table):
    claim_at(table, 1_000)
    result = graph_handler.run_incident(INCIDENT, table, scripted_graph, now=lambda: 1_000 + 901, stale_after=900)
    assert result["action"] == "reaped"
    assert row(table)["graph_status"] == "failed:abandoned"


@pytest.mark.parametrize("claimed_at, now", [(1_000, 1_000 + 899), (None, 10**9)])
def test_a_recent_or_unstamped_claim_is_left_alone(table, claimed_at, now):
    claim_at(table, claimed_at)
    result = graph_handler.run_incident(INCIDENT, table, scripted_graph, now=lambda: now, stale_after=900)
    assert result["action"] == "skipped"
    assert row(table)["graph_status"] == "running"


def test_the_record_sink_refuses_to_write_when_the_status_is_not_the_required_one(table):
    table.update_item(
        Key={"incident_id": INCIDENT},
        UpdateExpression="SET graph_status = :s",
        ExpressionAttributeValues={":s": "failed:timeout"},
    )
    with pytest.raises(Exception):
        _Sink(table, require_status="running").write(
            INCIDENT, {"investigation": {"outcome": "needs-human"}, "closed_at": "x"}, "md"
        )
    assert row(table)["graph_status"] == "failed:timeout"
