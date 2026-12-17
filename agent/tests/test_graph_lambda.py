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
