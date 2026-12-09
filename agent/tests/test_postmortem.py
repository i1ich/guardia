import json
from pathlib import Path

import boto3
import pytest
from jsonschema import Draft202012Validator
from moto import mock_aws

from evals.promote import PromotionError, main as promote_main, promote
from evals.validate_corpus import m3_eligible, validate
from guardia_agent.graph import build_triage_graph
from guardia_agent.investigate import Claim, Hypothesis, HypothesisOutput
from guardia_agent.postmortem import DynamoRecordSink, render_markdown
from test_investigate import TOKEN, cited, fake_tools
from test_triage import NOW, alarm

REPO = Path(__file__).resolve().parents[2]
RECORD_SCHEMA = Draft202012Validator(json.loads((REPO / "evals/schema/record.schema.json").read_text()))
INCIDENT_ID = "photolist-photolist-analyze-photo-errors-20260929t154000z"


class ListSink:
    def __init__(self, fail=False):
        self.writes, self.fail = [], fail

    def write(self, incident_id, record, markdown):
        if self.fail:
            raise RuntimeError("table down")
        self.writes.append((incident_id, record, markdown))


def first_log(payload):
    return next(e["id"] for e in payload["evidence"] if e["type"] == "log")


def done_hyp(payload):
    return HypothesisOutput(hypotheses=[cited([first_log(payload)])]), 500, 0.0125


def run(hyp=done_hyp, sink=None, runner=None, envelope=None, incident_id=INCIDENT_ID):
    graph = build_triage_graph(
        hypothesizer=hyp, tool_runner=runner or fake_tools(), record_sink=sink, model_id="anthropic/claude-sonnet-5"
    )
    state = {"envelope": envelope or alarm(), "now_epoch": NOW}
    if incident_id:
        state["incident_id"] = incident_id
    return graph.invoke(state)


def test_finished_run_leaves_a_schema_valid_record():
    sink = ListSink()
    out = run(sink=sink)
    record = out["record"]
    assert list(RECORD_SCHEMA.iter_errors(record)) == []
    assert record["incident_id"] == INCIDENT_ID
    assert record["investigation"]["outcome"] == "hypotheses-ready"
    assert record["stage_reached"] == "investigation"
    assert record["proposal"] is None and record["verification"] is None
    assert record["usage"] == {"tokens": 500, "cost_usd": 0.0125, "model": "anthropic/claude-sonnet-5"}
    assert out["record_written"] and len(sink.writes) == 1 and sink.writes[0][0] == INCIDENT_ID


def test_handoff_path_also_leaves_a_record():
    sink = ListSink()
    out = run(hyp=lambda p: (HypothesisOutput(), 10), sink=sink)
    assert out["record"]["investigation"]["outcome"] == "needs-human"
    assert out["record"]["investigation"]["handoff_reason"]
    assert list(RECORD_SCHEMA.iter_errors(out["record"])) == []
    assert len(sink.writes) == 1


def test_a_failed_write_does_not_lose_the_result():
    out = run(sink=ListSink(fail=True))
    assert out["record_written"] is False
    assert out["outcome"] == "hypotheses-ready" and out["record"]


def test_no_incident_id_means_no_write():
    sink = ListSink()
    out = run(sink=sink, incident_id=None)
    assert sink.writes == [] and out["record"]["incident_id"] == "unregistered"


def test_record_and_markdown_carry_no_secret_from_any_source():
    def hyp(payload):  # the model echoes a secret into its own text
        h = Hypothesis(rank=1, cause=f"token {TOKEN} expired", confidence="high",
                       claims=[Claim(text=f"call used {TOKEN}", evidence_ids=[first_log(payload)])])
        return HypothesisOutput(hypotheses=[h]), 10

    envelope = alarm()
    envelope["reason"] = f"Threshold crossed; last request carried {TOKEN} for ana@example.com"
    out = run(hyp=hyp, envelope=envelope, runner=fake_tools(log_message=f"ERROR token {TOKEN}"))
    blob = json.dumps(out["record"]) + render_markdown(out["record"])
    assert TOKEN not in blob and "ana@example.com" not in blob
    assert "REDACTED" in blob


def test_evidence_refs_stay_resolvable():
    out = run()
    refs = [e["ref"] for e in out["record"]["investigation"]["evidence"]]
    assert refs == [e["ref"] for e in out["evidence"]]


def test_markdown_mirror_shows_citations_and_unbuilt_stages():
    md = render_markdown(run()["record"])
    assert md.startswith(f"# Incident {INCIDENT_ID}")
    assert "## Hypotheses" in md and "[E" in md
    assert "Not reached in this version: proposal, human_response, execution, verification." in md


# ------------------------------------------------------------ the record replays as a corpus row


def test_record_promotes_to_a_valid_corpus_row_without_hand_editing():
    record = run()["record"]
    row = promote(record, "ml-token-expiry", "The ML access token expired and was not refreshed.")
    assert row["incident_id"] == INCIDENT_ID and row["incident_class"] == "ml-token-expiry"
    assert row["expected_top_3"] == ["The ML access token expired and was not refreshed."]
    assert all(e["type"] != "gap" for e in row["evidence"])
    assert m3_eligible(row)


def test_labels_come_from_the_human_not_the_agent():
    record = run()["record"]
    assert record["classification"]["incident_class"] != "deploy-regression"
    row = promote(record, "deploy-regression", "Bad deploy.", ["Bad deploy", "Bad config"])
    assert row["incident_class"] == "deploy-regression"
    assert row["expected_top_3"] == ["Bad deploy", "Bad config"]
    top = record["investigation"]["hypotheses"][0]["cause"]
    assert top not in row["expected_top_3"]


def test_only_failed_reads_cannot_be_promoted():
    record = run()["record"]
    record["investigation"]["evidence"] = [e for e in record["investigation"]["evidence"] if e["type"] == "gap"]
    with pytest.raises(PromotionError, match="no usable evidence"):
        promote(record, "ml-token-expiry", "x")


def test_an_invalid_label_is_refused():
    with pytest.raises(PromotionError, match="incident_class"):
        promote(run()["record"], "not-a-class", "x")


@mock_aws
def test_dynamo_sink_and_promote_cli_round_trip(tmp_path):
    ddb = boto3.resource("dynamodb", region_name="sa-east-1")
    table = ddb.create_table(
        TableName="guardia-incidents",
        KeySchema=[{"AttributeName": "incident_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "incident_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    table.put_item(Item={"incident_id": INCIDENT_ID, "status": "open", "graph_status": "pending_graph"})

    out = run(sink=DynamoRecordSink(table))
    item = table.get_item(Key={"incident_id": INCIDENT_ID})["Item"]
    assert item["graph_status"] == "done:hypotheses-ready" and item["status"] == "open"
    assert json.loads(item["postmortem_json"]) == out["record"]
    assert item["postmortem_md"].startswith("# Incident")

    code = promote_main([INCIDENT_ID, "--class", "ml-token-expiry", "--root-cause", "Expired token.", "--out", str(tmp_path)])
    assert code == 0
    row = json.loads((tmp_path / f"{INCIDENT_ID}.json").read_text(encoding="utf-8"))
    assert row["ground_truth_root_cause"] == "Expired token."
    assert promote_main([INCIDENT_ID, "--class", "ml-token-expiry", "--root-cause", "x", "--out", str(tmp_path)]) == 1


def test_promoted_row_with_non_ascii_text_passes_the_corpus_validator(tmp_path, capsys):
    record = run(runner=fake_tools(log_message="ERROR token expiró … refresh required"))["record"]
    record_file = tmp_path / "record.json"
    record_file.write_text(json.dumps(record), encoding="utf-8")
    corpus = tmp_path / "corpus"
    assert promote_main(["--record", str(record_file), "--class", "ml-token-expiry", "--root-cause", "Token expiró.", "--out", str(corpus)]) == 0
    assert "…" in (corpus / f"{INCIDENT_ID}.json").read_text(encoding="utf-8")
    assert validate(corpus) == 0
    assert "0 schema error(s)" in capsys.readouterr().out
