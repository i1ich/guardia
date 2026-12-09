"""Run the triage graph with the real model on real incident envelopes.

Usage:
    python evals/live_run.py --labels DIR --out DIR [--since ISO] [--budget N] [--write-records]

For each label file in --labels (incident JSON from the fault-injection
harness or the corpus), the script finds the newest matching incident row in
`guardia-incidents` (same alarm_name, opened at or after --since), rebuilds
the T5 envelope from it, and runs classify -> plan -> gather -> redact ->
hypothesize -> sufficiency with the model from `model.build_chat_model()`
and the real read-only tools, under the operator's own credentials.

It writes one result JSON per incident plus summary.json to --out. With
--write-records the postmortem node (T14) also writes each incident record
and its Markdown mirror onto the incident's row in guardia-incidents. Results
hold redacted evidence excerpts and model output: keep --out outside the
public repository.

Measured per incident: classification vs label, outcome, hand-off reason,
iterations, tokens, claims kept vs dropped by the citation parser (M3
input), and wall time. This is a measurement run, not the T16 eval suite.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "agent" / "src"))

import boto3  # noqa: E402
from boto3.dynamodb.conditions import Attr  # noqa: E402

from guardia_agent import model  # noqa: E402
from guardia_agent.classify import make_llm_classifier  # noqa: E402
from guardia_agent.graph import build_triage_graph  # noqa: E402
from guardia_agent.investigate import DEFAULT_TOKEN_BUDGET, make_chat_hypothesizer  # noqa: E402
from guardia_agent.postmortem import DynamoRecordSink  # noqa: E402

REGION = "sa-east-1"
INCIDENTS_TABLE = "guardia-incidents"
ENVELOPE_KEYS = ("source_system", "alarm_name", "timestamp", "metric", "threshold", "comparison", "window_seconds", "reason")


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def newest_envelope(table, alarm_name: str, since: str) -> tuple[str, dict[str, Any]] | None:
    rows, kwargs = [], {"FilterExpression": Attr("alarm_name").eq(alarm_name) & Attr("opened_at").gte(since)}
    while True:
        page = table.scan(**kwargs)
        rows += page["Items"]
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    if not rows:
        return None
    row = _plain(max(rows, key=lambda r: r["opened_at"]))
    return row["incident_id"], {k: row[k] for k in ENVELOPE_KEYS if k in row}


def run_one(graph, incident_id: str, envelope: dict[str, Any]) -> tuple[dict[str, Any], float]:
    started = time.monotonic()
    final = graph.invoke({"incident_id": incident_id, "envelope": envelope})
    return final, time.monotonic() - started


def summarize(label: dict[str, Any], incident_id: str, final: dict[str, Any], seconds: float) -> dict[str, Any]:
    hypotheses = final.get("hypotheses", [])
    kept = sum(len(h.get("claims", [])) for h in hypotheses)
    dropped = len(final.get("dropped_claims", []))
    return {
        "label_id": label["incident_id"],
        "incident_id": incident_id,
        "expected_class": label["incident_class"],
        "classified_as": final.get("incident_class"),
        "classification_source": final.get("classification_source"),
        "class_correct": final.get("incident_class") == label["incident_class"],
        "outcome": final.get("outcome"),
        "sufficiency_reason": final.get("sufficiency_reason"),
        "model_sufficient": final.get("model_sufficient"),
        "rejected_steps": len(final.get("rejected_steps", [])),
        "handoff_reason": final.get("handoff_reason"),
        "iterations": final.get("iteration", 0),
        "evidence_items": len(final.get("evidence", [])),
        "tokens_used": final.get("tokens_used", 0),
        "cost_usd": round(final.get("cost_usd", 0.0), 4),
        "record_written": final.get("record_written", False),
        "hypotheses": len(hypotheses),
        "claims_kept": kept,
        "claims_dropped": dropped,
        "top_hypothesis": hypotheses[0]["cause"] if hypotheses else None,
        "ground_truth": label.get("ground_truth_root_cause"),
        "seconds": round(seconds, 1),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--since", default="1970-01-01T00:00:00Z", help="ignore incident rows opened before this ISO time")
    parser.add_argument("--budget", type=int, default=DEFAULT_TOKEN_BUDGET)
    parser.add_argument("--write-records", action="store_true", help="write T14 records to guardia-incidents")
    args = parser.parse_args(argv)

    os.environ.setdefault("GUARDIA_RUNBOOKS_BUCKET", f"guardia-runbooks-{boto3.client('sts').get_caller_identity()['Account']}-{REGION}")
    chat = model.build_chat_model()
    table = boto3.resource("dynamodb", region_name=REGION).Table(INCIDENTS_TABLE)
    graph = build_triage_graph(
        llm_classify=make_llm_classifier(chat),
        hypothesizer=make_chat_hypothesizer(chat),
        token_budget=args.budget,
        record_sink=DynamoRecordSink(table) if args.write_records else None,
        model_id=chat.model_name,
    )
    args.out.mkdir(parents=True, exist_ok=True)

    summary = []
    for path in sorted(args.labels.glob("*.json")):
        label = json.loads(path.read_text(encoding="utf-8"))
        found = newest_envelope(table, label["alarm_name"], args.since)
        if found is None:
            print(f"SKIP {label['incident_id']}: no incident row for {label['alarm_name']} since {args.since}")
            continue
        incident_id, envelope = found
        print(f"RUN  {label['incident_id']} <- {incident_id}", flush=True)
        try:
            final, seconds = run_one(graph, incident_id, envelope)
        except Exception as exc:  # one broken incident must not hide the others
            print(f"FAIL {label['incident_id']}: {type(exc).__name__}: {exc}")
            summary.append({"label_id": label["incident_id"], "incident_id": incident_id, "error": f"{type(exc).__name__}: {exc}"})
            continue
        row = summarize(label, incident_id, final, seconds)
        summary.append(row)
        record = {k: v for k, v in final.items() if not k.startswith("_")}
        (args.out / f"{label['incident_id']}.json").write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
        print(
            f"     class {row['classified_as']} ({row['classification_source']}, correct={row['class_correct']}) "
            f"outcome {row['outcome']} {row['handoff_reason'] or ''} ({row['sufficiency_reason']}) iter {row['iterations']} "
            f"rejected {row['rejected_steps']} "
            f"tokens {row['tokens_used']} ${row['cost_usd']} record {row['record_written']} claims {row['claims_kept']}/{row['claims_dropped']} dropped {row['seconds']}s"
        )

    (args.out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
