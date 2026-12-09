"""Promote a T14 incident record into a labelled corpus row (one command).

Usage:
    python evals/promote.py <incident_id> --class CLASS --root-cause TEXT
        [--expected TEXT ...] [--id SLUG] [--notes TEXT] --out DIR [--force]
    python evals/promote.py --record FILE ...   (a record JSON instead of the table)

The record comes from the incident's row in guardia-incidents
(`postmortem_json`, written by the postmortem node) or from a file. The
human adds only the labels: the incident class, the root cause and up to
three expected hypotheses (default: the root cause alone). The agent's own
classification and hypotheses are never copied into the labels, so a
promoted row cannot grade the agent against itself.

Everything else is taken from the record as it is: source system, alarm,
timestamp, severity and the evidence (redacted excerpts with their refs;
`gap` items, which are failed reads, are left out). The row is validated
against evals/schema/incident.schema.json before it is written. Keep --out
outside the public repository: the corpus holds operational detail.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SCHEMA_PATH = Path(__file__).parent / "schema" / "incident.schema.json"
REGION = "sa-east-1"
INCIDENTS_TABLE = "guardia-incidents"
EXCLUDED_EVIDENCE = {"gap"}


class PromotionError(ValueError):
    """The record cannot become a valid corpus row."""


def promote(
    record: dict[str, Any],
    incident_class: str,
    root_cause: str,
    expected: list[str] | None = None,
    incident_id: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    evidence = [
        {"type": e["type"], "ref": e["ref"], "excerpt": e.get("excerpt", "")}
        for e in record["investigation"]["evidence"]
        if e["type"] not in EXCLUDED_EVIDENCE
    ]
    if not evidence:
        raise PromotionError(f"record {record['incident_id']} has no usable evidence (only failed reads)")
    inv, cls = record["investigation"], record["classification"]
    origin = (
        f"promoted from record {record['incident_id']} (closed {record['closed_at']}); "
        f"agent said {cls['incident_class']} via {cls['source']}, outcome {inv['outcome']}"
    )
    row = {
        "incident_id": incident_id or record["incident_id"],
        "source_system": record["source_system"],
        "alarm_name": record["alarm_name"],
        "timestamp": record["opened_at"],
        "incident_class": incident_class,
        "evidence": evidence,
        "ground_truth_root_cause": root_cause,
        "expected_top_3": (expected or [root_cause])[:3],
        "notes": f"{notes}. {origin}" if notes else origin,
    }
    if cls.get("severity"):
        row["severity"] = cls["severity"]
    errors = sorted(Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))).iter_errors(row), key=str)
    if errors:
        raise PromotionError("; ".join(f"{'/'.join(map(str, e.path)) or '(row)'}: {e.message}" for e in errors))
    return row


def load_record_from_table(incident_id: str) -> dict[str, Any]:
    import boto3

    item = boto3.resource("dynamodb", region_name=REGION).Table(INCIDENTS_TABLE).get_item(
        Key={"incident_id": incident_id}
    ).get("Item")
    if not item:
        raise PromotionError(f"no incident {incident_id} in {INCIDENTS_TABLE}")
    if "postmortem_json" not in item:
        raise PromotionError(f"incident {incident_id} has no postmortem record yet (graph_status {item.get('graph_status')})")
    return json.loads(item["postmortem_json"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("incident_id", nargs="?", help="key in guardia-incidents")
    source.add_argument("--record", type=Path, help="a record JSON file instead of the table")
    parser.add_argument("--class", dest="incident_class", required=True, help="the true incident class (human label)")
    parser.add_argument("--root-cause", required=True, help="the true root cause, one sentence (human label)")
    parser.add_argument("--expected", action="append", help="an acceptable top-3 hypothesis; repeat up to 3 times")
    parser.add_argument("--id", help="corpus slug; default: the incident id")
    parser.add_argument("--notes")
    parser.add_argument("--out", type=Path, required=True, help="corpus directory (outside the public repo)")
    parser.add_argument("--force", action="store_true", help="overwrite an existing row")
    args = parser.parse_args(argv)

    try:
        record = json.loads(args.record.read_text(encoding="utf-8")) if args.record else load_record_from_table(args.incident_id)
        row = promote(record, args.incident_class, args.root_cause, args.expected, args.id, args.notes)
    except PromotionError as exc:
        print(f"not promoted: {exc}", file=sys.stderr)
        return 1
    target = args.out / f"{row['incident_id']}.json"
    if target.exists() and not args.force:
        print(f"not promoted: {target} exists (use --force to overwrite)", file=sys.stderr)
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(row, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"promoted {row['incident_id']} -> {target} ({len(row['evidence'])} evidence items)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
