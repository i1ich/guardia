"""Tests for spec/statements.md. Where the input space is small, every case is enumerated.

The expected values come from the statements, not from the code under test."""

import itertools
import json
import re
from pathlib import Path

import pytest
import yaml
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

from guardia_agent.classify import make_llm_classifier
from guardia_agent.graph import build_triage_graph
from guardia_agent.investigate import (
    MAX_ITERATIONS,
    Claim,
    Hypothesis,
    HypothesisOutput,
    PlanStepRequest,
    _items_from_result,
    assess_sufficiency,
    check_citations,
    make_chat_hypothesizer,
    route_sufficiency,
)
from test_redact import SEEDED_SECRETS
from test_triage import NOW, alarm

REPO = Path(__file__).resolve().parents[2]
SECRETS = list(SEEDED_SECRETS.values())
SECRET_TEXT = " ; ".join(f"{name} {value}" for name, value in SEEDED_SECRETS.items())


def log_tools(message):
    def runner(tool, args):
        return {"lines": [{"timestamp": "2026-09-29T15:40:00Z", "message": message}]} if tool == "query_logs" else {}

    return runner


# ------------------------------------------------------------- traceability


def test_every_invariant_has_code_and_tests():
    statements = (REPO / "spec/statements.md").read_text(encoding="utf-8")
    trace = yaml.safe_load((REPO / "spec/traceability.yaml").read_text(encoding="utf-8"))
    assert set(re.findall(r"^### (INV-\d+)", statements, re.M)) == set(trace)
    for name, entry in trace.items():
        assert entry["code"] and entry["tests"], name
        for ref in entry["code"]:
            path, symbol = ref.split("#")
            source = (REPO / path).read_text(encoding="utf-8")
            assert re.search(rf"(def|class|function|const) {symbol}\b", source), f"{name}: {ref}"
        for ref in entry["tests"]:
            path, test = ref.split("::")
            source = (REPO / path).read_text(encoding="utf-8")
            assert f"def {test}(" in source or f'test("{test}"' in source, f"{name}: {ref}"


# ------------------------------------------------------------ INV-01, INV-02


class RecordingChat:
    """A chat model that keeps every prompt and always asks for one more read."""

    def __init__(self):
        self.prompts = []

    def with_structured_output(self, schema, include_raw=False):
        chat = self

        class Structured:
            def invoke(self, prompt):
                chat.prompts.append(prompt)
                if include_raw:
                    return {"parsed": None, "raw": None}
                return schema(incident_class="ml-token-expiry")

        return Structured()


def test_inv01_no_secret_in_any_model_prompt():
    chat = RecordingChat()
    graph = build_triage_graph(
        llm_classify=make_llm_classifier(chat),
        hypothesizer=make_chat_hypothesizer(chat),
        tool_runner=log_tools(SECRET_TEXT),
    )
    graph.invoke({"envelope": alarm(reason=SECRET_TEXT), "now_epoch": NOW})
    assert len(chat.prompts) >= 2  # the classifier and at least one hypothesis round
    assert "[REDACTED-" in chat.prompts[-1]
    assert not [s for s in SECRETS for p in chat.prompts if s in p]


def test_inv02_checkpoints_hold_no_secret_from_tools():
    saver = MemorySaver()
    graph = build_triage_graph(
        hypothesizer=lambda payload: (HypothesisOutput(), 10),
        tool_runner=log_tools(SECRET_TEXT),
        checkpointer=saver,
    )
    config = {"configurable": {"thread_id": "inv02"}}
    graph.invoke({"envelope": alarm(), "now_epoch": NOW}, config)
    serde = JsonPlusSerializer()
    stored = b"".join(
        serde.dumps_typed(part)[1]
        for c in saver.list(config)
        for part in (c.checkpoint["channel_values"], [w[2] for w in c.pending_writes or []])
    )
    assert b"[REDACTED-" in stored
    assert not [s for s in SECRETS if s.encode() in stored]


# ------------------------------------------------------------------- INV-03


def test_inv03_every_surviving_claim_cites_existing_evidence():
    known = {"E1", "E2"}
    citations = [[], ["E1"], ["E2", "E1"], ["E9"], ["E1", "E9"]]
    for first, second in itertools.product(citations, repeat=2):
        claims = [Claim(text="a", evidence_ids=first), Claim(text="b", evidence_ids=second)]
        kept, dropped = check_citations(
            HypothesisOutput(hypotheses=[Hypothesis(rank=1, cause="c", claims=claims)]), known
        )
        good = [c for c in claims if c.evidence_ids and set(c.evidence_ids) <= known]
        assert [c for h in kept for c in h.claims] == good
        assert len(dropped) == (2 - len(good)) + (0 if good else 1)


# ------------------------------------------------------------ INV-04, INV-05

EVIDENCE = [
    {"id": "E1", "type": "log", "ref": "q#t1"},
    {"id": "E2", "type": "probe", "ref": "q#result"},
    {"id": "E3", "type": "log", "ref": "q#empty"},
    {"id": "E4", "type": "runbook", "ref": "q#name"},
    {"id": "E5", "type": "gap", "ref": "q#error"},
]
DIRECT = {"E1", "E2"}


def test_inv04_sufficiency_is_exactly_s1_to_s4():
    cited = [("E1",), ("E2",), ("E3",), ("E4",), ("E5",), ("E4", "E1")]
    shapes = list(itertools.product(("low", "medium", "high"), cited))
    seen = set()
    for count in range(4):  # the prompt asks for 3 hypotheses maximum
        for combo in itertools.product(shapes, repeat=count):
            hypotheses = [
                Hypothesis(rank=rank, cause="c", confidence=level, claims=[Claim(text="t", evidence_ids=list(ids))])
                for rank, (level, ids) in enumerate(combo, start=1)
            ]
            expected = bool(
                combo
                and combo[0][0] == "high"
                and DIRECT & set(combo[0][1])
                and all(level != "high" for level, _ in combo[1:])
            )
            sufficient, reason = assess_sufficiency(hypotheses, EVIDENCE)
            assert sufficient is expected, combo
            seen.add(reason)
    # Not vacuous: each rule fails for some input, and some input passes.
    assert seen == {
        "ok", "no-cited-hypothesis", "top-not-high-confidence", "top-cites-no-direct-evidence", "ambiguous-top"
    }


@pytest.mark.parametrize(
    "tool, result",
    [
        ("query_logs", {"lines": []}),
        ("get_metrics", {"datapoints": []}),
        ("recent_deployments", {"events": []}),
        ("search_runbook", {"results": []}),
        ("query_logs", {"error": "log group not found", "lines": []}),
    ],
)
def test_inv05_nothing_found_is_not_direct_evidence(tool, result):
    (item,) = _items_from_result(tool, {}, result)
    top = Hypothesis(rank=1, cause="c", confidence="high", claims=[Claim(text="t", evidence_ids=["E1"])])
    assert assess_sufficiency([top], [{**item, "id": "E1"}]) == (False, "top-cites-no-direct-evidence")


# ------------------------------------------------------------ INV-06, INV-07


def test_inv06_every_route_respects_the_bounds():
    step = {"tool": "param_metadata", "args": {"name": "/a"}}
    done_key = json.dumps([step["tool"], step["args"]], sort_keys=True)
    routes = set()
    for breach, sufficient, rounds, pending, executed in itertools.product(
        (None, "token-budget"), (False, True), range(MAX_ITERATIONS + 2), ([], [step]), ([], [done_key])
    ):
        route = route_sufficiency({
            "handoff_reason": breach, "sufficient": sufficient, "iteration": rounds,
            "pending_steps": pending, "executed_steps": executed,
        })
        routes.add(route)
        if breach:
            assert route == "handoff"
        if route == "gather":
            assert rounds < MAX_ITERATIONS and pending and not executed and not sufficient
    assert routes == {"done", "gather", "handoff"}


def asking(steps_for_round):
    calls = []

    def hypothesizer(payload):
        calls.append(payload)
        return HypothesisOutput(more_evidence=steps_for_round(len(calls))), 10

    hypothesizer.calls = calls
    return hypothesizer


def test_inv06_a_model_that_never_stops_is_stopped():
    hypothesizer = asking(lambda n: [PlanStepRequest(tool="param_metadata", args={"name": f"/p/{n}"})])
    graph = build_triage_graph(hypothesizer=hypothesizer, tool_runner=log_tools("x"))
    out = graph.invoke({"envelope": alarm(), "now_epoch": NOW})
    assert len(hypothesizer.calls) == MAX_ITERATIONS
    assert out["handoff_reason"] == "max-iterations"


def test_inv07_only_valid_read_steps_run_once():
    requested = [
        PlanStepRequest(tool="set_param", args={"name": "/a", "value": "b"}),
        PlanStepRequest(tool="query_logs", args={"window_minutes": 5}),  # no function
        PlanStepRequest(tool="param_metadata", args={"name": "/same"}),
    ]
    calls = []

    def runner(tool, args):
        calls.append((tool, json.dumps(args, sort_keys=True)))
        return {}

    graph = build_triage_graph(hypothesizer=asking(lambda n: requested), tool_runner=runner)
    out = graph.invoke({"envelope": alarm(), "now_epoch": NOW})
    assert "set_param" not in [tool for tool, _ in calls]
    assert not [args for tool, args in calls if tool == "query_logs" and "function" not in args]
    assert calls.count(("param_metadata", '{"name": "/same"}')) == 1
    assert len(calls) == len(set(calls))
    assert out["rejected_steps"]
