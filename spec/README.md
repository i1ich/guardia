# Guardia specification

This directory tells what the deterministic part of Guardia must do. The code
must agree with it. Do not change a statement to agree with the code.

| File | Content |
| --- | --- |
| [statements.md](statements.md) | The invariants, and the properties that are not yet true |
| [traceability.yaml](traceability.yaml) | Each invariant, its code and its tests |

## Scope

The specification covers redaction, citations, sufficiency, the limits of the
loop, tool requests, IAM, intake and the incident record.

It does not cover the quality of a diagnosis. A model gives the diagnosis. The
incident corpus and the live runs in `evals/` measure it.

It does not cover performance, or how the AWS services behave.

## Rules

1. The operator owns `statements.md`. An agent or a contributor changes it only
   with the approval of the operator. Tests and code are open to change.
2. Each invariant has an identifier, code and at least one test.
   `agent/tests/test_invariants.py` stops the build if one is missing.
3. Add a statement before you change a behavior that it covers.
4. When you correct an open property, move it to the invariants.

CAUTION: A passing test shows that the code agrees with the statement for the
tested inputs only. It does not show that the statement is correct.
