# Statements

Terms:

- **Secret**: a string that a pattern in `redact.py` matches. A secret that no
  pattern matches is outside these statements.
- **Direct evidence**: an item of type log, metric, stack_event or probe that
  reports something that was found.

## Invariants

### INV-01. No secret goes into a model prompt

This is true for the classifier prompt and for each hypothesis prompt, for the
alarm envelope and for the evidence.

### INV-02. Tool results enter graph state without secrets

The placeholder mapping in graph state holds no secret values.

Limit: the alarm envelope is in graph state as intake received it.

### INV-03. Each claim that stays cites evidence that exists

A claim with no evidence id, or with an unknown id, is removed. A hypothesis
with no claim left is removed. Each removal is recorded.

### INV-04. Code decides sufficiency

The evidence is sufficient if, and only if, all of these are true:

- S1: at least one hypothesis stays.
- S2: the top hypothesis has confidence high.
- S3: the top hypothesis cites direct evidence.
- S4: no other hypothesis has confidence high.

The `sufficient` flag of the model has no effect.

### INV-05. An empty result is not direct evidence

A read that found nothing, a failed read and a runbook do not satisfy S3.

### INV-06. Each run stops

A run has 3 rounds maximum. No model call starts after the token budget is
spent. A spent budget gives a hand-off.

### INV-07. Only valid read steps run

A step that the model requests runs only if it names a read tool and its
arguments are valid. A step runs one time maximum.

### INV-08. The roles have limits

No execution role can delete, use IAM or write billing data. The graph Lambda
reads the values of the model parameters only.

### INV-09. One alarm gives one incident in a dedup window

### INV-10. One incident gives one graph run maximum

### INV-11. Each run that reaches the end leaves a record

The record agrees with `evals/schema/record.schema.json` and holds no secret.

### INV-12. A claimed incident gets a final status

After a Lambda timeout the incident has the status `failed:timeout`. A late
run cannot overwrite a final status. A failure cannot overwrite `done:*`.

## Not yet true

These properties are necessary and the code does not have them.

### OPEN-01. A lost run gets a final status without a later start

A crash or an out-of-memory kill leaves the incident at `running`. The next
start for the same incident marks it `failed:abandoned`. An incident with no
later start stays at `running`.

### OPEN-02. A citation gives the same evidence later

A `ref` holds a time window relative to the time of the read, not two fixed
times.

### OPEN-03. The cited evidence supports the claim

The parser checks that the id exists. It does not check the content. The
`cause` text has no citation. The model sets the confidence that S2 and S4 use.
A test cannot prove this property. The evals measure it.
