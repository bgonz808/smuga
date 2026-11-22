# 0006: Experiments are isolated from product code

Status: Accepted
Date: 2026-11-22

## Context

The owner required that feasibility and architecture experiments stay
separate from the product tree: "organization is a MUST".

## Decision

- Experiments live in `experiments/NNN-name/`, each answering one question,
  with its own README, scripts and outputs.
- Product code lives in `crates/` and never depends on anything under
  `experiments/`.
- Third-party source and binaries (`third_party/`), local toolchains
  (`.tools/`) and raw outputs (`out/raw/`) are never committed.
- When an experiment's result drives the design, the decision is recorded
  here in `docs/dev/decisions/`, and the experiment is cited.

## Consequences

- Reproducing an experiment needs the inputs fetched again; each README
  records versions and hashes for that reason.
