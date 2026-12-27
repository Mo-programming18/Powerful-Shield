<!-- Phase 5. Remove comments and empty sections. Write the summary so that a non-specialist understands it. -->
# Security assessment: [project]

**Date:** · **Version or commit:** · **Assessed:** [source, local app, staging] · **Not assessed:**

## Summary
[3-6 sentences: overall state, the worst problem and its consequence, what is done well, what should happen first.]

**Act now:** [credentials to rotate or exposures to close today. Remove if none.]

| # | Finding | Severity | State | Where |
|---|---|---|---|---|

## The application
[Architecture in a few lines: frontend, backend, data, identity, integrations, deployment. Existing protections.]

## Threats considered
[Relevant attackers and the main attack paths. Mark each step confirmed or assumed.]

## Findings
<!-- A vulnerability-report.md block each, most severe first. Confirmed ones before potential ones. -->

## Proposed fix order
| Order | Fix | Findings | Needs your approval? |
|---|---|---|---|

## Not verified
| Check | Why | How to close it |
|---|---|---|

## Not applicable
[Modules and checks skipped, with the reason, briefly.]

## Method and tools
| Tool or method | Ran? | Version or note |
|---|---|---|

[Limits: what this kind of review can miss.]

## All checks
<!-- Paste the output of: ledger.py render ledger.json -->
