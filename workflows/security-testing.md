# Phase 4 — Security testing

Goal: turn candidates into confirmed findings or rejected ones, with evidence.

## Before sending anything

- Apply the authorization table in `SKILL.md`. Localhost is safe only if what is *behind* it is local: check database URLs, payment keys and mail settings (by key name and host, without printing secrets) before starting the app.
- Use test accounts and fake data: two ordinary users (A and B) and one admin, as roles require.
- Give test data a recognisable marker such as `pshield-test`, and clean up what you created.
- Note the process ID of any server you start, and stop only that one when finished.
- If the app cannot run, do not force it by editing the project. Test the function in isolation from a scratch folder outside the project, or confirm by code trace, or mark NOT VERIFIED.

## Kinds of testing

| Method | Use for | Strength of evidence |
|---|---|---|
| Dynamic request against the running app | Access control, injection, sessions, headers, tampering | Strongest |
| Test in the project's own framework | Handler logic; can later become the regression test | Strong |
| Isolated execution of the function | Sanitisers, validators, path and URL checks | Strong, if the call path is also shown |
| Complete code trace | Missing checks | Good, when every step is cited |
| Tool report alone | Leads | Weak until reviewed |

For attack-class recipes, use the matrix in `references/advanced-testing.md`. Run only rows whose signal is present.

## Rules for a good test

1. **Minimum proof.** Stop once the flaw is shown. Read one record that belongs to test user B, not the table. Use a harmless marker, not a working weapon.
2. **Control case.** Show the legitimate request succeeding too. "403 for everyone" may be a broken test, not good protection.
3. **Right reason.** Look at the response and the state, not just the status code: a 200 can carry an error, a 500 can have written the row, a 404 may be a wrong URL.
4. **Bounded volume.** For rate limits, 20-30 quick requests locally are usually enough to show there is no limit.
5. **Second attempt for negatives.** Before PASS on a high-risk item, try a variant: another method, encoding, content type, or an array or object where a string is expected.

## Evidence

Record the request (method, path, role, relevant body), the relevant part of the response, and `file:line`. Redact tokens, cookies, secrets and personal data. Keep the test scripts in `<workdir>/tests/`: Phase 7 must rerun *the same* test.

## Outcomes

- Demonstrated, or fully traced: finding `state: confirmed`, check VULNERABLE.
- Protection missing, exploit not shown: finding `state: potential`, check NEEDS FIX.
- Disproved: drop the candidate, check PASS with that evidence.
- Blocked: check NOT VERIFIED with the reason.

After each confirmed finding, search for the same pattern across the codebase.

**Exit criteria:** `ledger.py validate --stage initial` passes. Then write the initial report.

## Phase 5 checkpoint

Read the **Approval** table in `workflows/vulnerability-remediation.md` first, since the report states which fixes need approval. Then fill `templates/initial-security-report.md`. Show the user the top findings and the proposed fix order. In a "fix it" request, continue with fixes that need no approval and ask once, together, about those that do. In an audit request, stop here and ask what to fix.
