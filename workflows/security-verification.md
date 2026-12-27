# Phase 7 — Security verification

Goal: prove that each fix works and broke nothing. A fix that was not re-tested is reported as "fix unverified", not "fixed".

## For every fix

1. **Replay the original attack**, with the same test that showed the flaw. It must now fail *for the right reason* (a 403 from the new check, not a 500 from a crash). Restart or rebuild first, and make sure you are testing the new code.
2. **Try to get around the fix**: another HTTP method, case or encoding change, trailing slash, array or object instead of a string, a nested field, a sibling endpoint reaching the same data, a direct call to the server action, two parallel requests.
3. **Confirm legitimate use still works** for each affected role.
4. **Search for siblings** of the same pattern once more.

If the finding was confirmed only by code trace, repeat the trace on the new code and say the verification was static. If a running test has become possible, prefer it.

## For the whole change

- Run tests, type check, lint and build, and compare with the baseline from Phase 6. Separate old failures from new ones.
- Start the app and exercise the main flows, especially after CSP, CORS, cookie or middleware changes, which often break things silently. Check the browser console for CSP violations.
- Rerun the scanners used in Phase 2 on the changed areas.
- Read the full diff as an attacker: new endpoints, new dependencies, error messages that reveal too much, a check placed after the side effect. `/security-review`, if available, is a useful second reader for a branch diff.
- Remove test accounts, data and temporary files you created.

## Record

Finding `status`: `fixed` only with `verification.result: passed`, the method and the evidence. Otherwise `fix-unverified`, or `open` if the test still succeeds. When a fix fails, return to Phase 6; do not weaken the test. Update the check status, keeping the original in `initial_status`.

Run `ledger.py validate --stage final`, then write `templates/final-security-report.md`.
