# Phase 3 — Threat analysis

Goal: decide what to test first and how much it matters. Keep it to about a page; it is a prioritisation tool.

## 1. Assets
What would hurt if read, changed or made unavailable? Name them concretely ("customer addresses in `orders`"), not generically ("data").

## 2. Attackers

| Attacker | Starts with |
|---|---|
| Anonymous visitor or bot | The public URL and the JavaScript bundle |
| Registered user | A valid low-privilege account (free to create if sign-up is open) |
| Other tenant's user or admin | A valid account in the wrong organisation |
| Malicious content author | Data shown to other users or staff, or read by an LLM |
| Third party or impostor of one | A webhook, callback or integration endpoint |
| Supply chain | A dependency, a CI action, a third-party script |
| Leaked credential holder | A token from the repo, logs or a bundle |

Keep only those that apply. Consider insiders when there is an admin area.

## 3. Trust boundaries
List where data crosses from less to more trusted: browser to server, server to database, webhook to server, user content to admin screen, CI to production. For each, name the control that guards it and whether you have seen it work.

## 4. Attack paths
Combine candidates. Two MEDIUM issues that chain (user enumeration plus unlimited login attempts; stored XSS plus an admin panel without CSP) can be one HIGH path. Write each as: *attacker → step → step → impact*, and mark every step confirmed or assumed.

## 5. Priority

Priority = impact × likelihood, with ties broken by how easy the test is. Test in this order:
1. Anonymous attacker reaching sensitive data, code execution or money.
2. Ordinary user reaching another user's or an admin's capabilities.
3. Issues needing victim interaction or unusual conditions.
4. Hardening gaps.

**Exit criteria:** ranked test list, each line with candidate, attacker, expected impact, planned test and whether that test is permitted.
