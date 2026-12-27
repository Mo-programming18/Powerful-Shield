# SEED Labs — attack knowledge for designing safe tests

SEED Labs (https://seedsecuritylabs.org, by Wenliang Du) are university teaching labs in containers. They are **not a scanner** and do not run against the user's project. Use them to understand *why* an attack works, then write a minimal test for the real application. Do not copy lab payloads into a user's environment: labs assume disposable machines, and some payloads (worms, destructive SQL) are harmful elsewhere.

| Lab | Lesson that transfers | Use in |
|---|---|---|
| [Cross-site Scripting](https://seedsecuritylabs.org/Labs_20.04/Web/Web_XSS_Elgg/) | Stored script acts *as* the victim and can spread. CSRF tokens do not stop it. CSP does its work by blocking inline script | FE-02, FE-05 |
| [Cross-site Request Forgery](https://seedsecuritylabs.org/Labs_20.04/Web/Web_CSRF_Elgg/) | The server cannot tell a forged request by its cookie. Compare token with SameSite behaviour for GET and POST | BE-08 |
| [SQL Injection](https://seedsecuritylabs.org/Labs_20.04/Web/Web_SQL_Injection/) | SELECT and UPDATE injection differ in impact. Prepared statements work because code and data travel separately | DB-03 |
| [Clickjacking](https://seedsecuritylabs.org/Labs_20.04/Web/Web_Clickjacking_Cupcakes/) | A framing page can defeat script-based frame busting, but it cannot remove the target's response headers | FE-06 |
| [Shellshock](https://seedsecuritylabs.org/Labs_20.04/Web/Shellshock/) | Headers can become environment variables of a child process: data reaching an unexpected interpreter | BE-02 |
| [Race Condition](https://seedsecuritylabs.org/Labs_20.04/Software/Race_Condition/) | The gap between check and use is the bug. Shrinking it is not a fix; atomicity is | ADV-01 |

The site also has cryptography and network labs (https://seedsecuritylabs.org/labs.html). Look there for topics such as hash length extension (RE-07) or DNS rebinding (BE-03), and check that the page exists before linking to it.

## From lab to controlled test

1. **Precondition**: what must be true for the attack to work? Is it true here? If not, stop: the check passes or does not apply.
2. **Observable**: what is the smallest harmless effect that proves it?
3. **Control**: the same request without the attack.
4. **Countermeasure**: which defence does the lab study, and does the app have it? Does it cover every path?
5. **Recreate elsewhere if risky**: if the safe version is not convincing, reproduce the pattern in a scratch project, not in the user's app.
