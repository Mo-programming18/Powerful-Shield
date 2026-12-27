# OWASP mapping and guidance

Use this to label findings and check coverage. Labels help the reader; they never decide severity. Verified in December 2026: check the official pages if much time has passed.

## OWASP Top 10:2025

| ID | Category | Main modules |
|---|---|---|
| A01 | Broken Access Control | AUTHZ, API-02 to 04, BE-03, BE-08 |
| A02 | Security Misconfiguration | INFRA, BE-07, API-09 |
| A03 | Software Supply Chain Failures | DEP, REPO-05 |
| A04 | Cryptographic Failures | AUTHN-02, DB-07, INFRA-01, SEC |
| A05 | Injection | FE-02, FE-03, DB-03, DB-04, BE-02 |
| A06 | Insecure Design | ADV-02, RE-04, BE-11 |
| A07 | Authentication Failures | AUTHN |
| A08 | Software or Data Integrity Failures | BE-09, INT-02, RE-07, REPO-05 |
| A09 | Security Logging and Alerting Failures | BE-13 |
| A10 | Mishandling of Exceptional Conditions | BE-06, SEC-05 |

Compared with 2021: SSRF is no longer a separate category, supply chain failures and exceptional conditions are new. Do not mix 2021 and 2025 numbers.

## OWASP API Security Top 10:2023

| ID | Category | Checks |
|---|---|---|
| API1 | Broken Object Level Authorization | API-03 |
| API2 | Broken Authentication | API-02, AUTHN |
| API3 | Broken Object Property Level Authorization | API-05, API-06 |
| API4 | Unrestricted Resource Consumption | BE-11, API-08, ADV-03 |
| API5 | Broken Function Level Authorization | API-04 |
| API6 | Unrestricted Access to Sensitive Business Flows | ADV-02, RE-06 |
| API7 | Server Side Request Forgery | BE-03 |
| API8 | Security Misconfiguration | API-09, INFRA-02 |
| API9 | Improper Inventory Management | API-01 |
| API10 | Unsafe Consumption of APIs | INT-05 |

## ASVS 5.0.0 (verification requirements)

Chapters: V1 Encoding and Sanitization, V2 Validation and Business Logic, V3 Web Frontend Security, V4 API and Web Service, V5 File Handling, V6 Authentication, V7 Session Management, V8 Authorization, V9 Self-contained Tokens, V10 OAuth and OIDC, V11 Cryptography, V12 Secure Communication, V13 Configuration, V14 Data Protection, V15 Secure Coding and Architecture, V16 Security Logging and Error Handling, V17 WebRTC.

Levels: L1 is the minimum, L2 suits most applications, L3 is for the highest assurance. Suggest L1 for a small public app and L2 when it has accounts, personal data or money.

Cite requirements with their version, as `v5.0.0-<chapter>.<section>.<requirement>`. The numbering changed completely from 4.0, so do not cite from memory: cite the chapter only, unless you opened the requirement text at https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en. This skill does not perform a full ASVS verification, so never claim ASVS compliance.

## WSTG (testing guide)

Stable version 4.2: https://wstg.owasp.org/v4.2/. Categories: INFO, CONF, IDNT, ATHN, ATHZ, SESS, INPV, ERRH, CRYP, BUSL, CLNT, APIT. The version 5 draft renames the injection group (`INPV` to `INJT`) and renumbers tests, so always write the version with a code, for example "WSTG 4.2 WSTG-ATHZ-04 (IDOR)".

## Secure Coding Practices

The Quick Reference Guide is archived, and its content moved to the OWASP Developer Guide. For current, concrete advice use the Cheat Sheet Series: https://cheatsheetseries.owasp.org/. Each module file lists the relevant sheets. Open the sheet when choosing parameters or a non-trivial design.

## CWE quick map

XSS 79 · SQLi 89 · command injection 78 · path traversal 22 · CSRF 352 · SSRF 918 · IDOR 639 · missing authorization 862 · incorrect authorization 863 · missing authentication 306 · mass assignment 915 · hardcoded credentials 798 · open redirect 601 · unrestricted upload 434 · deserialization 502 · session fixation 384 · weak password hash 916 · race condition 362 · information exposure 200 · missing rate limit 770 or 307 (login) · signature not verified 347 · NoSQL injection 943.
