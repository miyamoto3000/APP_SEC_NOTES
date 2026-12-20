# APP_SEC_NOTES — AppSec Lab Notes & Secure Remediation Playbook

Hands-on Application Security research documenting web & API vulnerabilities, Burp Suite PoCs, and backend code remediations (Java/Spring Boot & Python/FastAPI).

## Progress Tracker

| # | Vulnerability Class | CWE | Labs Solved | Focus / Notes |
|---|---------------------|-----|-------------|---------------|
| 01 | Path Traversal | CWE-22 | 1 / 6 | Query param vs URL path normalization, canonical checks |
| 02 | Access Control (IDOR) | CWE-284 | 0 / 13 | Vertical/horizontal escalation, RBAC fixes |
| 03 | SQL Injection | CWE-89 | 0 / 18 | Union-based, blind, parameterized queries |
| 04 | JWT & API Security | CWE-347 | 0 / 8 | Signature bypass, mass assignment, BOLA |

## Tech & Tooling
- **Testing:** Burp Suite Community Edition, PortSwigger Web Security Academy
- **Remediation Stack:** Java (Spring Boot), Python (FastAPI), SQL
