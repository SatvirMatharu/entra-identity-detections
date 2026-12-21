# KQL: Entra identity detections

> As an identity security practitioner, I run real Entra attacks in my own lab, then build and test the KQL detections and the fixes.

Detections, labs and notes from my Microsoft Entra ID attack-and-detection practice.
Every attack here was run only against my own lab tenant and test users I created.
Tenant IDs, domains, user names, IP addresses and keys are removed or blurred.

## Layout

| Folder | What goes in it |
| --- | --- |
| `detections/` | One folder per detection: the rule, a ~300-word note (attack, log evidence, what it catches, what it misses) and a redacted proof row |
| `labs/` | Lab write-ups: what I set up, broke and proved |
| `notes/` | Working notes, starting with `kql-basics.md` |

## Lab setup

- Lab tenant: Microsoft 365 developer sandbox (Entra ID P2), not any employer or client tenant.
- Logs: Log Analytics workspace with Microsoft Sentinel; SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs and MicrosoftGraphActivityLogs.
- Cost controls: 1 GB daily cap and short retention on the workspace.

## Detections

| # | Detection | Status |
| --- | --- | --- |
| 1 | [Risky OAuth consent grant](detections/consent-grant/) | Tested in the lab |
| 2 | Device code sign-in | In progress (attack found in the logs Dec 20) |
