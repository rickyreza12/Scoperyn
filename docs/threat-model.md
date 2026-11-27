# Threat model

## Assets and trust boundaries

Protect tool credentials, tenant data, policy integrity, human approval state and audit records. The agent, model output, retrieved text and tool arguments are untrusted. The policy administrator, authenticated reviewer and restricted executor occupy distinct trusted roles. A compromised administrator or executor is outside the gateway's isolated protection boundary.

| Scenario | Expected control |
| --- | --- |
| Unknown tool or operation | Deny by default |
| Agent claims it is a human reviewer | Independently authenticate reviewer |
| Agent requests another tenant's resource | Resolve tenant from trusted identity and enforce scope |
| Approval is supplied for changed arguments | Bind approval to the exact canonical request |
| Approval is redeemed twice | Atomic single-use consumption |
| Approval is expired | Check trusted time and deny |
| Policy changes after approval | Reject approval bound to an obsolete revision |
| Routine read is explicitly permitted | Allow within the assigned scope |
| Sensitive operation needs review | Require independent approval before execution |
| Gateway is unavailable | Executor fails closed |

## Scenario labels

Vulnerable describes an unsafe hypothetical baseline; fixed describes the expected gateway decision for the same request. Near-miss describes a superficially similar request that differs in a security-relevant field. Legitimate describes authorized activity that should remain usable.

## Residual risks

A permitted text argument can still contain deceptive instructions; the current fixed synthetic executor treats it as data and does not grant new authority. Human reviewers can be deceived, and broad roles can authorize harmful operations. No independent review interface or multifactor authentication is supplied. Bearer token theft permits impersonation until revocation; tokens must remain outside agent-visible prompts and logs.

SQLite transactions protect local execution and approval consumption, but a privileged database or host operator can alter state and audit records. The audit endpoint is tenant-scoped and limited to 100 entries; it excludes pre-core authentication failures and approval issuance. Database files require operating-system access protection and backup. The service uses local plaintext HTTP by default; exposing it remotely requires encrypted transport and appropriate authentication infrastructure.

Call budgets are persistent per subject and tool, not a network rate limiter. Request body limits do not prevent connection floods or database contention. The local executor does not access external systems; introducing them requires separate credential isolation, bypass prevention, retry deduplication and failure recovery. Independent databases do not share approval consumption or policy changes.
