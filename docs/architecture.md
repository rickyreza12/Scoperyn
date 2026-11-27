# Architecture

Scoperyn is a Rust service using Axum and a local SQLite database. Both its HTTP (Hypertext Transfer Protocol) routes and minimal Model Context Protocol (MCP) endpoint call the same authorization and synthetic execution core. The core stores identities, token hashes, roles, permissions, resources, approvals, budgets, policy revision and audit events in SQLite. No external service or account is required.

```mermaid
flowchart LR
  A[Agent / orchestrator] --> G[Gateway]
  H[Independent human reviewer] --> G
  P[Trusted policy] --> G
  G --> D{Decision}
  D -->|Allow| E[Restricted executor]
  D -->|Deny or approval required| A
  G --> L[Audit record]
```

## Decision contract

The gateway authenticates bearer tokens against stored SHA-256 (Secure Hash Algorithm, 256-bit) digests. Active agents and services may execute tools; humans with appropriate roles may approve or inspect audits. Role-Based Access Control (RBAC) grants tool permissions through role memberships. Attribute-Based Access Control (ABAC) checks tenant, resource owner or explicit scope, resource classification and caller clearance. The fixed tool catalog enforces argument shapes and bounds. Missing permissions, missing budgets and exhausted budgets deny execution.

Human approval requires an active same-tenant reviewer with the approver role. The stored receipt binds the subject, tool, resource, argument digest, issuer, expiration and policy revision. Execution rechecks access and approval, then performs the local operation, increments its budget counter, consumes approval and inserts an audit record in one immediate SQLite transaction. A replay, altered request or stale revision is rejected. Approvals expire after 1–3600 seconds.

## Operational boundary

The current executor reads and modifies synthetic local data only. It does not dispatch external tool calls. An external integration must prevent bypass paths, isolate executor credentials and define retry deduplication; the local transaction does not guarantee exactly-once execution of an external side effect.

Execution audit records contain event identifiers, actor, tool, resource, decision, reason, revision and timestamp. An active human auditor can retrieve up to 100 recent events for identities in their tenant. HTTP authentication failures rejected before core execution and approval issuance are not covered by this execution audit. The database is durable on disk but is not a tamper-proof audit store. The service defaults to loopback, has an 8 KiB JSON request limit, and serializes access to its local gateway. It does not provide transport encryption, distributed coordination across independent databases, production identity lifecycle management or a general network rate limiter.
