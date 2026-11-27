# Scoperyn

Scoperyn is a Rust gateway for authorizing tool requests made by artificial intelligence agents. It separates permission to propose an operation from permission to execute it. The default decision is denial unless a trusted policy explicitly permits the operation.

## Run locally

With Rust installed, initialize a fresh synthetic database once, then start the server:

```sh
cargo run -- demo-init
cargo run
```

Initialization prints fresh bearer tokens for `agent_acme`, `agent_other` and `manager_acme`. Keep them private; no external accounts are required. Initialization refuses a database containing identities. Both commands must use the same database.

| Environment variable | Default |
| --- | --- |
| `SCOPERYN_DB` | `scoperyn.db` (SQLite file in the working directory) |
| `SCOPERYN_ADDR` | `127.0.0.1:8787` |
| `SCOPERYN_ALLOW_NON_LOOPBACK` | Unset; binding outside loopback is refused unless set to `1` with a secured reverse proxy |

The default server is http://127.0.0.1:8787. In a second PowerShell terminal, try a permitted read:

```powershell
$base = 'http://127.0.0.1:8787'
$agent = @{ Authorization = 'Bearer ' + (Read-Host 'agent_acme token') }
$manager = @{ Authorization = 'Bearer ' + (Read-Host 'manager_acme token') }
Invoke-RestMethod "$base/health"
Invoke-RestMethod "$base/v1/tools" -Headers $agent
$read = @{ tool = 'customer.read'; resource = 'customer-001'; arguments = @{} }
Invoke-RestMethod "$base/v1/execute" -Method Post -Headers $agent -ContentType 'application/json' -Body ($read | ConvertTo-Json -Depth 8)
```

The response has `allowed: true`. Reading `customer-002` (another tenant) or `customer-003` (another owner in the same tenant) is denied for this agent.

For a sensitive operation, submit the exact request, obtain manager approval and resubmit:

```powershell
$request = @{ tool = 'admin.disable_customer'; resource = 'customer-001'; arguments = @{ reason = 'Synthetic demo' } }
Invoke-RestMethod "$base/v1/execute" -Method Post -Headers $agent -ContentType 'application/json' -Body ($request | ConvertTo-Json -Depth 8)
$approval = @{ subject_id = 'agent_acme'; request = $request; ttl_seconds = 60 }
$receipt = Invoke-RestMethod "$base/v1/approvals" -Method Post -Headers $manager -ContentType 'application/json' -Body ($approval | ConvertTo-Json -Depth 8)
$request.approval_id = $receipt.id
Invoke-RestMethod "$base/v1/execute" -Method Post -Headers $agent -ContentType 'application/json' -Body ($request | ConvertTo-Json -Depth 8)
Invoke-RestMethod "$base/v1/audit" -Headers $manager
```

The first execution returns `approval_required`; the approved execution updates the synthetic record. Reusing the approval is denied. The manager has the approver and auditor roles; agent credentials cannot issue approvals or read the audit log.

## Local development

Run the following from the repository root with a Rust toolchain installed:

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo test --all-targets
```

The synthetic scenario catalog can be checked with Python 3:

```sh
python demo/check_fixtures.py
python scripts/check_python.py
cargo build --bin scoperyn
python demo/smoke_http.py
```

The fixture checker validates the catalog, while the Rust suite verifies authorization and the live smoke harness exercises HTTP and MCP behavior against a temporary local database.

## Security design

- [Architecture](docs/architecture.md): trust boundaries and decision flow.
- [Threat model](docs/threat-model.md): abuse scenarios and residual risk.
- [Ratryx contract](docs/ratryx-contract.md): implemented transport and proposed integration requirements.
- [Benchoryx fixtures](fixtures/benchoryx/scenarios.json): synthetic expected decisions for regression testing.

This repository is a local reference implementation under development. Do not connect it to production credentials or treat the scenario catalog as proof of production readiness.
