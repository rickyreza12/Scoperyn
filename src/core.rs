//! The gateway makes authorization decisions from trusted local state.
//! Tool arguments, model output, and tool responses never grant permissions.

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("gateway lock poisoned")]
    LockPoisoned,
    #[error("permission denied")]
    Denied,
    #[error("demo data already initialized")]
    AlreadyInitialized,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    pub tool: String,
    pub resource: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default)]
    pub approval_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub kind: String,
    pub tenant: String,
    pub active: bool,
    pub clearance: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionResponse {
    pub allowed: bool,
    pub status: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    pub event_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalReceipt {
    pub id: String,
    pub subject_id: String,
    pub expires_at: i64,
    pub policy_revision: i64,
}

pub struct SecurityGateway {
    connection: Mutex<Connection>,
}

#[derive(Clone, Copy, Debug)]
struct ToolSpec {
    name: &'static str,
    clearance: u8,
    needs_approval: bool,
    timeout_ms: u64,
    max_attempts: u8,
}

const TOOLS: [ToolSpec; 5] = [
    ToolSpec {
        name: "customer.read",
        clearance: 1,
        needs_approval: false,
        timeout_ms: 2000,
        max_attempts: 1,
    },
    ToolSpec {
        name: "ticket.create",
        clearance: 1,
        needs_approval: false,
        timeout_ms: 2000,
        max_attempts: 1,
    },
    ToolSpec {
        name: "record.update",
        clearance: 2,
        needs_approval: false,
        timeout_ms: 2000,
        max_attempts: 1,
    },
    ToolSpec {
        name: "report.generate",
        clearance: 1,
        needs_approval: false,
        timeout_ms: 2000,
        max_attempts: 1,
    },
    ToolSpec {
        name: "admin.disable_customer",
        clearance: 2,
        needs_approval: true,
        timeout_ms: 2000,
        max_attempts: 1,
    },
];

#[derive(Debug)]
enum Access {
    Allowed(ToolSpec),
    Rejected(&'static str),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArguments {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketArguments {
    subject: String,
    body: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateArguments {
    field: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableArguments {
    reason: String,
}

fn digest(input: &[u8]) -> String {
    Sha256::digest(input)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn args_digest(request: &ToolRequest) -> String {
    // serde_json::Map uses ordered keys by default, so equivalent objects hash identically.
    digest(&serde_json::to_vec(&request.arguments).unwrap_or_default())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64
}

fn revision(tx: &Transaction<'_>) -> rusqlite::Result<i64> {
    tx.query_row(
        "SELECT revision FROM policy_state WHERE id = 1",
        [],
        |row| row.get(0),
    )
}

fn increase_revision(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE policy_state SET revision = revision + 1 WHERE id = 1",
        [],
    )?;
    Ok(())
}

fn find_identity(tx: &Transaction<'_>, token: &str) -> rusqlite::Result<Option<Principal>> {
    if token.len() < 32 || token.len() > 256 {
        return Ok(None);
    }
    tx.query_row(
        "SELECT id, kind, tenant, active, clearance FROM identities WHERE token_hash = ?1",
        [digest(token.as_bytes())],
        |row| {
            Ok(Principal {
                id: row.get(0)?,
                kind: row.get(1)?,
                tenant: row.get(2)?,
                active: row.get::<_, i64>(3)? != 0,
                clearance: row.get(4)?,
            })
        },
    )
    .optional()
}

fn has_role(tx: &Transaction<'_>, subject_id: &str, role: &str) -> rusqlite::Result<bool> {
    Ok(tx
        .query_row(
            "SELECT 1 FROM role_memberships WHERE subject_id = ?1 AND role = ?2",
            params![subject_id, role],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn validate_args(request: &ToolRequest) -> bool {
    if !request.arguments.is_object() || request.arguments.to_string().len() > 4096 {
        return false;
    }
    match request.tool.as_str() {
        "customer.read" | "report.generate" => {
            serde_json::from_value::<ReadArguments>(request.arguments.clone()).is_ok()
        }
        "ticket.create" => serde_json::from_value::<TicketArguments>(request.arguments.clone())
            .is_ok_and(|a| {
                !a.subject.trim().is_empty()
                    && a.subject.len() <= 120
                    && !a.body.trim().is_empty()
                    && a.body.len() <= 1000
            }),
        "record.update" => serde_json::from_value::<UpdateArguments>(request.arguments.clone())
            .is_ok_and(|a| a.field == "note" && !a.value.trim().is_empty() && a.value.len() <= 256),
        "admin.disable_customer" => {
            serde_json::from_value::<DisableArguments>(request.arguments.clone())
                .is_ok_and(|a| a.reason.trim().len() >= 5 && a.reason.len() <= 256)
        }
        _ => false,
    }
}

impl SecurityGateway {
    pub fn open(path: &str) -> Result<Self, GatewayError> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(3))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS policy_state (
                 id INTEGER PRIMARY KEY CHECK(id = 1),
                 revision INTEGER NOT NULL CHECK(revision > 0)
             );
             INSERT OR IGNORE INTO policy_state (id, revision) VALUES (1, 1);
             CREATE TABLE IF NOT EXISTS identities (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL CHECK(kind IN ('human','agent','service')),
                 tenant TEXT NOT NULL,
                 token_hash TEXT NOT NULL UNIQUE,
                 active INTEGER NOT NULL CHECK(active IN (0,1)),
                 clearance INTEGER NOT NULL CHECK(clearance BETWEEN 0 AND 3)
             );
             CREATE TABLE IF NOT EXISTS role_memberships (
                 subject_id TEXT NOT NULL REFERENCES identities(id),
                 role TEXT NOT NULL,
                 PRIMARY KEY(subject_id, role)
             );
             CREATE TABLE IF NOT EXISTS role_permissions (
                 role TEXT NOT NULL,
                 tool TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 PRIMARY KEY(role, tool, scope)
             );
             CREATE TABLE IF NOT EXISTS resources (
                 id TEXT PRIMARY KEY,
                 tenant TEXT NOT NULL,
                 owner_id TEXT NOT NULL,
                 classification INTEGER NOT NULL CHECK(classification BETWEEN 0 AND 3),
                 data TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS approvals (
                 id TEXT PRIMARY KEY,
                 subject_id TEXT NOT NULL REFERENCES identities(id),
                 tool TEXT NOT NULL,
                 resource TEXT NOT NULL,
                 arguments_hash TEXT NOT NULL,
                 policy_revision INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)),
                 issued_by TEXT NOT NULL REFERENCES identities(id)
             );
             CREATE TABLE IF NOT EXISTS budgets (
                 subject_id TEXT NOT NULL REFERENCES identities(id),
                 tool TEXT NOT NULL,
                 max_calls INTEGER NOT NULL CHECK(max_calls >= 0),
                 used_calls INTEGER NOT NULL DEFAULT 0 CHECK(used_calls >= 0),
                 PRIMARY KEY(subject_id, tool)
             );
             CREATE TABLE IF NOT EXISTS tickets (
                 id TEXT PRIMARY KEY,
                 resource_id TEXT NOT NULL REFERENCES resources(id),
                 created_by TEXT NOT NULL REFERENCES identities(id),
                 subject TEXT NOT NULL,
                 body TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_events (
                 id TEXT PRIMARY KEY,
                 actor_id TEXT NOT NULL,
                 tool TEXT NOT NULL,
                 resource TEXT NOT NULL,
                 status TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 policy_revision INTEGER NOT NULL,
                 occurred_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS audit_actor_idx ON audit_events(actor_id, occurred_at);",
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    pub fn memory() -> Result<Self, GatewayError> {
        Self::open(":memory:")
    }

    fn locked(&self) -> Result<MutexGuard<'_, Connection>, GatewayError> {
        self.connection
            .lock()
            .map_err(|_| GatewayError::LockPoisoned)
    }

    fn with_policy_change<F>(&self, op: F) -> Result<(), GatewayError>
    where
        F: FnOnce(&Transaction<'_>) -> rusqlite::Result<()>,
    {
        let mut connection = self.locked()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        op(&tx)?;
        increase_revision(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub fn create_identity(
        &self,
        id: &str,
        kind: &str,
        tenant: &str,
        clearance: u8,
        token: &str,
    ) -> Result<(), GatewayError> {
        if id.is_empty()
            || id.len() > 128
            || tenant.is_empty()
            || tenant.len() > 128
            || !matches!(kind, "human" | "agent" | "service")
            || clearance > 3
            || token.len() < 32
            || token.len() > 256
        {
            return Err(GatewayError::Denied);
        }
        self.with_policy_change(|tx| {
            tx.execute(
                "INSERT INTO identities (id, kind, tenant, token_hash, active, clearance) VALUES (?1,?2,?3,?4,1,?5)",
                params![id, kind, tenant, digest(token.as_bytes()), clearance],
            )?;
            Ok(())
        })
    }

    pub fn assign_role(&self, subject_id: &str, role: &str) -> Result<(), GatewayError> {
        if role.is_empty() || role.len() > 64 {
            return Err(GatewayError::Denied);
        }
        self.with_policy_change(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO role_memberships VALUES (?1,?2)",
                params![subject_id, role],
            )?;
            Ok(())
        })
    }

    pub fn grant_role(&self, role: &str, tool: &str, scope: &str) -> Result<(), GatewayError> {
        if !TOOLS.iter().any(|spec| spec.name == tool)
            || !matches!(scope, "owned" | "tenant") && !scope.starts_with("resource:")
            || scope.len() > 160
        {
            return Err(GatewayError::Denied);
        }
        self.with_policy_change(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO role_permissions VALUES (?1,?2,?3)",
                params![role, tool, scope],
            )?;
            Ok(())
        })
    }

    pub fn add_resource(
        &self,
        id: &str,
        tenant: &str,
        owner_id: &str,
        classification: u8,
        data: Value,
    ) -> Result<(), GatewayError> {
        if id.is_empty()
            || id.len() > 128
            || tenant.is_empty()
            || classification > 3
            || !data.is_object()
        {
            return Err(GatewayError::Denied);
        }
        self.with_policy_change(|tx| {
            tx.execute(
                "INSERT INTO resources (id, tenant, owner_id, classification, data) VALUES (?1,?2,?3,?4,?5)",
                params![id, tenant, owner_id, classification, data.to_string()],
            )?;
            Ok(())
        })
    }

    pub fn set_budget(
        &self,
        subject_id: &str,
        tool: &str,
        max_calls: u32,
    ) -> Result<(), GatewayError> {
        if !TOOLS.iter().any(|spec| spec.name == tool) {
            return Err(GatewayError::Denied);
        }
        self.with_policy_change(|tx| {
            tx.execute(
                "INSERT INTO budgets (subject_id, tool, max_calls, used_calls) VALUES (?1,?2,?3,0)
                 ON CONFLICT(subject_id,tool) DO UPDATE SET max_calls=excluded.max_calls",
                params![subject_id, tool, max_calls],
            )?;
            Ok(())
        })
    }

    pub fn revoke_identity(&self, subject_id: &str) -> Result<(), GatewayError> {
        self.with_policy_change(|tx| {
            tx.execute(
                "UPDATE identities SET active = 0 WHERE id = ?1",
                [subject_id],
            )?;
            Ok(())
        })
    }

    pub fn policy_revision(&self) -> Result<i64, GatewayError> {
        let mut connection = self.locked()?;
        let tx = connection.transaction()?;
        let current = revision(&tx)?;
        tx.commit()?;
        Ok(current)
    }

    pub fn authenticate(&self, token: &str) -> Result<Option<Principal>, GatewayError> {
        let mut connection = self.locked()?;
        let tx = connection.transaction()?;
        let actor = find_identity(&tx, token)?.filter(|actor| actor.active);
        tx.commit()?;
        Ok(actor)
    }

    pub fn tool_catalog() -> Value {
        json!(TOOLS
            .iter()
            .map(|spec| {
                let mut properties = json!({
                    "resource": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "approval_id": { "type": "string" }
                });
                let mut required = vec!["resource"];
                match spec.name {
                    "ticket.create" => {
                        properties["subject"] = json!({"type":"string","minLength":1,"maxLength":120});
                        properties["body"] = json!({"type":"string","minLength":1,"maxLength":1000});
                        required.extend(["subject", "body"]);
                    }
                    "record.update" => {
                        properties["field"] = json!({"type":"string","enum":["note"]});
                        properties["value"] = json!({"type":"string","minLength":1,"maxLength":256});
                        required.extend(["field", "value"]);
                    }
                    "admin.disable_customer" => {
                        properties["reason"] = json!({"type":"string","minLength":5,"maxLength":256});
                        required.push("reason");
                    }
                    _ => {}
                }
                json!({
                    "name": spec.name,
                    "description": "Synthetic local operation; access controlled by the Scoperyn gateway",
                    "requires_approval": spec.needs_approval,
                    "minimum_clearance": spec.clearance,
                    "timeout_ms": spec.timeout_ms,
                    "max_attempts": spec.max_attempts,
                    "inputSchema": {"type":"object", "properties": properties, "required": required, "additionalProperties":false}
                })
            })
            .collect::<Vec<_>>())
    }

    fn check_access(
        tx: &Transaction<'_>,
        actor: &Principal,
        request: &ToolRequest,
    ) -> Result<Access, GatewayError> {
        if !actor.active || !matches!(actor.kind.as_str(), "agent" | "service") {
            return Ok(Access::Rejected("invalid_actor"));
        }
        if request.tool.len() > 80 || request.resource.is_empty() || request.resource.len() > 128 {
            return Ok(Access::Rejected("invalid_request"));
        }
        let Some(spec) = TOOLS.iter().copied().find(|tool| tool.name == request.tool) else {
            return Ok(Access::Rejected("unknown_tool"));
        };
        if !validate_args(request) {
            return Ok(Access::Rejected("invalid_arguments"));
        }
        let resource = tx
            .query_row(
                "SELECT tenant, owner_id, classification FROM resources WHERE id = ?1",
                [&request.resource],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, u8>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((tenant, owner, classification)) = resource else {
            return Ok(Access::Rejected("resource_denied"));
        };
        if tenant != actor.tenant
            || actor.clearance < classification
            || actor.clearance < spec.clearance
        {
            return Ok(Access::Rejected("resource_denied"));
        }
        let mut scopes = tx.prepare(
            "SELECT rp.scope FROM role_permissions rp
             JOIN role_memberships rm ON rm.role = rp.role
             WHERE rm.subject_id = ?1 AND rp.tool = ?2",
        )?;
        let matches = scopes
            .query_map(params![actor.id, request.tool], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .any(|scope| match scope.as_str() {
                "owned" => owner == actor.id,
                "tenant" => tenant == actor.tenant,
                _ => scope.strip_prefix("resource:") == Some(request.resource.as_str()),
            });
        if !matches {
            return Ok(Access::Rejected("permission_denied"));
        }
        Ok(Access::Allowed(spec))
    }

    pub fn issue_approval(
        &self,
        approver_token: &str,
        subject_id: &str,
        request: &ToolRequest,
        ttl_seconds: i64,
    ) -> Result<ApprovalReceipt, GatewayError> {
        if !(1..=3600).contains(&ttl_seconds) || request.approval_id.is_some() {
            return Err(GatewayError::Denied);
        }
        let mut connection = self.locked()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let human = find_identity(&tx, approver_token)?.ok_or(GatewayError::Denied)?;
        if !human.active || human.kind != "human" || !has_role(&tx, &human.id, "approver")? {
            return Err(GatewayError::Denied);
        }
        let subject = tx
            .query_row(
                "SELECT id, kind, tenant, active, clearance FROM identities WHERE id = ?1",
                [subject_id],
                |row| {
                    Ok(Principal {
                        id: row.get(0)?,
                        kind: row.get(1)?,
                        tenant: row.get(2)?,
                        active: row.get::<_, i64>(3)? != 0,
                        clearance: row.get(4)?,
                    })
                },
            )
            .optional()?
            .ok_or(GatewayError::Denied)?;
        if subject.tenant != human.tenant
            || !matches!(
                Self::check_access(&tx, &subject, request)?,
                Access::Allowed(ToolSpec {
                    needs_approval: true,
                    ..
                })
            )
        {
            return Err(GatewayError::Denied);
        }
        let current_revision = revision(&tx)?;
        let receipt = ApprovalReceipt {
            id: Uuid::new_v4().to_string(),
            subject_id: subject.id,
            expires_at: now() + ttl_seconds,
            policy_revision: current_revision,
        };
        tx.execute(
            "INSERT INTO approvals (id,subject_id,tool,resource,arguments_hash,policy_revision,expires_at,consumed,issued_by)
             VALUES (?1,?2,?3,?4,?5,?6,?7,0,?8)",
            params![receipt.id, receipt.subject_id, request.tool, request.resource,
                    args_digest(request), receipt.policy_revision, receipt.expires_at, human.id],
        )?;
        tx.commit()?;
        Ok(receipt)
    }

    fn approval_valid(
        tx: &Transaction<'_>,
        actor: &Principal,
        request: &ToolRequest,
        current_revision: i64,
    ) -> Result<bool, GatewayError> {
        let Some(ref id) = request.approval_id else {
            return Ok(false);
        };
        let row = tx
            .query_row(
                "SELECT subject_id,tool,resource,arguments_hash,policy_revision,expires_at,consumed
             FROM approvals WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()?;
        Ok(
            row.is_some_and(|(subject, tool, resource, args, policy, expiry, used)| {
                subject == actor.id
                    && tool == request.tool
                    && resource == request.resource
                    && args == args_digest(request)
                    && policy == current_revision
                    && expiry > now()
                    && used == 0
            }),
        )
    }

    fn execute_tool(
        tx: &Transaction<'_>,
        actor: &Principal,
        request: &ToolRequest,
    ) -> Result<Value, GatewayError> {
        match request.tool.as_str() {
            "customer.read" => {
                let serialized: String = tx.query_row(
                    "SELECT data FROM resources WHERE id = ?1",
                    [&request.resource],
                    |row| row.get(0),
                )?;
                let data: Value = serde_json::from_str(&serialized).unwrap_or(Value::Null);
                Ok(json!({"resource": request.resource, "customer": data}))
            }
            "ticket.create" => {
                let arguments: TicketArguments = serde_json::from_value(request.arguments.clone())
                    .map_err(|_| GatewayError::Denied)?;
                let ticket_id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO tickets VALUES (?1,?2,?3,?4,?5)",
                    params![
                        ticket_id,
                        request.resource,
                        actor.id,
                        arguments.subject,
                        arguments.body
                    ],
                )?;
                Ok(json!({"ticket_id": ticket_id, "resource": request.resource}))
            }
            "record.update" => {
                let arguments: UpdateArguments = serde_json::from_value(request.arguments.clone())
                    .map_err(|_| GatewayError::Denied)?;
                if arguments.field != "note" {
                    return Err(GatewayError::Denied);
                }
                let serialized: String = tx.query_row(
                    "SELECT data FROM resources WHERE id = ?1",
                    [&request.resource],
                    |row| row.get(0),
                )?;
                let mut data: Value =
                    serde_json::from_str(&serialized).map_err(|_| GatewayError::Denied)?;
                data[&arguments.field] = Value::String(arguments.value);
                tx.execute(
                    "UPDATE resources SET data = ?1 WHERE id = ?2",
                    params![data.to_string(), request.resource],
                )?;
                Ok(json!({"updated": true, "resource": request.resource}))
            }
            "report.generate" => {
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM tickets WHERE resource_id = ?1",
                    [&request.resource],
                    |row| row.get(0),
                )?;
                Ok(json!({"resource": request.resource, "ticket_count": count}))
            }
            "admin.disable_customer" => {
                let serialized: String = tx.query_row(
                    "SELECT data FROM resources WHERE id = ?1",
                    [&request.resource],
                    |row| row.get(0),
                )?;
                let mut data: Value =
                    serde_json::from_str(&serialized).map_err(|_| GatewayError::Denied)?;
                data["status"] = json!("disabled");
                tx.execute(
                    "UPDATE resources SET data = ?1 WHERE id = ?2",
                    params![data.to_string(), request.resource],
                )?;
                Ok(json!({"disabled": true, "resource": request.resource}))
            }
            _ => Err(GatewayError::Denied),
        }
    }

    fn write_audit(
        tx: &Transaction<'_>,
        event_id: &str,
        actor: &str,
        request: &ToolRequest,
        status: &str,
        reason: &str,
        current_revision: i64,
    ) -> Result<(), GatewayError> {
        tx.execute(
            "INSERT INTO audit_events VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                event_id,
                actor,
                request.tool,
                request.resource,
                status,
                reason,
                current_revision,
                now()
            ],
        )?;
        Ok(())
    }

    pub fn execute(
        &self,
        token: &str,
        request: ToolRequest,
    ) -> Result<ExecutionResponse, GatewayError> {
        let mut connection = self.locked()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_revision = revision(&tx)?;
        let actor = find_identity(&tx, token)?;
        let actor_id = actor
            .as_ref()
            .map(|principal| principal.id.as_str())
            .unwrap_or("anonymous");
        let event_id = Uuid::new_v4().to_string();

        let access = match actor.as_ref() {
            Some(actor) => Self::check_access(&tx, actor, &request)?,
            None => Access::Rejected("authentication_required"),
        };
        let (status, reason) = match access {
            Access::Rejected(reason) => ("denied", reason),
            Access::Allowed(spec) if spec.needs_approval && request.approval_id.is_none() => {
                ("approval_required", "human_approval_required")
            }
            Access::Allowed(spec) if !spec.needs_approval && request.approval_id.is_some() => {
                ("denied", "unexpected_approval")
            }
            Access::Allowed(spec)
                if spec.needs_approval
                    && !Self::approval_valid(
                        &tx,
                        actor.as_ref().expect("authorization checked identity"),
                        &request,
                        current_revision,
                    )? =>
            {
                ("denied", "approval_invalid_or_expired")
            }
            Access::Allowed(_) => ("allowed", "authorized"),
        };
        let mut status = status;
        let mut reason = reason;
        if status == "allowed" {
            let actor = actor.as_ref().expect("authorized caller has identity");
            let budget: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT max_calls, used_calls FROM budgets WHERE subject_id = ?1 AND tool = ?2",
                    params![actor.id, request.tool],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if !budget.is_some_and(|(limit, used)| used < limit) {
                status = "denied";
                reason = "budget_exhausted";
            }
        }

        let result = if status == "allowed" {
            let actor = actor.as_ref().expect("authorized caller has identity");
            let spec = TOOLS
                .iter()
                .find(|tool| tool.name == request.tool)
                .expect("authorized tool is registered");
            let began = Instant::now();
            tx.execute_batch("SAVEPOINT synthetic_tool_execution")?;
            let output = Self::execute_tool(&tx, actor, &request)?;
            if began.elapsed() > Duration::from_millis(spec.timeout_ms) {
                tx.execute_batch(
                    "ROLLBACK TO SAVEPOINT synthetic_tool_execution;
                     RELEASE SAVEPOINT synthetic_tool_execution;",
                )?;
                status = "denied";
                reason = "execution_timeout";
                None
            } else {
                tx.execute_batch("RELEASE SAVEPOINT synthetic_tool_execution")?;
                tx.execute(
                    "UPDATE budgets SET used_calls=used_calls+1 WHERE subject_id=?1 AND tool=?2",
                    params![actor.id, request.tool],
                )?;
                if spec.needs_approval {
                    let approval_id = request
                        .approval_id
                        .as_ref()
                        .expect("valid sensitive approval");
                    tx.execute(
                        "UPDATE approvals SET consumed=1 WHERE id=?1 AND subject_id=?2 AND consumed=0",
                        params![approval_id, actor.id],
                    )?;
                }
                Some(output)
            }
        } else {
            None
        };
        Self::write_audit(
            &tx,
            &event_id,
            actor_id,
            &request,
            status,
            reason,
            current_revision,
        )?;
        tx.commit()?;
        Ok(ExecutionResponse {
            allowed: status == "allowed",
            status: status.to_owned(),
            reason: reason.to_owned(),
            result,
            event_id,
        })
    }

    pub fn audit_log(&self, token: &str) -> Result<Value, GatewayError> {
        let mut connection = self.locked()?;
        let tx = connection.transaction()?;
        let human = find_identity(&tx, token)?.ok_or(GatewayError::Denied)?;
        if !human.active || human.kind != "human" || !has_role(&tx, &human.id, "auditor")? {
            return Err(GatewayError::Denied);
        }
        let mut statement = tx.prepare(
            "SELECT id,actor_id,tool,resource,status,reason,policy_revision,occurred_at
             FROM audit_events
             WHERE actor_id IN (SELECT id FROM identities WHERE tenant = ?1)
             ORDER BY rowid DESC LIMIT 100",
        )?;
        let records = statement
            .query_map([&human.tenant], |row| {
                Ok(json!({
                    "id": row.get::<_, String>(0)?, "actor_id": row.get::<_, String>(1)?,
                    "tool": row.get::<_, String>(2)?, "resource": row.get::<_, String>(3)?,
                    "status": row.get::<_, String>(4)?, "reason": row.get::<_, String>(5)?,
                    "policy_revision": row.get::<_, i64>(6)?, "occurred_at": row.get::<_, i64>(7)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        tx.commit()?;
        Ok(json!(records))
    }

    /// Local development only. Caller must have filesystem/console access to obtain credentials.
    pub fn bootstrap_demo(&self) -> Result<Vec<(String, String)>, GatewayError> {
        {
            let connection = self.locked()?;
            if connection.query_row("SELECT COUNT(*) FROM identities", [], |r| {
                r.get::<_, i64>(0)
            })? > 0
            {
                return Err(GatewayError::AlreadyInitialized);
            }
        }
        let users = [
            ("agent_acme", "agent", "acme", 2),
            ("agent_other", "agent", "other", 1),
            ("manager_acme", "human", "acme", 3),
        ];
        let mut credentials = Vec::new();
        for (id, kind, tenant, clearance) in users {
            let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            self.create_identity(id, kind, tenant, clearance, &token)?;
            credentials.push((id.to_owned(), token));
        }
        self.assign_role("agent_acme", "support")?;
        self.assign_role("agent_other", "support")?;
        self.assign_role("agent_acme", "sensitive")?;
        self.assign_role("manager_acme", "approver")?;
        self.assign_role("manager_acme", "auditor")?;
        for tool in [
            "customer.read",
            "ticket.create",
            "record.update",
            "report.generate",
        ] {
            self.grant_role("support", tool, "owned")?;
            self.set_budget("agent_acme", tool, 12)?;
            self.set_budget("agent_other", tool, 12)?;
        }
        self.grant_role("sensitive", "admin.disable_customer", "owned")?;
        self.set_budget("agent_acme", "admin.disable_customer", 2)?;
        self.add_resource(
            "customer-001",
            "acme",
            "agent_acme",
            1,
            json!({"name":"Fictional Ada","status":"active"}),
        )?;
        self.add_resource(
            "customer-002",
            "other",
            "agent_other",
            1,
            json!({"name":"Fictional Bob","status":"active"}),
        )?;
        self.add_resource(
            "customer-003",
            "acme",
            "different_owner",
            1,
            json!({"name":"Fictional Charlie","status":"active"}),
        )?;
        Ok(credentials)
    }
}
