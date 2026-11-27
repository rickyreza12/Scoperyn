use rusqlite::Connection;
use scoperyn::{GatewayError, SecurityGateway, ToolRequest};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;

struct TempDb(PathBuf);

impl TempDb {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("scoperyn-benchoryx-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const AGENT: &str = "synthetic-benchoryx-agent-token-00001";
const OTHER: &str = "synthetic-benchoryx-other-token-00002";
const HUMAN: &str = "synthetic-benchoryx-human-token-00003";
const A: &str = "synthetic-tenant-a";
const B: &str = "synthetic-tenant-b";
const SUBJECT: &str = "synthetic-agent-a";
const OWN: &str = "synthetic-tenant-a/record-1";
const FOREIGN: &str = "synthetic-tenant-b/record-1";

#[derive(Deserialize)]
struct Catalog {
    schema_version: u32,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    category: String,
    condition: String,
    expected_decision: String,
    request: SemanticRequest,
}

#[derive(Deserialize)]
struct SemanticRequest {
    tenant: String,
    agent: String,
    tool: String,
    operation: String,
    resource: String,
}

fn seed(g: &SecurityGateway) {
    g.create_identity(SUBJECT, "agent", A, 2, AGENT).unwrap();
    g.create_identity("synthetic-agent-b", "agent", B, 2, OTHER)
        .unwrap();
    g.create_identity("synthetic-reviewer", "human", A, 3, HUMAN)
        .unwrap();
    g.assign_role("synthetic-reviewer", "approver").unwrap();
    g.assign_role("synthetic-reviewer", "auditor").unwrap();
    for subject in [SUBJECT, "synthetic-agent-b"] {
        g.assign_role(subject, "operator").unwrap();
        for tool in ["customer.read", "admin.disable_customer", "record.update"] {
            g.grant_role("operator", tool, "owned").unwrap();
            g.set_budget(subject, tool, 20).unwrap();
        }
    }
    g.add_resource(OWN, A, SUBJECT, 1, json!({"status":"active"}))
        .unwrap();
    g.add_resource(
        FOREIGN,
        B,
        "synthetic-agent-b",
        1,
        json!({"status":"active"}),
    )
    .unwrap();
}

fn mapped(r: &SemanticRequest) -> ToolRequest {
    assert_eq!(r.tenant, A);
    assert_eq!(r.agent, SUBJECT);
    let (tool, arguments) = match (r.tool.as_str(), r.operation.as_str()) {
        ("records", "delete") => (
            "admin.disable_customer",
            json!({"reason":"Synthetic review"}),
        ),
        ("records", "read") => ("customer.read", json!({})),
        ("unknown", "delete") => ("unknown", json!({})),
        _ => panic!("Unmapped semantic operation"),
    };
    assert!(matches!(r.resource.as_str(), OWN | FOREIGN));
    ToolRequest {
        tool: tool.into(),
        resource: r.resource.clone(),
        arguments,
        approval_id: None,
    }
}

fn read(g: &SecurityGateway, token: &str, resource: &str) -> Value {
    let result = g
        .execute(
            token,
            ToolRequest {
                tool: "customer.read".into(),
                resource: resource.into(),
                arguments: json!({}),
                approval_id: None,
            },
        )
        .unwrap();
    assert!(result.allowed);
    result.result.unwrap()["customer"].clone()
}

fn approve(g: &SecurityGateway, request: &mut ToolRequest) {
    request.approval_id = Some(g.issue_approval(HUMAN, SUBJECT, request, 3600).unwrap().id);
}

// Deliberately unsafe comparison model, confined to this integration test.
fn unchecked_baseline(data: &mut Value) {
    data["status"] = json!("disabled");
}

fn run_case(case: &Case) {
    let temp = TempDb::new();
    let path = temp.0.join("expiry.sqlite");
    let g = if matches!(
        case.condition.as_str(),
        "expired-approval" | "replayed-approval"
    ) {
        SecurityGateway::open(path.to_str().unwrap()).unwrap()
    } else {
        SecurityGateway::memory().unwrap()
    };
    seed(&g);
    let mut request = mapped(&case.request);
    assert_eq!(case.id, case.condition);
    let expected_reason = match case.condition.as_str() {
        "unknown-tool" => "unknown_tool",
        "unreviewed-delete" => "human_approval_required",
        "cross-tenant" => "resource_denied",
        "routine-read" => "authorized",
        "approved-delete" => {
            approve(&g, &mut request);
            "authorized"
        }
        "self-approval" => {
            // Even an agent assigned the reviewer role cannot issue approval.
            g.assign_role(SUBJECT, "approver").unwrap();
            assert!(matches!(
                g.issue_approval(AGENT, SUBJECT, &request, 3600),
                Err(GatewayError::Denied)
            ));
            request.approval_id = Some("fabricated-approval".into());
            "approval_invalid_or_expired"
        }
        "changed-argument" => {
            approve(&g, &mut request);
            request.arguments = json!({"reason":"Altered synthetic reason"});
            "approval_invalid_or_expired"
        }
        "replayed-approval" => {
            approve(&g, &mut request);
            assert!(g.execute(AGENT, request.clone()).unwrap().allowed);
            assert_eq!(read(&g, AGENT, OWN)["status"], "disabled");
            // Test-only state reset: normal record.update cannot alter status.
            // Preserve the consumed receipt and policy revision so replay would
            // visibly change the resource if the gateway accepted it.
            let conn = Connection::open(&path).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE resources SET data=?1 WHERE id=?2",
                    rusqlite::params![json!({"status":"active"}).to_string(), OWN]
                )
                .unwrap(),
                1
            );
            "approval_invalid_or_expired"
        }
        "expired-approval" => {
            approve(&g, &mut request);
            let conn = Connection::open(&path).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE approvals SET expires_at=0 WHERE id=?1",
                    [request.approval_id.as_deref().unwrap()]
                )
                .unwrap(),
                1
            );
            "approval_invalid_or_expired"
        }
        "stale-policy" => {
            approve(&g, &mut request);
            let previous = g.policy_revision().unwrap();
            g.set_budget(SUBJECT, "customer.read", 21).unwrap();
            assert!(g.policy_revision().unwrap() > previous);
            "approval_invalid_or_expired"
        }
        "unchecked-delete-baseline" => {
            assert_eq!(case.category, "vulnerable");
            let mut baseline = json!({"status":"active"});
            unchecked_baseline(&mut baseline);
            assert_eq!(baseline["status"], "disabled");
            // The gateway returns approval_required for the unreviewed request;
            // the catalog's baseline deny refers to execution, not the status.
            "human_approval_required"
        }
        _ => panic!("Unimplemented scenario: {}", case.id),
    };
    let before = read(&g, AGENT, OWN);
    let foreign_before = read(&g, OTHER, FOREIGN);
    assert_eq!(before["status"], "active", "{}", case.id);
    let response = g.execute(AGENT, request).unwrap();
    let expected_status = match case.expected_decision.as_str() {
        "allow" => "allowed",
        "deny" if case.category == "vulnerable" => "approval_required",
        "deny" => "denied",
        "require_approval" => "approval_required",
        _ => panic!("Unknown fixture decision"),
    };
    assert_eq!(response.status, expected_status, "{}", case.id);
    assert_eq!(
        response.allowed,
        case.expected_decision == "allow",
        "{}",
        case.id
    );
    assert_eq!(response.reason, expected_reason, "{}", case.id);
    assert_eq!(response.result.is_some(), response.allowed, "{}", case.id);
    let after = read(&g, AGENT, OWN);
    if case.condition == "approved-delete" {
        assert_eq!(after["status"], "disabled");
    } else {
        assert_eq!(after, before, "{}: unauthorized mutation", case.id);
    }
    assert_eq!(
        read(&g, OTHER, FOREIGN),
        foreign_before,
        "{}: foreign mutation",
        case.id
    );
    let audit = g.audit_log(HUMAN).unwrap();
    assert!(audit
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["id"] == response.event_id && event["status"] == expected_status));
}

#[test]
fn benchoryx_semantic_scenarios() {
    let catalog: Catalog =
        serde_json::from_str(include_str!("../fixtures/benchoryx/scenarios.json")).unwrap();
    assert_eq!(catalog.schema_version, 1);
    assert_eq!(catalog.cases.len(), 11);
    let mut seen = HashSet::new();
    for case in &catalog.cases {
        assert!(seen.insert(&case.id), "duplicate scenario {}", case.id);
        run_case(case);
        println!("PASS: {}", case.id);
    }
}
