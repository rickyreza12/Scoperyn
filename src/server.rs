use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

use crate::{SecurityGateway, ToolRequest};

type Gateway = Arc<Mutex<SecurityGateway>>;
type HttpResult = Result<Json<Value>, HttpError>;

struct HttpError(StatusCode, &'static str);

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

fn unauthorized() -> HttpError {
    HttpError(StatusCode::UNAUTHORIZED, "authentication required")
}

fn forbidden() -> HttpError {
    HttpError(StatusCode::FORBIDDEN, "operation denied")
}

fn internal() -> HttpError {
    HttpError(StatusCode::SERVICE_UNAVAILABLE, "gateway unavailable")
}

fn bearer(headers: &HeaderMap) -> Result<&str, HttpError> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next().ok_or_else(unauthorized)?;
    if values.next().is_some() {
        return Err(unauthorized());
    }
    let value = value.to_str().map_err(|_| unauthorized())?;
    let (scheme, token) = value.split_once(' ').ok_or_else(unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(unauthorized());
    }
    Ok(token)
}

fn authenticated(gateway: &SecurityGateway, token: &str) -> Result<crate::Principal, HttpError> {
    gateway
        .authenticate(token)
        .map_err(|_| internal())?
        .filter(|principal| principal.active)
        .ok_or_else(unauthorized)
}

pub fn router(gateway: SecurityGateway) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/execute", post(execute))
        .route("/v1/approvals", post(approve))
        .route("/v1/tools", get(tools))
        .route("/v1/audit", get(audit))
        .route("/mcp", post(mcp))
        .layer(DefaultBodyLimit::max(8 * 1024))
        .with_state(Arc::new(Mutex::new(gateway)))
}

async fn health(State(state): State<Gateway>) -> HttpResult {
    let gateway = state.lock().map_err(|_| internal())?;
    gateway.policy_revision().map_err(|_| internal())?;
    Ok(Json(json!({"status": "ok"})))
}

async fn execute(
    State(state): State<Gateway>,
    headers: HeaderMap,
    Json(request): Json<ToolRequest>,
) -> HttpResult {
    let token = bearer(&headers)?;
    let gateway = state.lock().map_err(|_| internal())?;
    authenticated(&gateway, token)?;
    let result = gateway.execute(token, request).map_err(|_| internal())?;
    Ok(Json(serde_json::to_value(result).map_err(|_| internal())?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRequest {
    subject_id: String,
    request: ToolRequest,
    ttl_seconds: i64,
}

async fn approve(
    State(state): State<Gateway>,
    headers: HeaderMap,
    Json(body): Json<ApprovalRequest>,
) -> HttpResult {
    let token = bearer(&headers)?;
    let gateway = state.lock().map_err(|_| internal())?;
    authenticated(&gateway, token)?;
    let receipt = gateway
        .issue_approval(token, &body.subject_id, &body.request, body.ttl_seconds)
        .map_err(|_| forbidden())?;
    Ok(Json(serde_json::to_value(receipt).map_err(|_| internal())?))
}

async fn tools(State(state): State<Gateway>, headers: HeaderMap) -> HttpResult {
    let token = bearer(&headers)?;
    let gateway = state.lock().map_err(|_| internal())?;
    authenticated(&gateway, token)?;
    Ok(Json(SecurityGateway::tool_catalog()))
}

async fn audit(State(state): State<Gateway>, headers: HeaderMap) -> HttpResult {
    let token = bearer(&headers)?;
    let gateway = state.lock().map_err(|_| internal())?;
    authenticated(&gateway, token)?;
    Ok(Json(gateway.audit_log(token).map_err(|_| forbidden())?))
}

fn rpc_error(id: Value, code: i64, message: &str) -> Json<Value> {
    Json(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
}

fn rpc_result(id: Value, result: Value) -> Json<Value> {
    Json(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

async fn mcp(
    State(state): State<Gateway>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, HttpError> {
    let token = bearer(&headers)?;
    let gateway = state.lock().map_err(|_| internal())?;
    authenticated(&gateway, token)?;
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    if body.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || !matches!(id, Value::Null | Value::String(_) | Value::Number(_))
    {
        return Ok(rpc_error(Value::Null, -32600, "Invalid Request").into_response());
    }
    let method = match body.get("method").and_then(Value::as_str) {
        Some(method) => method,
        None => return Ok(rpc_error(id, -32600, "Invalid Request").into_response()),
    };
    if body.get("id").is_none() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    let response = match method {
        "initialize" => rpc_result(
            id,
            json!({
                "protocolVersion":"2024-11-05",
                "capabilities":{"tools":{}},
                "serverInfo":{"name":"scoperyn","version":env!("CARGO_PKG_VERSION")}
            }),
        ),
        "tools/list" => {
            let catalog = SecurityGateway::tool_catalog();
            let result = if catalog.is_array() {
                json!({"tools":catalog})
            } else {
                catalog
            };
            rpc_result(id, result)
        }
        "tools/call" => {
            let params = body.get("params").unwrap_or(&Value::Null);
            let request = (|| {
                let tool = params.get("name")?.as_str()?.to_owned();
                let mut arguments = params.get("arguments")?.as_object()?.clone();
                let resource = arguments.remove("resource")?.as_str()?.to_owned();
                let approval_id = match arguments.remove("approval_id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(value)) => Some(value),
                    _ => return None,
                };
                Some(ToolRequest {
                    tool,
                    resource,
                    arguments: Value::Object(arguments),
                    approval_id,
                })
            })();
            match request {
                None => rpc_error(id, -32602, "Invalid params"),
                Some(request) => match gateway.execute(token, request) {
                    Ok(result) => {
                        let is_error = !result.allowed;
                        let text = serde_json::to_string(&result).map_err(|_| internal())?;
                        rpc_result(
                            id,
                            json!({"content":[{"type":"text","text":text}],"isError":is_error}),
                        )
                    }
                    Err(_) => rpc_error(id, -32603, "Gateway unavailable"),
                },
            }
        }
        _ => rpc_error(id, -32601, "Method not found"),
    };
    Ok(response.into_response())
}
