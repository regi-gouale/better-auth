use axum::Json;
use serde_json::{json, Value};

pub async fn handler_ok() -> Json<Value> {
    Json(json!({ "ok": true }))
}
