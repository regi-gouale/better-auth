use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimit {
    pub id: String,
    pub key: String,
    pub count: i64,
    pub last_request: DateTime<Utc>,
}
