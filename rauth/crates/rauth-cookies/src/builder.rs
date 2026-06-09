use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl std::fmt::Display for SameSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SameSite::Strict => write!(f, "Strict"),
            SameSite::Lax => write!(f, "Lax"),
            SameSite::None => write!(f, "None"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CookieOptions {
    pub name: String,
    pub value: String,
    pub max_age: Option<i64>,
    pub expires: Option<DateTime<Utc>>,
    pub domain: Option<String>,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub partitioned: bool,
}

impl CookieOptions {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            max_age: None,
            expires: None,
            domain: None,
            path: "/".to_string(),
            secure: false,
            http_only: true,
            same_site: SameSite::Lax,
            partitioned: false,
        }
    }

    pub fn to_header_value(&self) -> String {
        let mut parts = vec![format!("{}={}", self.name, self.value)];
        if let Some(max_age) = self.max_age {
            parts.push(format!("Max-Age={}", max_age));
        }
        if let Some(expires) = &self.expires {
            parts.push(format!("Expires={}", expires.format("%a, %d %b %Y %H:%M:%S GMT")));
        }
        if let Some(domain) = &self.domain {
            parts.push(format!("Domain={}", domain));
        }
        parts.push(format!("Path={}", self.path));
        if self.secure {
            parts.push("Secure".to_string());
        }
        if self.http_only {
            parts.push("HttpOnly".to_string());
        }
        parts.push(format!("SameSite={}", self.same_site));
        if self.partitioned {
            parts.push("Partitioned".to_string());
        }
        parts.join("; ")
    }

    pub fn expired(name: impl Into<String>) -> Self {
        let mut c = Self::new(name, "");
        c.max_age = Some(0);
        c
    }
}

pub struct CookieBuilder {
    prefix: String,
    secure: bool,
}

impl CookieBuilder {
    pub fn new(prefix: impl Into<String>, secure: bool) -> Self {
        Self {
            prefix: prefix.into(),
            secure,
        }
    }

    pub fn session_token(&self, value: impl Into<String>, max_age: i64) -> CookieOptions {
        let name = format!("{}.session_token", self.prefix);
        let mut c = CookieOptions::new(name, value);
        c.max_age = Some(max_age);
        c.secure = self.secure;
        c.same_site = SameSite::Lax;
        c
    }

    pub fn clear_session_token(&self) -> CookieOptions {
        let name = format!("{}.session_token", self.prefix);
        CookieOptions::expired(name)
    }
}
