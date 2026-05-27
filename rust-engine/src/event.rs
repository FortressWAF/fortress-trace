// File: rust-engine/src/event.rs
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Syslog,
    Auth,
    NginxAccess,
    NginxError,
    Evtx,
}

impl Source {
    pub fn as_str(&self) -> &'static str {
        match self {
            Source::Syslog => "syslog",
            Source::Auth => "auth",
            Source::NginxAccess => "nginx_access",
            Source::NginxError => "nginx_error",
            Source::Evtx => "evtx",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub timestamp: String,
    pub source: String,
    pub raw_line: String,
    pub fields: HashMap<String, String>,
    pub matched_rules: Vec<String>,
    pub severity: String,
    pub tags: Vec<String>,
}

impl Event {
    pub fn new(source: Source, raw_line: &str, ts: DateTime<Utc>) -> Self {
        Event {
            timestamp: ts.to_rfc3339(),
            source: source.as_str().to_string(),
            raw_line: raw_line.to_string(),
            fields: HashMap::new(),
            matched_rules: Vec::new(),
            severity: "info".to_string(),
            tags: Vec::new(),
        }
    }
}
