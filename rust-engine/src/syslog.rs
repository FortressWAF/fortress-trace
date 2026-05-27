// File: rust-engine/src/syslog.rs
use crate::event::{Event, Source};
use chrono::{DateTime, NaiveDateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;

static RFC3164_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)(?:\[(\d+)\])?:\s*(.*)$"
    )
    .unwrap()
});

static RFC5424_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^<\d+>\d+\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$"
    )
    .unwrap()
});

static MONTH_MAP: once_cell::sync::Lazy<std::collections::HashMap<&'static str, u32>> =
    once_cell::sync::Lazy::new(|| {
        [
            ("Jan", 1), ("Feb", 2), ("Mar", 3), ("Apr", 4),
            ("May", 5), ("Jun", 6), ("Jul", 7), ("Aug", 8),
            ("Sep", 9), ("Oct", 10), ("Nov", 11), ("Dec", 12),
        ]
        .iter()
        .copied()
        .collect()
    });

pub fn parse_syslog_line(line: &str) -> Option<Event> {
    let current_year = Utc::now().year();

    if let Some(caps) = RFC3164_RE.captures(line) {
        let raw_date = caps.get(1).map(|m| m.as_str())?;
        let hostname = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let app = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let pid = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let msg = caps.get(5).map(|m| m.as_str()).unwrap_or("");

        let parts: Vec<&str> = raw_date.split_whitespace().collect();
        if parts.len() < 2 {
            return None;
        }
        let month_str = parts[0];
        let day_str = parts[1].trim_start_matches('0');
        let time_str = parts.get(2).unwrap_or(&"00:00:00");

        let month = MONTH_MAP.get(month_str).copied().unwrap_or(1);
        let day: u32 = day_str.parse().unwrap_or(1);
        let ts_str = format!(
            "{:04}-{:02}-{:02}T{}Z",
            current_year, month, day, time_str
        );
        let ts: DateTime<Utc> = ts_str.parse().unwrap_or_else(|_| Utc::now());

        let mut event = Event::new(Source::Syslog, line, ts);
        event.fields.insert("hostname".to_string(), hostname.to_string());
        event.fields.insert("app".to_string(), app.to_string());
        if !pid.is_empty() {
            event.fields.insert("pid".to_string(), pid.to_string());
        }
        event.fields.insert("message".to_string(), msg.to_string());
        return Some(event);
    }

    if let Some(caps) = RFC5424_RE.captures(line) {
        let ts_str = caps.get(1).map(|m| m.as_str())?;
        let hostname = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let app = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let msg = caps.get(7).map(|m| m.as_str()).unwrap_or("");

        let ts: DateTime<Utc> = ts_str.parse().unwrap_or_else(|_| Utc::now());
        let mut event = Event::new(Source::Syslog, line, ts);
        event.fields.insert("hostname".to_string(), hostname.to_string());
        event.fields.insert("app".to_string(), app.to_string());
        event.fields.insert("message".to_string(), msg.to_string());
        return Some(event);
    }

    None
}
