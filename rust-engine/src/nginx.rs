// File: rust-engine/src/nginx.rs
use crate::event::{Event, Source};
use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashMap;

static ACCESS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"$"#
    )
    .unwrap()
});

static ERROR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(\d+)#(\d+):\s+\*(\d+)\s+(.*)$"
    )
    .unwrap()
});

pub fn parse_access_line(line: &str) -> Option<Event> {
    let caps = ACCESS_RE.captures(line)?;

    let ip = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let raw_date = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let method = caps.get(3).map(|m| m.as_str()).unwrap_or("");
    let uri = caps.get(4).map(|m| m.as_str()).unwrap_or("");
    let status = caps.get(5).map(|m| m.as_str()).unwrap_or("");
    let bytes = caps.get(6).map(|m| m.as_str()).unwrap_or("0");
    let referrer = caps.get(7).map(|m| m.as_str()).unwrap_or("");
    let ua = caps.get(8).map(|m| m.as_str()).unwrap_or("");

    let ts = parse_nginx_date(raw_date);
    let mut event = Event::new(Source::NginxAccess, line, ts);
    event.fields.insert("source_ip".to_string(), ip.to_string());
    event.fields.insert("method".to_string(), method.to_string());
    event.fields.insert("uri".to_string(), uri.to_string());
    event.fields.insert("status".to_string(), status.to_string());
    event.fields.insert("bytes".to_string(), bytes.to_string());
    event.fields.insert("referrer".to_string(), referrer.to_string());
    event.fields.insert("user_agent".to_string(), ua.to_string());

    let has_query = uri.contains('?');
    if has_query {
        let parts: Vec<&str> = uri.splitn(2, '?').collect();
        if parts.len() == 2 {
            event.fields.insert("query_string".to_string(), parts[1].to_string());
        }
    }

    Some(event)
}

pub fn parse_error_line(line: &str) -> Option<Event> {
    let caps = ERROR_RE.captures(line)?;

    let raw_ts = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let level = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let pid = caps.get(3).map(|m| m.as_str()).unwrap_or("");
    let tid = caps.get(4).map(|m| m.as_str()).unwrap_or("");
    let cid = caps.get(5).map(|m| m.as_str()).unwrap_or("");
    let msg = caps.get(6).map(|m| m.as_str()).unwrap_or("");

    let ts_str = raw_ts.replace('/', "-");
    let ts: DateTime<Utc> = format!("{}Z", ts_str).parse().unwrap_or_else(|_| Utc::now());

    let mut event = Event::new(Source::NginxError, line, ts);
    event.fields.insert("level".to_string(), level.to_string());
    event.fields.insert("pid".to_string(), pid.to_string());
    event.fields.insert("tid".to_string(), tid.to_string());
    event.fields.insert("cid".to_string(), cid.to_string());
    event.fields.insert("message".to_string(), msg.to_string());

    if msg.contains("connect() failed") {
        event.fields.insert("error_type".to_string(), "upstream_connect_fail".to_string());
    } else if msg.contains("no live upstreams") {
        event.fields.insert("error_type".to_string(), "no_live_upstream".to_string());
    } else if msg.contains("timed out") {
        event.fields.insert("error_type".to_string(), "timeout".to_string());
    }

    Some(event)
}

fn parse_nginx_date(s: &str) -> DateTime<Utc> {
    let s = s.trim();
    let parts: Vec<&str> = s.splitn(2, '/').collect();
    if parts.len() < 2 {
        return Utc::now();
    }
    let date_part = parts[1].split_whitespace().next().unwrap_or("");
    let ts_str = format!("{}T00:00:00Z", date_part.replace(':', "-"));
    ts_str.parse().unwrap_or_else(|_| Utc::now())
}
