// File: rust-engine/src/auth.rs
use crate::event::{Event, Source};
use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;

static AUTH_PAM_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(\S+)\[(\d+)\]:\s+(.*)$").unwrap()
});

static SSH_FAILED_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"Failed password for (\S+) from (\S+)").unwrap()
});

static SSH_ACCEPT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"Accepted \S+ for (\S+) from (\S+)").unwrap()
});

static SUDO_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"sudo:\s+(\S+)\s*:\s+TTY=(\S+)\s*;\s*PWD=(\S+)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.*)").unwrap()
});

static USERADD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"useradd\[(\d+)\]:\s+new user: name=(\S+), UID=(\d+), GID=(\d+)").unwrap()
});

pub fn parse_auth_line(line: &str) -> Option<Event> {
    let current_year = Utc::now().year();
    let caps = AUTH_PAM_RE.captures(line)?;

    let raw_date = caps.get(1).map(|m| m.as_str())?;
    let app = caps.get(2).map(|m| m.as_str()).unwrap_or("");
    let _pid = caps.get(3).map(|m| m.as_str()).unwrap_or("");
    let msg = caps.get(4).map(|m| m.as_str()).unwrap_or("");

    let parts: Vec<&str> = raw_date.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    let month_str = parts[0];
    let day_str = parts[1].trim_start_matches('0');
    let time_str = parts[2];

    let month = month_to_num(month_str);
    let day: u32 = day_str.parse().unwrap_or(1);
    let ts_str = format!("{:04}-{:02}-{:02}T{}Z", current_year, month, day, time_str);
    let ts: DateTime<Utc> = ts_str.parse().unwrap_or_else(|_| Utc::now());

    let mut event = Event::new(Source::Auth, line, ts);
    event.fields.insert("app".to_string(), app.to_string());
    event.fields.insert("message".to_string(), msg.to_string());

    if let Some(acaps) = SSH_FAILED_RE.captures(msg) {
        event.fields.insert("ssh_event".to_string(), "failed".to_string());
        event.fields.insert("username".to_string(), acaps.get(1).map(|m| m.as_str()).unwrap_or("").to_string());
        event.fields.insert("source_ip".to_string(), acaps.get(2).map(|m| m.as_str()).unwrap_or("").to_string());
    } else if let Some(acaps) = SSH_ACCEPT_RE.captures(msg) {
        event.fields.insert("ssh_event".to_string(), "accepted".to_string());
        event.fields.insert("username".to_string(), acaps.get(1).map(|m| m.as_str()).unwrap_or("").to_string());
        event.fields.insert("source_ip".to_string(), acaps.get(2).map(|m| m.as_str()).unwrap_or("").to_string());
    } else if let Some(scaps) = SUDO_RE.captures(msg) {
        event.fields.insert("auth_type".to_string(), "sudo".to_string());
        event.fields.insert("user".to_string(), scaps.get(1).map(|m| m.as_str()).unwrap_or("").to_string());
        event.fields.insert("command".to_string(), scaps.get(5).map(|m| m.as_str()).unwrap_or("").to_string());
    } else if let Some(ucaps) = USERADD_RE.captures(msg) {
        event.fields.insert("auth_type".to_string(), "useradd".to_string());
        event.fields.insert("username".to_string(), ucaps.get(2).map(|m| m.as_str()).unwrap_or("").to_string());
    }

    Some(event)
}

fn month_to_num(s: &str) -> u32 {
    match s {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
        "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
        "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => 1,
    }
}
