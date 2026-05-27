// File: rust-engine/src/parser.rs
use crate::event::Event;
use crate::{auth, nginx, syslog};
use memmap2::Mmap;
use rayon::prelude::*;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

pub enum Format {
    Syslog,
    Auth,
    NginxAccess,
    NginxError,
}

impl Format {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "syslog" => Some(Format::Syslog),
            "auth" => Some(Format::Auth),
            "nginx_access" => Some(Format::NginxAccess),
            "nginx_error" => Some(Format::NginxError),
            _ => None,
        }
    }

    pub fn detect(path: &str) -> Self {
        let lower = path.to_lowercase();
        if lower.contains("auth.log") || lower.contains("secure") {
            Format::Auth
        } else if lower.contains("nginx") && lower.contains("access") {
            Format::NginxAccess
        } else if lower.contains("nginx") && lower.contains("error") {
            Format::NginxError
        } else {
            Format::Syslog
        }
    }

    pub fn parse_line(&self, line: &str) -> Option<Event> {
        match self {
            Format::Syslog => syslog::parse_syslog_line(line),
            Format::Auth => auth::parse_auth_line(line),
            Format::NginxAccess => nginx::parse_access_line(line),
            Format::NginxError => nginx::parse_error_line(line),
        }
    }
}

pub fn parse_file(path: &str, format: &Format) -> Vec<Event> {
    let p = Path::new(path);
    let file = match File::open(p) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };

    let size = match file.metadata() {
        Ok(m) => m.len() as usize,
        Err(_) => return Vec::new(),
    };

    if size == 0 {
        return Vec::new();
    }

    if size > 10 * 1024 * 1024 * 1024 {
        eprintln!("warning: file too large, skipping: {}", path);
        return Vec::new();
    }

    if let Ok(mmap) = unsafe { Mmap::map(&file) } {
        let content = match std::str::from_utf8(&mmap) {
            Ok(s) => s,
            Err(_) => {
                return parse_file_buffered(path, format, size);
            }
        };

        let lines: Vec<&str> = content.lines().collect();
        return lines
            .par_iter()
            .filter_map(|line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    return None;
                }
                format.parse_line(trimmed)
            })
            .collect();
    }

    parse_file_buffered(path, format, size)
}

fn parse_file_buffered(path: &str, format: &Format, _size: usize) -> Vec<Event> {
    let file = match File::open(Path::new(path)) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };

    let reader = BufReader::with_capacity(64 * 1024, file);
    let mut events = Vec::with_capacity(4096);

    for line in reader.lines() {
        match line {
            Ok(l) => {
                let trimmed = l.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(event) = format.parse_line(&trimmed) {
                    events.push(event);
                }
            }
            Err(_) => continue,
        }
    }

    events
}
