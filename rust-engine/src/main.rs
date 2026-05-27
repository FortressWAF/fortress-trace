// File: rust-engine/src/main.rs
mod auth;
mod event;
mod nginx;
mod parser;
mod syslog;

use clap::Parser;
use parser::{Format, parse_file};
use std::io::{self, BufRead, Write};

#[derive(Parser)]
#[command(name = "ft-parse", about = "High-performance log parser for fortress-trace")]
struct Cli {
    #[arg(short, long)]
    format: Option<String>,

    #[arg(short, long)]
    json: bool,

    files: Vec<String>,
}

fn main() {
    let cli = Cli::parse();

    let files: Vec<String> = if cli.files.is_empty() {
        let stdin = io::stdin();
        stdin
            .lock()
            .lines()
            .filter_map(|l| l.ok())
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    } else {
        cli.files
    };

    let format = match &cli.format {
        Some(f) => Format::from_str(f).unwrap_or_else(|| {
            eprintln!("error: unknown format '{}', using auto-detect", f);
            Format::Syslog
        }),
        None => Format::Syslog,
    };

    let stdout = io::stdout();
    let mut out = stdout.lock();

    for path in &files {
        let fmt = if cli.format.is_some() {
            &format
        } else {
            Format::detect(path)
        };

        let events = parse_file(path, &fmt);

        for event in &events {
            if cli.json {
                let json_line = serde_json::to_string(event).unwrap_or_default();
                writeln!(out, "{}", json_line).ok();
            } else {
                let json_line = serde_json::to_string(event).unwrap_or_default();
                writeln!(out, "{}", json_line).ok();
            }
        }
    }
}
