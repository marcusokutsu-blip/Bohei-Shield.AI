//! Length-free JSON lines. One request, one response. Cap key is SHAKUJO_CAP_KEY (hex), never the master.

use shakujo::{handle_line, Effector};
use std::io::{self, BufRead, Write};

fn main() {
    let hex = std::env::var("SHAKUJO_CAP_KEY").unwrap_or_default();
    let cap_key = hex_decode(hex.trim());
    let generation = std::env::var("SHAKUJO_GENERATION")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut effector = Effector {
        expected_generation: generation,
        cap_key,
        ..Effector::default()
    };
    let stdin = io::stdin();
    let mut out = io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = handle_line(&mut effector, &line);
        writeln!(out, "{response}").ok();
        out.flush().ok();
    }
}

fn hex_decode(hex: &str) -> Vec<u8> {
    if hex.len() % 2 != 0 {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}
