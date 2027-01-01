//! Standalone PRISM Desktop launcher (no console window on Windows double-click).
#![cfg_attr(windows, windows_subsystem = "windows")]

use prism_ui::serve_ui;
use std::env;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let target = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .map(String::as_str)
        .unwrap_or(".")
        .to_string();

    let requested_port = args
        .windows(2)
        .find(|w| w[0] == "--port")
        .and_then(|w| w[1].parse::<u16>().ok())
        .unwrap_or(8788);

    let port = pick_open_port(requested_port).unwrap_or(requested_port);
    let url = format!("http://127.0.0.1:{}", port);

    thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        open_desktop_window(&url);
    });

    match serve_ui(Path::new(&target), port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("PRISM Desktop error: {}", e);
            ExitCode::from(1)
        }
    }
}

fn pick_open_port(start: u16) -> Option<u16> {
    (start..=start.saturating_add(10)).find(|&p| TcpListener::bind(("127.0.0.1", p)).is_ok())
}

fn open_desktop_window(url: &str) {
    let app_arg = format!("--app={}", url);
    let browsers: &[&str] = if cfg!(windows) {
        &[
            "msedge",
            "chrome",
            "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        ]
    } else if cfg!(target_os = "macos") {
        &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    } else {
        &["google-chrome", "chromium", "chromium-browser"]
    };

    for b in browsers {
        if Command::new(b)
            .args([app_arg.as_str(), "--window-size=1320,860"])
            .spawn()
            .is_ok()
        {
            return;
        }
    }

    // Fallback to default system browser if no Edge/Chrome app-mode binary is found.
    // Safe: `url` is always `http://127.0.0.1:<u16>` (no untrusted input).
    #[cfg(windows)]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn(); // prism-ignore: PRISM-RUST-SHELL
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_an_available_port() {
        let port = pick_open_port(18_788);
        assert!(port.is_some());
    }
}
