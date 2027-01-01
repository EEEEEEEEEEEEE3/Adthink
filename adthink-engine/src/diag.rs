//! Native engine event log for Settings -> Error logs.
//!
//! Keeps a small ring buffer of the latest engine and tunnel events and, on
//! Android, mirrors each line to logcat with the tag `AdthinkEngine`.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LINES: usize = 300;

fn buffer() -> &'static Mutex<VecDeque<String>> {
    static BUF: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
    BUF.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn stamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ms = now.as_millis() % 1000;
    let secs = now.as_secs() % 86400;
    format!(
        "UTC {:02}:{:02}:{:02}.{:03}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        ms
    )
}

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(prio: i32, tag: *const libc::c_char, text: *const libc::c_char) -> i32;
}

fn push(level: &str, category: &str, message: &str) {
    let line = format!("{} [{}:{}] {}", stamp(), level, category, message);
    {
        let mut buf = buffer().lock().unwrap_or_else(|e| e.into_inner());
        buf.push_back(line);
        while buf.len() > MAX_LINES {
            buf.pop_front();
        }
    }
    #[cfg(target_os = "android")]
    {
        let prio = if level == "ERROR" { 6 } else { 4 };
        let tag = b"AdthinkEngine\0";
        let mut text = Vec::with_capacity(category.len() + message.len() + 3);
        text.extend_from_slice(category.as_bytes());
        text.extend_from_slice(b": ");
        text.extend_from_slice(message.as_bytes());
        text.push(0);
        // SAFETY: both C strings are valid and NUL-terminated for the call.
        unsafe {
            __android_log_write(
                prio,
                tag.as_ptr() as *const libc::c_char,
                text.as_ptr() as *const libc::c_char,
            );
        }
    }
}

/// Records a normal engine event.
pub fn info(category: &str, message: &str) {
    push("INFO", category, message);
}

/// Records an engine or tunnel error.
pub fn error(category: &str, message: &str) {
    push("ERROR", category, message);
}

/// Returns the recent native log lines, oldest first.
pub fn text() -> String {
    let buf = buffer().lock().unwrap_or_else(|e| e.into_inner());
    buf.iter().cloned().collect::<Vec<_>>().join("\n")
}
