//! 發佈建置用的 RUSTC_WRAPPER：把本機路徑從執行檔中移除，避免洩漏使用者名稱。
//! 不用 RUSTFLAGS，因為它會蓋掉 Tauri 為 Android 設定的連結參數。
//!
//! REMAP_PREFIXES 以分號分隔，每項為「原始路徑=替代名稱」。
use std::{env, process::Command};

fn main() {
    let mut args = env::args_os().skip(1);
    let rustc = args.next().expect("缺少 rustc 路徑");
    let mut cmd = Command::new(rustc);
    cmd.args(args);
    for map in env::var("REMAP_PREFIXES").unwrap_or_default().split(';') {
        if !map.is_empty() {
            cmd.arg(format!("--remap-path-prefix={map}"));
        }
    }
    let status = cmd.status().expect("無法執行 rustc");
    std::process::exit(status.code().unwrap_or(1));
}
