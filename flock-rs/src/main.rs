#![windows_subsystem = "windows"]

mod container;
mod crypto;
mod defense;
mod gfx;
mod hud;
mod legacy;
mod mem;
mod overlay;
#[cfg(test)]
mod progress_tests;
mod shield;
mod shield_ui;
mod ui;

use crate::container::{
    create_container, rekey_active_persona, unlock_container, ItemKind, UnlockOutcome,
    DEFAULT_ARGON_KIB,
};
use crate::defense::{
    apply_process_mitigations, detect_instrumentation, install_crash_wipe_filter,
    snapshot_text_section_sha256,
};
use crate::legacy::{
    configure_cli_vault_scope, default_vault_container_path, list_legacy_vaults, lock_legacy_folder,
    migrate_folder_into_session, read_legacy_audit_tail, release_sealed_folder, reset_all_locks,
    seal_folder_into_session, unlock_legacy_folder, unseal_folder_from_session,
};
use crate::mem::PinnedBuffer;
use std::path::PathBuf;
use std::process;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Console::{AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE};

fn attach_console_if_needed() {
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        if out.is_null() || out == INVALID_HANDLE_VALUE {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--blocked-app") {
        // Silent IFEO Debugger target: block guarded Win32/Store apps immediately with zero UI flash.
        process::exit(5);
    }
    if args.iter().any(|a| a == "--stop-tray") {
        // Clean updater shutdown: asks an unlocked running FLOCK tray window to exit gracefully.
        let cls = gfx::wide(ui::MAIN_WINDOW_CLASS);
        unsafe {
            let hwnd = windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW(
                cls.as_ptr(),
                std::ptr::null(),
            );
            if !hwnd.is_null() {
                let _ = windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                    hwnd,
                    ui::WM_APP_GRACEFUL_QUIT,
                    0,
                    0,
                );
            }
        }
        process::exit(0);
    }
    if args.iter().any(|a| a == "--cleanup" || a == "--unlock-all" || a == "--shield-cleanup") {
        attach_console_if_needed();
        if !shield::app_guard::is_process_elevated() {
            if let Err(e) = shield::app_guard::relaunch_elevated(std::ptr::null_mut(), "--cleanup") {
                eprintln!("Cleanup elevation failed: {e}");
                process::exit(1);
            }
            process::exit(0);
        }
        match shield::live_guard::release_live_lock(None) {
            Ok(msg) => {
                println!("{msg}");
                process::exit(0);
            }
            Err(e) => {
                eprintln!("Cleanup error: {e}");
                process::exit(1);
            }
        }
    }

    install_crash_wipe_filter();
    let mitigations = apply_process_mitigations();
    let _ = defense::apply_responsive_memory_priority();
    let baseline_sha = snapshot_text_section_sha256();

    let shield_autolock = args.iter().any(|a| a == "--shield-autolock");
    let has_tray_flag = args
        .iter()
        .any(|a| matches!(a.as_str(), "--guard" | "--tray" | "--minimized"));
    let has_gui_flag = args.iter().any(|a| matches!(a.as_str(), "--gui" | "gui"));
    let start_tray = !has_gui_flag
        && (has_tray_flag || (args.len() == 1 && matches!(args[0].as_str(), "guard" | "tray")));
    if start_tray {
        let code = ui::run_gui_ex(baseline_sha, mitigations, None, true, shield_autolock);
        process::exit(code);
    }
    if args.is_empty()
        || (args.len() == 1 && (args[0] == "--gui" || args[0] == "gui"))
        || (args.iter().any(|a| a == "--gui" || a == "gui") && shield_autolock)
        || (args.len() == 1 && shield_autolock)
    {
        let code = ui::run_gui_ex(baseline_sha, mitigations, None, false, shield_autolock);
        process::exit(code);
    }
    if args.len() == 2 && args[0] == "--gui" {
        let code = ui::run_gui_ex(baseline_sha, mitigations, Some(PathBuf::from(&args[1])), false, false);
        process::exit(code);
    }

    attach_console_if_needed();
    let code = run_cli(&args, mitigations, baseline_sha);
    process::exit(code);
}

fn run_cli(
    args: &[String],
    mitigations: defense::MitigationReport,
    baseline_sha: Option<[u8; 32]>,
) -> i32 {
    match args[0].as_str() {
        "version" | "--version" | "-v" => {
            println!("FLOCK 5.5.0 (native, rust, win32, Persistent Undo Ledger + FlockPrior + Zero-PS COM)");
            0
        }
        "doctor" | "--doctor" => run_doctor(),
        "--set-capture-block" | "capture-block" => {
            let val = args.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "status".into());
            match val.as_str() {
                "on" | "1" | "true" => match legacy::set_capture_block_config_enabled(true) {
                    Ok(_) => {
                        println!("Capture shield ON (WDA=17 blocks screenshots, OBS & Chrome RDP).");
                        0
                    }
                    Err(e) => {
                        eprintln!("Failed to update capture shield: {e}");
                        1
                    }
                },
                "off" | "0" | "false" => match legacy::set_capture_block_config_enabled(false) {
                    Ok(_) => {
                        println!("Capture shield OFF (Chrome RDP / screen sharing allowed). Re-enable in Settings -> Security when done.");
                        0
                    }
                    Err(e) => {
                        eprintln!("Failed to update capture shield: {e}");
                        1
                    }
                },
                "status" => {
                    if legacy::capture_block_config_enabled() {
                        println!("capture-block: ON (WDA=17 active)");
                    } else {
                        println!("capture-block: OFF (Chrome RDP / screen share allowed)");
                    }
                    0
                }
                _ => {
                    eprintln!("Usage: flock --set-capture-block <on|off|status>");
                    2
                }
            }
        }
        "help" | "--help" | "-h" => {
            print_help();
            0
        }
        "selftest" => run_selftest(mitigations, baseline_sha),
        "shield-selftest" | "--shield-selftest" => run_shield_selftest(),
        "gate" => {
            // flock gate test -p <pw> [--vault <path>]
            let vault = resolve_cli_vault_path(args);
            let pw = match arg_val(args, "-p") {
                Some(p) => p,
                None => {
                    eprintln!("usage: flock gate test -p <password> [--vault <path>]");
                    return 1;
                }
            };
            if !vault.exists() {
                eprintln!("no vault container at {} (run `flock vault init` first)", vault.display());
                return 1;
            }
            if detect_instrumentation(baseline_sha.as_ref()) {
                println!("DENIED");
                return 2;
            }
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vault, pw.as_bytes(), argon_kib, true) {
                Ok(UnlockOutcome::Opened(sess)) => {
                    if sess.has_audit_priv {
                        println!("MAIN");
                    } else {
                        println!("DECOY");
                    }
                    0
                }
                Ok(UnlockOutcome::Denied) => {
                    println!("DENIED");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "vault" => run_vault_cli(&args[1..]),
        "folder" => run_folder_cli(&args[1..]),
        "reset-all" => {
            let extra = args.get(1).map(std::path::Path::new);
            match reset_all_locks(extra) {
                Ok(cleared) => {
                    println!("RESET {} folder lock(s)", cleared.len());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "list" => {
            let vpath = default_vault_container_path();
            println!(
                "L0 Encrypted Container: {} ({})",
                vpath.display(),
                if vpath.exists() { "present" } else { "not initialized" }
            );
            for rec in list_legacy_vaults() {
                println!("[legacy:{}] {}", rec.state, rec.folder_path);
            }
            0
        }
        "status" => {
            if let Some(p) = args.get(1) {
                let st = legacy::query_ntfs_deny_state(std::path::Path::new(p));
                println!("{p}: {st}");
                0
            } else {
                let vpath = default_vault_container_path();
                println!("container: {} exists={}", vpath.display(), vpath.exists());
                0
            }
        }
        "lock" => {
            let Some(folder) = args.get(1) else {
                eprintln!("usage: flock lock <folder> -p <password>");
                return 1;
            };
            let pw = arg_val(args, "-p").unwrap_or("");
            match lock_legacy_folder(std::path::Path::new(folder), pw) {
                Ok(p) => {
                    println!("LOCKED {p}");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "unlock" => {
            let Some(folder) = args.get(1) else {
                eprintln!("usage: flock unlock <folder> -p <password>");
                return 1;
            };
            let Some(pw) = arg_val(args, "-p") else {
                eprintln!("password required (-p)");
                return 1;
            };
            match unlock_legacy_folder(std::path::Path::new(folder), pw) {
                Ok(p) => {
                    println!("UNLOCKED {p}");
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    2
                }
            }
        }
        "migrate" => {
            // flock migrate <folder> --legacy-pw <pw> -p <vault_pw> [--vault <path>]
            let Some(folder) = args.get(1) else {
                eprintln!("usage: flock migrate <folder> [-p <vault_pw>] [--legacy-pw <pw>] [--vault <path>]");
                return 1;
            };
            let Some(vpw) = arg_val(args, "-p") else {
                eprintln!("vault password required (-p)");
                return 1;
            };
            let lpw = arg_val(args, "--legacy-pw");
            let vpath = arg_val(args, "--vault")
                .map(PathBuf::from)
                .unwrap_or_else(default_vault_container_path);
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vpath, vpw.as_bytes(), argon_kib, false) {
                Ok(UnlockOutcome::Opened(mut sess)) => {
                    match migrate_folder_into_session(std::path::Path::new(folder), lpw, &mut sess) {
                        Ok(n) => {
                            println!("MIGRATED {n} files into {}", vpath.display());
                            0
                        }
                        Err(e) => {
                            eprintln!("error: {e}");
                            1
                        }
                    }
                }
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("vault access denied");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "audit" => {
            let limit = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(30);
            for line in read_legacy_audit_tail(limit) {
                println!("{line}");
            }
            0
        }
        other => {
            eprintln!("unknown command: {other}");
            print_help();
            1
        }
    }
}

fn resolve_cli_vault_path(args: &[String]) -> PathBuf {
    if let Some(p) = arg_val(args, "--vault") {
        let pb = PathBuf::from(p);
        configure_cli_vault_scope(&pb);
        pb
    } else {
        default_vault_container_path()
    }
}

fn run_vault_cli(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: flock vault <init|list|add|rm|export|rekey|audit>");
        return 1;
    }
    let vault = resolve_cli_vault_path(args);
    match args[0].as_str() {
        "init" => {
            let Some(main_pw) = arg_val(args, "--main") else {
                eprintln!("--main <password> required");
                return 1;
            };
            let Some(decoy_pw) = arg_val(args, "--decoy") else {
                eprintln!("--decoy <password> required");
                return 1;
            };
            let slot_mb: usize = arg_val(args, "--slot-mb").and_then(|s| s.parse().ok()).unwrap_or(4);
            let argon_mib: u32 = arg_val(args, "--argon-mib").and_then(|s| s.parse().ok()).unwrap_or(64);
            let slot_bytes = (slot_mb.clamp(1, 64)) * 1024 * 1024;
            let argon_kib = (argon_mib.clamp(16, 512)) * 1024;
            match create_container(&vault, main_pw.as_bytes(), decoy_pw.as_bytes(), slot_bytes, argon_kib) {
                Ok(_) => {
                    println!("CREATED {} (slot={} MiB, argon2id={} MiB)", vault.display(), slot_mb, argon_mib);
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "list" => {
            let Some(pw) = arg_val(args, "-p") else {
                eprintln!("-p <password> required");
                return 1;
            };
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vault, pw.as_bytes(), argon_kib, true) {
                Ok(UnlockOutcome::Opened(sess)) => {
                    for it in &sess.items {
                        println!("{}  {:?}  {} B", it.name, it.kind, it.plain_len);
                    }
                    0
                }
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("Access is denied. (0x80070005)");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "add" => {
            let Some(pw) = arg_val(args, "-p") else {
                eprintln!("-p <password> required");
                return 1;
            };
            let Some(file) = args.get(1) else {
                eprintln!("usage: flock vault add <file> -p <pw>");
                return 1;
            };
            let Ok(bytes) = std::fs::read(file) else {
                eprintln!("cannot read {file}");
                return 1;
            };
            let name = std::path::Path::new(file)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "item.bin".into());
            let argon_kib = argon_kib_from_args(args);
            let kind = if args.iter().any(|a| a == "--note") { ItemKind::Note } else { ItemKind::File };
            match unlock_container(&vault, pw.as_bytes(), argon_kib, true) {
                Ok(UnlockOutcome::Opened(mut sess)) => {
                    match sess.add_or_update_item(None, kind, &name, &bytes).and_then(|_| sess.save_container()) {
                        Ok(_) => {
                            println!("ADDED {name} ({} B)", bytes.len());
                            0
                        }
                        Err(e) => {
                            eprintln!("error: {e}");
                            1
                        }
                    }
                }
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("Access is denied. (0x80070005)");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "export" => {
            let Some(pw) = arg_val(args, "-p") else {
                eprintln!("-p <password> required");
                return 1;
            };
            let (Some(name), Some(out_path)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: flock vault export <item-name> <out-file> -p <pw>");
                return 1;
            };
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vault, pw.as_bytes(), argon_kib, true) {
                Ok(UnlockOutcome::Opened(sess)) => {
                    let Some(entry) = sess.items.iter().find(|i| i.name == *name) else {
                        eprintln!("item not found: {name}");
                        return 1;
                    };
                    match sess.open_item_pinned(entry.id) {
                        Ok(buf) => match std::fs::write(out_path, buf.as_slice()) {
                            Ok(_) => {
                                println!("EXPORTED {name} -> {out_path}");
                                0
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                                1
                            }
                        },
                        Err(e) => {
                            eprintln!("error: {e}");
                            1
                        }
                    }
                }
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("Access is denied. (0x80070005)");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "rm" => {
            let Some(pw) = arg_val(args, "-p") else {
                eprintln!("-p <password> required");
                return 1;
            };
            let Some(name) = args.get(1) else {
                eprintln!("usage: flock vault rm <item-name> -p <pw>");
                return 1;
            };
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vault, pw.as_bytes(), argon_kib, true) {
                Ok(UnlockOutcome::Opened(mut sess)) => {
                    let Some(id) = sess.items.iter().find(|i| i.name == *name).map(|i| i.id) else {
                        eprintln!("item not found: {name}");
                        return 1;
                    };
                    if sess.delete_item(id) && sess.save_container().is_ok() {
                        println!("REMOVED {name}");
                        0
                    } else {
                        eprintln!("failed to remove {name}");
                        1
                    }
                }
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("Access is denied. (0x80070005)");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "rekey" => {
            let Some(old_pw) = arg_val(args, "-p") else {
                eprintln!("-p <old_password> required");
                return 1;
            };
            let Some(new_pw) = arg_val(args, "--new") else {
                eprintln!("--new <new_password> required");
                return 1;
            };
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vault, old_pw.as_bytes(), argon_kib, false) {
                Ok(UnlockOutcome::Opened(mut sess)) => match rekey_active_persona(&mut sess, new_pw.as_bytes()) {
                    Ok(_) => {
                        println!("REKEYED active slot in {}", vault.display());
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                },
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("Access is denied. (0x80070005)");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        "audit" => {
            let Some(pw) = arg_val(args, "-p") else {
                eprintln!("-p <password> required");
                return 1;
            };
            let argon_kib = argon_kib_from_args(args);
            match unlock_container(&vault, pw.as_bytes(), argon_kib, false) {
                Ok(UnlockOutcome::Opened(sess)) => {
                    for rec in &sess.audit_log {
                        println!("{}  {:<12} {}", rec.ts_unix, rec.code, rec.detail);
                    }
                    0
                }
                Ok(UnlockOutcome::Denied) => {
                    eprintln!("Access is denied. (0x80070005)");
                    2
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    3
                }
            }
        }
        other => {
            eprintln!("unknown vault subcommand: {other}");
            1
        }
    }
}

fn run_folder_cli(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: flock folder <seal|unseal|release|status> [folder] -p <main_pw>");
        return 1;
    }
    let vault = resolve_cli_vault_path(args);
    let argon_kib = argon_kib_from_args(args);
    let Some(pw) = arg_val(args, "-p") else {
        eprintln!("-p <password> required");
        return 1;
    };
    match unlock_container(&vault, pw.as_bytes(), argon_kib, true) {
        Ok(UnlockOutcome::Opened(mut sess)) => {
            legacy::reconcile_v3_lock_state(&mut sess);
            match args[0].as_str() {
            "status" => {
                if !sess.has_audit_priv || sess.sealed_folders.is_empty() {
                    println!("no sealed folders");
                } else {
                    for sf in &sess.sealed_folders {
                        println!(
                            "[{}] {} ({} files, {} B)",
                            if sf.is_sealed { "SEALED" } else { "OPEN" },
                            sf.folder_path,
                            sf.file_count,
                            sf.total_bytes
                        );
                    }
                }
                0
            }
            "seal" => {
                let Some(folder) = args.get(1) else {
                    eprintln!("usage: flock folder seal <folder> -p <pw>");
                    return 1;
                };
                match seal_folder_into_session(&mut sess, std::path::Path::new(folder)) {
                    Ok((cnt, bytes)) => {
                        println!("SEALED {folder} ({cnt} files, {bytes} B encrypted)");
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                }
            }
            "unseal" => {
                let Some(folder) = args.get(1) else {
                    eprintln!("usage: flock folder unseal <folder> -p <pw>");
                    return 1;
                };
                match unseal_folder_from_session(&mut sess, std::path::Path::new(folder)) {
                    Ok((cnt, bytes)) => {
                        println!("UNSEALED {folder} ({cnt} files, {bytes} B restored)");
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                }
            }
            "release" => {
                let Some(folder) = args.get(1) else {
                    eprintln!("usage: flock folder release <folder> -p <pw>");
                    return 1;
                };
                match release_sealed_folder(&mut sess, std::path::Path::new(folder)) {
                    Ok(p) => {
                        println!("RELEASED {p}");
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                }
            }
            "sync-guard" => {
                if !sess.has_audit_priv {
                    println!("SYNCED 0 folder(s)");
                    return 0;
                }
                let mut synced = 0usize;
                for sf in sess.sealed_folders.iter().filter(|s| s.is_sealed) {
                    let p = std::path::Path::new(&sf.folder_path);
                    legacy::strip_ntfs_deny(p);
                    legacy::install_padlock_icon(p);
                    legacy::notify_explorer_dir(p);
                    synced += 1;
                }
                match legacy::sync_guard_index_from_session(&sess) {
                    Ok(_) => {
                        println!("SYNCED {synced} folder(s) for openable overlay");
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                }
            }
            "guard" => {
                let Some(folder) = args.get(1) else {
                    eprintln!("usage: flock folder guard <folder> -p <pw>");
                    return 1;
                };
                match legacy::register_folder_unlocked_into_session(&mut sess, std::path::Path::new(folder)) {
                    Ok((fc, b)) => {
                        println!("GUARDED {folder} (unlocked default, {fc} files, {b} B)");
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                }
            }
            other => {
                eprintln!("unknown folder subcommand: {other}");
                1
            }
        }
        }
        Ok(UnlockOutcome::Denied) => {
            eprintln!("Access is denied. (0x80070005)");
            2
        }
        Err(e) => {
            eprintln!("error: {e}");
            3
        }
    }
}

fn run_selftest(mitigations: defense::MitigationReport, baseline_sha: Option<[u8; 32]>) -> i32 {
    println!("FLOCK 5.5.0 self-test suite");
    let mut pass = 0u32;
    let mut fail = 0u32;

    let mut check = |name: &str, cond: bool| {
        if cond {
            println!("PASS: {name}");
            pass += 1;
        } else {
            println!("FAIL: {name}");
            fail += 1;
        }
    };

    check("process mitigation: extension-point disabled", mitigations.extension_point_disabled);
    check("process mitigation: dynamic code prohibited", mitigations.dynamic_code_prohibited);
    check("process mitigation: strict handles enabled", mitigations.strict_handles);
    check(".text SHA-256 baseline captured", baseline_sha.is_some());
    check(".text runtime integrity verified", defense::verify_text_integrity(baseline_sha.as_ref()));
    check("no debugger attached during clean test", !detect_instrumentation(baseline_sha.as_ref()));

    let pinned_ok = PinnedBuffer::from_slice(b"secret-ram-test")
        .map(|b| b.is_locked_in_ram() && b.as_slice() == b"secret-ram-test")
        .unwrap_or(false);
    check("VirtualLock pinned secret buffer", pinned_ok);

    // Temp container round-trip in system temp, cleaned immediately
    let tmp = std::env::temp_dir().join(format!("flock-selftest-{}.dat", container::unix_now()));
    let c_ok = create_container(&tmp, b"st-main", b"st-decoy", 128 * 1024, 16_384).is_ok();
    check("L0 container creation (MAIN + DECOY, zero magic bytes)", c_ok);

    if c_ok {
        let len_before = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        let bad = matches!(
            unlock_container(&tmp, b"st-wrong", 16_384, true),
            Ok(UnlockOutcome::Denied)
        );
        check("wrong password rejected + sealed into audit ring", bad);

        let main_auth_ok = match unlock_container(&tmp, b"st-main", 16_384, true) {
            Ok(UnlockOutcome::Opened(s)) => {
                s.has_audit_priv && s.audit_log.iter().any(|a| a.code == "auth-fail")
            }
            _ => false,
        };
        check("main gate drains sealed auth-fail event", main_auth_ok);

        let decoy_ok = match unlock_container(&tmp, b"st-decoy", 16_384, true) {
            Ok(UnlockOutcome::Opened(s)) => !s.has_audit_priv && s.items.len() >= 3,
            _ => false,
        };
        check("decoy gate opens plausible vault", decoy_ok);

        let main_ok = match unlock_container(&tmp, b"st-main", 16_384, true) {
            Ok(UnlockOutcome::Opened(s)) => {
                s.has_audit_priv && s.audit_log.iter().any(|a| a.code == "decoy-open")
            }
            _ => false,
        };
        check("main gate opens & decrypts sealed decoy-open event", main_ok);

        let len_after = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        check("fixed container size invariant preserved", len_before == len_after);
        let _ = std::fs::remove_file(&tmp);
    }

    let hk_tmp = std::env::temp_dir().join(format!("flock-hotkey-st-{}.cfg", std::process::id()));
    let custom_hk = legacy::HotkeyConfig { mod_ctrl: true, mod_shift: false, mod_alt: true, vk: b'L' as u16, taps: 1 };
    let hk_ok = legacy::write_hotkey_cfg_to(&hk_tmp, custom_hk).is_ok()
        && legacy::read_hotkey_cfg_from(&hk_tmp) == custom_hk
        && (legacy::HotkeyConfig { mod_ctrl: true, mod_shift: false, mod_alt: false, vk: b'C' as u16, taps: 1 }).validate().is_err();
    let _ = std::fs::remove_file(&hk_tmp);
    check("HMAC hotkey.cfg persistence & safety validation", hk_ok);

    let ns_ok = shield::notif_guard::query_notification_listener_status();
    check(&format!("notification listener reachable ({ns_ok})"), !ns_ok.is_empty());

    println!("RESULT: {pass} passed, {fail} failed");
    if fail == 0 { 0 } else { 1 }
}

fn run_shield_selftest() -> i32 {
    use shield::domain_hash::{sample_preset_sites, DomainRuleSet};
    use shield::net_filter::{build_firefox_neutral_proxy_policy_json, LoopbackFilterProxy};
    use shield::notif_guard::{
        apply_notif_mute, build_chromium_notif_block_patterns, discover_matching_aumids,
        query_notification_listener_status, read_notif_setting_snapshot, restore_notif_setting,
    };
    let mut pass = 0usize;
    let mut fail = 0usize;
    let mut check = |name: &str, ok: bool, detail: String| {
        if ok {
            pass += 1;
            println!("PASS [{name}]: {detail}");
        } else {
            fail += 1;
            println!("FAIL [{name}]: {detail}");
        }
    };

    let salt = [0x9Au8; 32];
    let sites = sample_preset_sites();
    let rules = DomainRuleSet::from_rules(salt, &sites);
    check("domain_hashing", rules.matches_host("www.instagram.com") && !rules.matches_host("example.com"), "Salted SHA-256 domain matching OK".into());

    let px_res = LoopbackFilterProxy::start(0, rules.clone(), false);
    check("loopback_proxy", px_res.is_ok(), px_res.map(|p| format!("bound 127.0.0.1:{}", p.addr().port())).unwrap_or_else(|e| e));

    let ff = build_firefox_neutral_proxy_policy_json();
    let pats = build_chromium_notif_block_patterns(&sites);
    check("policies", ff.contains("\"DNSOverHTTPS\"") && !ff.contains("instagram") && !pats.is_empty(), format!("{} Chromium notif patterns", pats.len()));

    let apps = shield::app_guard::sample_preset_apps();
    let (_crit, matched) = discover_matching_aumids(&apps, &sites);
    let base = format!(r"Software\FLOCK_MergedST_Notif_{}", process::id());
    let id = "MergedST!A";
    let snap = read_notif_setting_snapshot(&base, id);
    let m_ok = apply_notif_mute(&base, id).is_ok() && restore_notif_setting(&base, &snap).is_ok() && !read_notif_setting_snapshot(&base, id).key_existed;
    unsafe {
        let _ = windows_sys::Win32::System::Registry::RegDeleteKeyW(
            windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
            shield::app_guard::wide(&base).as_ptr(),
        );
    }
    let lstat = query_notification_listener_status();
    check("notif_shield_guard", m_ok, format!("matched={} AUMID(s), listener={lstat}", matched.len()));

    println!("SHIELD_SELFTEST RESULT: {pass} passed, {fail} failed");
    if fail == 0 { 0 } else { 1 }
}

fn argon_kib_from_args(args: &[String]) -> u32 {
    arg_val(args, "--argon-mib")
        .and_then(|s| s.parse::<u32>().ok())
        .map(|m| m.clamp(16, 512) * 1024)
        .unwrap_or(DEFAULT_ARGON_KIB)
}

fn arg_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].as_str())
}

fn run_doctor() -> i32 {
    let elevated = shield::app_guard::is_process_elevated();
    let dpi = unsafe { windows_sys::Win32::UI::HiDpi::GetDpiForSystem() };
    let scale_pct = (dpi.max(96) * 100) / 96;
    let autolock = legacy::auto_lock_config_enabled();
    let capture_block = legacy::capture_block_config_enabled();
    let hard_enc = legacy::harder_encryption_config_enabled();
    let overlay = legacy::overlay_config_enabled();
    let shield_sync = legacy::shield_sync_config_enabled();

    let (apps, sites, strict_ip, strict_pol) = shield::live_guard::load_shield_rules();
    let apps_en = apps.iter().filter(|a| a.enabled).count();
    let sites_en = sites.iter().filter(|s| s.enabled).count();
    let listener = shield::notif_guard::query_notification_listener_status();
    let apps_com = shield::notif_guard::discover_start_app_aumids_native()
        .map(|v| v.len())
        .unwrap_or(0);

    let pending_rec = shield::live_guard::has_pending_recovery();
    let ledger_entries = shield::live_guard::ledger_entry_count();
    let hosts_mark = shield::net_filter::hosts_has_flock_markers();
    let dead_proxy = shield::net_filter::has_dead_wininet_loopback_proxy();
    let wh = shield::net_filter::read_winhttp_proxy();
    let wh_loop = !wh.direct && wh.proxy_server.starts_with("127.0.0.1:");
    let autodoh_lock = shield::net_filter::read_windows_autodoh() == Some(0);
    let stale_pol = shield::net_filter::has_stale_policy_leftovers();
    let ff_pol = shield::live_guard::has_flock_firefox_policy();
    let ifeo_left = shield::live_guard::has_flock_ifeo_leftovers();
    let stuck_notifs = if !pending_rec && !hosts_mark {
        shield::notif_guard::find_stuck_flock_notif_mutes(
            shield::notif_guard::NOTIF_SETTINGS_SUBKEY,
        )
    } else {
        Vec::new()
    };
    let legacy_000 = if !pending_rec && !hosts_mark {
        shield::notif_guard::find_legacy_unmarked_triple_zero_matched(
            shield::notif_guard::NOTIF_SETTINGS_SUBKEY,
            &apps,
            &sites,
        )
    } else {
        Vec::new()
    };

    let guarded = legacy::list_guard_dpapi_entries();
    let sealed_cnt = guarded.iter().filter(|(s, _)| *s).count();
    let unsealed_cnt = guarded.len().saturating_sub(sealed_cnt);

    let sdir = legacy::sealed_dir();
    let mut orphan_q = 0usize;
    if let Ok(rd) = std::fs::read_dir(&sdir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() && p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("q")) {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if p.join("origin.bin").is_file() && !sdir.join(format!("{stem}.dat")).exists() {
                        orphan_q += 1;
                    }
                }
            }
        }
    }

    let mut flagged_dirs: Vec<String> = Vec::new();
    for (_, path) in &guarded {
        let lc = path.to_ascii_lowercase();
        let mut tags = Vec::new();
        if lc.contains("\\onedrive") {
            tags.push("OneDrive");
        }
        if lc.contains("\\pictures") {
            tags.push("Pictures");
        }
        if !tags.is_empty() {
            let leaf = path.trim_end_matches('\\').rsplit(['\\', '/']).next().unwrap_or("dir");
            flagged_dirs.push(format!("{leaf} [{}]", tags.join(",")));
        }
    }

    let mut issues: Vec<&str> = Vec::new();
    if pending_rec { issues.push("pending_recovery"); }
    if ledger_entries > 0 && !pending_rec && !hosts_mark { issues.push("ledger_not_empty"); }
    if hosts_mark { issues.push("hosts_markers"); }
    if dead_proxy { issues.push("dead_wininet_proxy"); }
    if wh_loop { issues.push("winhttp_loopback"); }
    if autodoh_lock { issues.push("autodoh_locked"); }
    if stale_pol { issues.push("stale_policies"); }
    if ff_pol { issues.push("firefox_policy"); }
    if ifeo_left { issues.push("ifeo_leftovers"); }
    if !stuck_notifs.is_empty() { issues.push("stuck_muted_notifs"); }
    if !legacy_000.is_empty() { issues.push("legacy_matched_000"); }
    if orphan_q > 0 { issues.push("orphan_v5_quarantine"); }
    if apps_com == 0 { issues.push("apps_folder_com_empty"); }

    println!("FLOCK 5.5.0 --doctor (read-only)");
    println!("  env: elevated={elevated} dpi={dpi} ({scale_pct}%)");
    println!("  cfg: autolock={autolock} capture_block={capture_block} hard_enc={hard_enc} overlay={overlay} shield_sync={shield_sync}");
    println!("  shield: apps={apps_en}/{} sites={sites_en}/{} strict_ip={strict_ip} strict_pol={strict_pol} listener={listener} apps_folder_com={apps_com}", apps.len(), sites.len());
    println!("  drift: pending_recovery={pending_rec} ledger_entries={ledger_entries} hosts_markers={hosts_mark} dead_wininet_proxy={dead_proxy} winhttp_loopback={wh_loop} autodoh_locked={autodoh_lock} stale_policies={stale_pol} ff_policy={ff_pol} ifeo_leftovers={ifeo_left} stuck_muted_notifs={} legacy_matched_000={}", stuck_notifs.len(), legacy_000.len());
    if !stuck_notifs.is_empty() {
        println!("  stuck_notifs: {}", stuck_notifs.join(", "));
    }
    if !legacy_000.is_empty() {
        println!("  legacy_matched_000: {}", legacy_000.join(", "));
    }
    println!("  vault: guarded_dirs={} (sealed={sealed_cnt}, unlocked={unsealed_cnt}) orphan_v5_q={orphan_q}", guarded.len());
    if !flagged_dirs.is_empty() {
        println!("  gallery_or_cloud_hints: {}", flagged_dirs.join(", "));
    }
    if issues.is_empty() {
        println!("VERDICT: HEALTHY");
    } else {
        println!("VERDICT: ATTENTION ({})", issues.join(", "));
    }
    0
}

fn print_help() {
    println!(
        "FLOCK 5.5.0 (native, rust, win32, L0-L9 + Side HUD)
  flock --doctor                           read-only health, drift, COM & OneDrive check
  flock [--guard]                          open GUI or start background tray guard
  flock vault init --main <pw> --decoy <pw> [--slot-mb 4] [--argon-mib 64] [--vault <path>]
  flock vault list -p <pw> [--vault <path>]
  flock vault add <file> -p <pw> [--vault <path>]
  flock vault export <item> <out> -p <pw> [--vault <path>]
  flock vault rekey -p <old> --new <new> [--vault <path>]
  flock vault audit -p <pw> [--vault <path>]
  flock folder guard <dir> -p <pw>         register folder unlocked by default (Ctrl+Space x5 locks)
  flock folder seal <dir> -p <pw>          encrypt dir into L0 blob & enable view overlay
  flock folder unseal <dir> -p <pw>        unlock & decrypt folder back to disk
  flock folder release <dir> -p <pw>       restore folder permanently & remove from FLOCK
  flock folder sync-guard -p <pw>          make sealed folders openable + refresh guard index
  flock folder status -p <pw>
  flock gate test -p <pw> [--vault <path>]
  flock lock <folder> -p <pw>              legacy Tier-1 NTFS ACL lock
  flock unlock <folder> -p <pw>            legacy Tier-1 NTFS ACL unlock
  flock migrate <folder> -p <vault_pw> [--legacy-pw <pw>]
  flock reset-all [<folder>]               remove all NTFS locks & legacy metadata
  flock status [folder] / list / audit [n] / selftest / shield-selftest / version
  flock --cleanup                          restore all Shield OS locks, proxy, policies & notifications
  flock --set-capture-block <on|off|status> toggle anti-capture / Chrome RDP visibility (fail-closed ON)
  flock --gui --shield-autolock            launch elevated and engage Shield live lock immediately"
    );
}
