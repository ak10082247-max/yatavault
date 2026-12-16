pub mod api;
pub mod ble_auth;
pub mod crypto;
pub mod doc_viewer;
mod frb_generated;
pub mod vault; /* AUTO INJECTED BY flutter_rust_bridge. This line may not be accurate, and you can change it according to your needs. */

use std::sync::OnceLock;

/// Process-level OS hardening status established by [`init_yatavault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessHardeningStatus {
    /// True when OS core dumps / Windows Error Reporting heap dumps were suppressed.
    pub core_dumps_disabled: bool,
}

static HARDENING_STATUS: OnceLock<ProcessHardeningStatus> = OnceLock::new();

/// Initialize OS-level process hardening for YataVault.
///
/// Idempotent and safe to call on startup (`init_app`) or from tests:
/// - **Unix / macOS / iOS / Android:** Sets `RLIMIT_CORE = 0` via `setrlimit` so
///   the kernel never writes core dump files containing RAM keys on crash. On Linux
///   and Android, also sets `PR_SET_DUMPABLE = 0` via `prctl` to block non-root
///   `ptrace` attachment and kernel core generation.
/// - **Windows:** Calls `SetErrorMode` (`SEM_FAILCRITICALERRORS |
///   SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX`), suppresses WER heap/snapshot
///   capture via `WerSetFlags`, and excludes the process binary via
///   `WerAddExcludedApplication` (dynamically resolved from `wer.dll` for portable
///   GNU/MSVC builds).
pub fn init_yatavault() -> ProcessHardeningStatus {
    *HARDENING_STATUS.get_or_init(apply_process_hardening)
}

#[cfg(unix)]
fn apply_process_hardening() -> ProcessHardeningStatus {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid initialized `libc::rlimit` struct passed by pointer.
    let rlimit_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let dumpable_ok = {
        // SAFETY: `PR_SET_DUMPABLE` takes integer flag 0 (non-dumpable) and ignores trailing args.
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 }
    };

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let dumpable_ok = true;

    ProcessHardeningStatus {
        core_dumps_disabled: rlimit_ok && dumpable_ok,
    }
}

#[cfg(windows)]
fn apply_process_hardening() -> ProcessHardeningStatus {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WerSetFlags, WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH,
        WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG, WER_FAULT_REPORTING_FLAG_NOHEAP,
        WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE, WER_FAULT_REPORTING_NO_UI,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetProcAddress, LoadLibraryA,
    };

    // SAFETY: Process-wide error mode flags prevent OS crash dialog & error box side effects.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }

    // Instruct Windows Error Reporting to never capture process heap memory or crash/hang
    // snapshots into minidumps if the process terminates abnormally.
    let wer_flags = WER_FAULT_REPORTING_FLAG_NOHEAP
        | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE
        | WER_FAULT_REPORTING_NO_UI
        | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
        | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG;
    // SAFETY: `WerSetFlags` resides in `kernel32.dll` and accepts a `u32` bitmask.
    let wer_flags_hr = unsafe { WerSetFlags(wer_flags) };

    // Best-effort exclusion from WER via `wer.dll` (`bAllUsers = 0` for current user, no UAC).
    // Dynamically loaded so MinGW-GNU and MSVC toolchains both link cleanly without `libwer.a`.
    type WerAddExcludedAppFn = unsafe extern "system" fn(*const u16, i32) -> i32;
    let mut exe_buf = [0u16; 1024];
    // SAFETY: `exe_buf` is a writable UTF-16 buffer of length `exe_buf.len()`.
    let exe_len = unsafe {
        GetModuleFileNameW(
            std::ptr::null_mut(),
            exe_buf.as_mut_ptr(),
            (exe_buf.len() - 1) as u32,
        )
    };
    if exe_len > 0 && (exe_len as usize) < exe_buf.len() {
        // SAFETY: NUL-terminated ASCII library & export names; handle freed before return.
        unsafe {
            let wer_mod = LoadLibraryA(c"wer.dll".as_ptr().cast());
            if !wer_mod.is_null() {
                if let Some(proc) =
                    GetProcAddress(wer_mod, c"WerAddExcludedApplication".as_ptr().cast())
                {
                    let add_excluded: WerAddExcludedAppFn = std::mem::transmute(proc);
                    let _ = add_excluded(exe_buf.as_ptr(), 0);
                }
                FreeLibrary(wer_mod);
            }
        }
    }

    ProcessHardeningStatus {
        core_dumps_disabled: wer_flags_hr >= 0,
    }
}

#[cfg(not(any(unix, windows)))]
fn apply_process_hardening() -> ProcessHardeningStatus {
    ProcessHardeningStatus {
        core_dumps_disabled: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_yatavault_disables_core_dumps_idempotently() {
        let first = init_yatavault();
        let second = init_yatavault();
        assert_eq!(first, second);
        assert!(
            first.core_dumps_disabled,
            "OS core/crash dump suppression must succeed on Windows/Unix targets"
        );
    }
}
