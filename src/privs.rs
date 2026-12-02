//! Privilege handling for a binary that may be installed setuid root.
//!
//! netscanner needs raw sockets, so it runs as root (via `sudo`), with file
//! capabilities (`setcap`, the packaged install) or setuid root. In the last
//! two cases the environment belongs to an unprivileged user and must be
//! treated as hostile: `PATH` would let them choose the
//! programs we execute, and `$HOME`, `NETSCANNER_DATA`, ... would let them
//! choose which files root creates, truncates or reads.
//!
//! Defenses that live here:
//! - [`sanitize_environment`] replaces `PATH` and drops variables that steer
//!   file locations, before any thread starts;
//! - [`as_invoking_user`] runs file I/O with the filesystem identity of the
//!   user who started netscanner, so it can only touch what that user could;
//! - [`caps::raise_ambient_net_caps`] lets a `setcap` install keep only the
//!   network capabilities (no root at all) while `iw` still works.

use std::io;
use std::path::PathBuf;

/// `PATH` for child processes when running with elevated privileges.
pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Variables kept in a privileged run; everything else is removed. An
/// allowlist, because children (`iw`, `ip`, the WiFi scanner's tools) may
/// inherit ambient capabilities without the loader's secure mode, so any
/// `LD_*`, `GCONV_PATH`, `LOCPATH`, ... would let the caller load code into
/// them. `NETSCANNER_DATA`/`NETSCANNER_CONFIG` and `TMPDIR` are dropped too.
const TRUSTED_VARS: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "RUST_LOG",
    "RUST_BACKTRACE",
    "NETSCANNER_LOGLEVEL",
    "SUDO_UID",
    "SUDO_GID",
    "SUDO_USER",
];

/// Whether `name=value` survives [`sanitize_environment`]. Locale variables
/// are kept unless their value could name a path.
fn is_trusted_var(name: &str, value: &str) -> bool {
    if name == "LANG" || name == "LANGUAGE" || name.starts_with("LC_") {
        return !value.contains('/');
    }
    TRUSTED_VARS.contains(&name)
}

/// True when the real and effective user ids differ (setuid execution).
#[cfg(unix)]
pub fn is_setuid() -> bool {
    // SAFETY: getuid/geteuid cannot fail and have no preconditions.
    unsafe { libc::getuid() != libc::geteuid() }
}

#[cfg(not(unix))]
pub fn is_setuid() -> bool {
    false
}

/// True when netscanner holds privileges its caller does not: a setuid run,
/// or (Linux) a non-root run granted capabilities by the binary's file
/// capabilities (`setcap`, the packaged install). Either way the caller's
/// environment must not steer what runs with those privileges.
pub fn is_privileged_exec() -> bool {
    if is_setuid() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid cannot fail and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 && caps::permitted().is_some_and(|set| set != 0) {
            return true;
        }
    }
    false
}

/// Linux capability sets via the raw `capget`/`capset` syscalls (no libcap).
#[cfg(target_os = "linux")]
pub mod caps {
    pub const CAP_NET_ADMIN: u32 = 12;
    pub const CAP_NET_RAW: u32 = 13;

    const VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;

    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn get() -> Option<[Data; 2]> {
        let mut header = Header {
            version: VERSION_3,
            pid: 0,
        };
        let mut data = [Data::default(); 2];
        // SAFETY: version 3 takes two Data entries; both pointers are valid.
        let rc = unsafe { libc::syscall(libc::SYS_capget, &mut header, data.as_mut_ptr()) };
        (rc == 0).then_some(data)
    }

    /// Permitted set of the calling thread (capabilities 0-31).
    pub fn permitted() -> Option<u32> {
        get().map(|data| data[0].permitted)
    }

    /// Make the permitted network capabilities ambient, so child processes
    /// (`iw` for the WiFi scan) keep them under a `setcap` install, where
    /// file capabilities are not inherited across `exec`. Only capabilities
    /// already permitted are raised; best effort, a no-op for root.
    ///
    /// Capabilities are per thread and inherited by threads created later:
    /// call this from `main` before the async runtime starts.
    pub fn raise_ambient_net_caps() {
        // SAFETY: geteuid cannot fail and has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let Some(mut data) = get() else {
            return;
        };
        let wanted: Vec<u32> = [CAP_NET_ADMIN, CAP_NET_RAW]
            .into_iter()
            .filter(|cap| data[0].permitted & (1 << cap) != 0)
            .collect();
        if wanted.is_empty() {
            return;
        }
        // -- ambient capabilities must be both permitted and inheritable
        for cap in &wanted {
            data[0].inheritable |= 1 << cap;
        }
        let mut header = Header {
            version: VERSION_3,
            pid: 0,
        };
        // SAFETY: version 3 takes two Data entries; both pointers are valid.
        if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0 {
            return;
        }
        for cap in wanted {
            // SAFETY: prctl with integer arguments only.
            unsafe {
                libc::prctl(
                    PR_CAP_AMBIENT,
                    PR_CAP_AMBIENT_RAISE,
                    cap as libc::c_ulong,
                    0,
                    0,
                )
            };
        }
    }
}

/// In a privileged run (see [`is_privileged_exec`]), reduce the environment
/// to [`TRUSTED_VARS`] (plus locale variables) and set `PATH` to
/// [`SAFE_PATH`]. A no-op otherwise.
///
/// Must be called from `main` before any other thread exists: modifying the
/// environment is not thread safe.
pub fn sanitize_environment() {
    if !is_privileged_exec() {
        return;
    }
    let untrusted: Vec<std::ffi::OsString> = std::env::vars_os()
        .filter(|(name, value)| {
            match (name.to_str(), value.to_str()) {
                (Some(name), Some(value)) => !is_trusted_var(name, value),
                _ => true, // non-UTF-8 names/values are never needed
            }
        })
        .map(|(name, _)| name)
        .collect();
    // SAFETY: called at the top of `main`, before the async runtime or any
    // other thread is started, so nothing reads the environment concurrently.
    unsafe {
        for name in untrusted {
            std::env::remove_var(name);
        }
        std::env::set_var("PATH", SAFE_PATH);
    }
}

/// Resolve a system program to an absolute path from [`SAFE_PATH`]'s
/// directories, never from the caller's `PATH`.
pub fn system_program(name: &str) -> Option<std::path::PathBuf> {
    SAFE_PATH
        .split(':')
        .map(|dir| std::path::Path::new(dir).join(name))
        .find(|path| path.is_file())
}

/// A `Command` for a system program, run by absolute path with a minimal,
/// fixed environment (no inherited `PATH`, `LD_*`, locale for stable output).
pub fn system_command(name: &str) -> io::Result<std::process::Command> {
    let path = system_program(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("`{name}` not found in {SAFE_PATH}"),
        )
    })?;
    let mut command = std::process::Command::new(path);
    command
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LC_ALL", "C");
    Ok(command)
}

/// The unprivileged user files should be read and written as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
}

/// The user who started netscanner, when it differs from the effective one:
/// the real user of a setuid run, or the `sudo` caller. `None` when running
/// as ourselves (no identity switch needed).
#[cfg(unix)]
pub fn invoking_user() -> Option<Identity> {
    // SAFETY: these id getters cannot fail and have no preconditions.
    let (ruid, euid, rgid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getgid()) };
    if ruid != euid {
        return Some(Identity {
            uid: ruid,
            gid: rgid,
        });
    }
    if euid == 0 {
        // root on purpose (not setuid): trust sudo's record of the caller
        let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok()?;
        let gid: u32 = std::env::var("SUDO_GID").ok()?.parse().ok()?;
        if uid != 0 {
            return Some(Identity { uid, gid });
        }
    }
    None
}

#[cfg(not(unix))]
pub fn invoking_user() -> Option<Identity> {
    None
}

/// Home directory of the user who started netscanner: the real user of a
/// setuid run or the `sudo` caller (from the password database), otherwise
/// `$HOME` (`%USERPROFILE%` on Windows).
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(identity) = invoking_user() {
        return home_of_uid(identity.uid);
    }
    #[cfg(windows)]
    let var = "USERPROFILE";
    #[cfg(not(windows))]
    let var = "HOME";
    std::env::var_os(var).map(PathBuf::from)
}

#[cfg(unix)]
fn home_of_uid(uid: u32) -> Option<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes into `passwd`/`buf`, which outlive the call;
    // `pw_dir` points into `buf` and is copied out before `buf` is dropped.
    let rc =
        unsafe { libc::getpwuid_r(uid, &mut passwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || passwd.pw_dir.is_null() {
        return None;
    }
    let dir = unsafe { CStr::from_ptr(passwd.pw_dir) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes())))
}

/// Run file I/O as the invoking user (see [`invoking_user`]), so a setuid
/// run cannot be tricked into creating, truncating or reading files the user
/// could not access themselves. Runs `f` directly when no switch is needed.
pub fn as_invoking_user<T, F>(f: F) -> io::Result<T>
where
    T: Send,
    F: FnOnce() -> io::Result<T> + Send,
{
    match invoking_user() {
        None => f(),
        Some(identity) => run_as(identity, f),
    }
}

/// Linux: `setfsuid`/`setfsgid` change the filesystem identity of the calling
/// thread only, so `f` runs on a short-lived thread with the user's identity
/// while raw-socket work elsewhere keeps root.
#[cfg(target_os = "linux")]
fn run_as<T, F>(identity: Identity, f: F) -> io::Result<T>
where
    T: Send,
    F: FnOnce() -> io::Result<T> + Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                // SAFETY: setfsgid/setfsuid only affect this thread, which ends
                // when `f` returns. Passing u32::MAX (-1) queries without change.
                let switched = unsafe {
                    libc::setfsgid(identity.gid);
                    libc::setfsuid(identity.uid);
                    libc::setfsgid(u32::MAX) as u32 == identity.gid
                        && libc::setfsuid(u32::MAX) as u32 == identity.uid
                };
                if !switched {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "could not switch to the invoking user's file identity",
                    ));
                }
                f()
            })
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("file I/O worker panicked")))
    })
}

/// Other platforms have no per-thread filesystem identity: refuse file I/O in
/// a setuid run rather than perform it as root. Under `sudo` the caller chose
/// to run as root, so the I/O proceeds.
#[cfg(not(target_os = "linux"))]
fn run_as<T, F>(_identity: Identity, f: F) -> io::Result<T>
where
    T: Send,
    F: FnOnce() -> io::Result<T> + Send,
{
    if is_setuid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing file access while running setuid on this platform; run netscanner with sudo instead",
        ));
    }
    f()
}

/// Open options for a file the user asked us to write: never follows a
/// symlink at the final path component.
pub fn write_options(create_new: bool) -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if create_new {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_program_ignores_caller_path() {
        // `sh` exists in a standard directory on every unix CI image
        #[cfg(unix)]
        {
            let sh = system_program("sh").expect("sh in a system directory");
            assert!(sh.is_absolute());
            assert!(SAFE_PATH.split(':').any(|dir| sh.starts_with(dir)));
        }
        assert!(system_program("definitely-not-a-real-program-xyz").is_none());
    }

    #[test]
    fn environment_allowlist() {
        assert!(is_trusted_var("HOME", "/home/u"));
        assert!(is_trusted_var("LANG", "en_US.UTF-8"));
        assert!(!is_trusted_var("LC_ALL", "../../tmp/evil"));
        assert!(!is_trusted_var("LD_PRELOAD", "/tmp/x.so"));
        assert!(!is_trusted_var("GCONV_PATH", "/tmp"));
        assert!(!is_trusted_var("NETSCANNER_DATA", "/etc"));
        assert!(!is_trusted_var("TMPDIR", "/etc"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capability_sets_are_readable() {
        assert!(caps::permitted().is_some());
    }

    #[test]
    fn as_invoking_user_runs_closure() {
        // not setuid/sudo in tests: runs directly and returns the value
        assert_eq!(as_invoking_user(|| Ok(42)).unwrap(), 42);
    }

    #[cfg(unix)]
    #[test]
    fn write_options_refuse_symlink() {
        let dir = std::env::temp_dir().join(format!("netscanner-privs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let link = dir.join("link");
        std::fs::write(&target, "keep").unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_options(false).open(&link).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
