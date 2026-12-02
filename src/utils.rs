use std::cmp;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use cidr::{IpCidr, Ipv4Cidr};
use color_eyre::eyre::{Result, eyre};
use directories::ProjectDirs;
use tracing::error;
use tracing_error::ErrorLayer;
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

use crate::components::sniff::IPTraffic;

pub static GIT_COMMIT_HASH: &str = env!("_GIT_INFO");

pub static PROJECT_NAME: LazyLock<String> =
    LazyLock::new(|| env!("CARGO_CRATE_NAME").to_uppercase());
/// `NETSCANNER_DATA` override of the data (log) directory. Removed from the
/// environment by [`crate::privs::sanitize_environment`] in setuid runs.
pub static DATA_FOLDER: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
    std::env::var(format!("{}_DATA", *PROJECT_NAME))
        .ok()
        .map(PathBuf::from)
});
/// `NETSCANNER_CONFIG` override of the config directory (see [`DATA_FOLDER`]).
pub static CONFIG_FOLDER: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
    std::env::var(format!("{}_CONFIG", *PROJECT_NAME))
        .ok()
        .map(PathBuf::from)
});
pub static LOG_ENV: LazyLock<String> = LazyLock::new(|| format!("{}_LOGLEVEL", *PROJECT_NAME));
pub static LOG_FILE: LazyLock<String> = LazyLock::new(|| format!("{}.log", env!("CARGO_PKG_NAME")));

fn project_directory() -> Option<ProjectDirs> {
    ProjectDirs::from("com", "kdheepak", env!("CARGO_PKG_NAME"))
}

pub fn get_ips4_from_cidr(cidr: Ipv4Cidr) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for ip in cidr.iter() {
        ips.push(ip.address());
    }
    ips
}

/// Hard cap on the number of hosts enumerated from a CIDR range. Ranges
/// beyond this size are refused instead of truncated (large IPv6 prefixes
/// use neighbor discovery in `scan_core::discovery` instead).
pub const MAX_CIDR_HOSTS: usize = 65_536;

/// Host count a CIDR range holds, as a hint for scan-strategy selection
/// (enumerate vs neighbor discovery). `None` when the count does not fit
/// `u64` (2^64 hosts and beyond, i.e. IPv6 prefixes shorter than /64).
pub fn cidr_size_hint(cidr: IpCidr) -> Option<u64> {
    // host bits: 0 for /32 resp. /128, 128 for ::/0
    let host_bits: u32 = match &cidr {
        IpCidr::V4(c) => 32 - c.network_length() as u32,
        IpCidr::V6(c) => 128 - c.network_length() as u32,
    };
    1u64.checked_shl(host_bits) // None when host_bits >= 64 (count >= 2^64)
}

/// Enumerate all addresses in a CIDR range, IPv4 or IPv6 (std `Ord` orders
/// `IpAddr` v4 before v6). Errors when the range holds more than
/// [`MAX_CIDR_HOSTS`] hosts — never truncates.
pub fn get_ips_from_cidr(cidr: IpCidr) -> Result<Vec<IpAddr>> {
    check_cidr_cap(cidr)?;
    let mut ips = Vec::new();
    for ip in cidr.iter() {
        ips.push(ip.address());
    }
    Ok(ips)
}

/// Error when `cidr` holds more than [`MAX_CIDR_HOSTS`] hosts.
pub fn check_cidr_cap(cidr: IpCidr) -> Result<()> {
    if cidr_size_hint(cidr).is_none_or(|hosts| hosts > MAX_CIDR_HOSTS as u64) {
        // 2^16 == 65_536 == MAX_CIDR_HOSTS exactly; anything larger is over
        // the cap (cidr_size_hint returns None beyond u64, which is also
        // over the cap)
        return Err(eyre!(
            "CIDR '{cidr}' spans more than {} hosts, which exceeds the enumeration cap — refusing to scan. Use a longer prefix (IPv4: /16 or longer, IPv6: /112 or longer).",
            MAX_CIDR_HOSTS
        ));
    }
    Ok(())
}

pub fn count_traffic_total(traffic: &[IPTraffic]) -> (f64, f64) {
    let mut download = 0.0;
    let mut upload = 0.0;
    for ip in traffic.iter() {
        download += ip.download;
        upload += ip.upload;
    }
    (download, upload)
}

#[derive(Clone, Debug)]
pub struct MaxSizeVec<T> {
    p_vec: Vec<T>,
    max_len: usize,
}

impl<T> MaxSizeVec<T> {
    pub fn new(max_len: usize) -> Self {
        Self {
            p_vec: Vec::with_capacity(max_len),
            max_len,
        }
    }

    pub fn push(&mut self, item: T) {
        if self.p_vec.len() >= self.max_len {
            self.p_vec.pop();
        }
        self.p_vec.insert(0, item);
    }

    pub fn get_vec(&self) -> &Vec<T> {
        &self.p_vec
    }
}

pub fn bytes_convert(num: f64) -> String {
    let num = num.abs();
    let units = ["B", "kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"];
    if num < 1_f64 {
        return format!("{}{}", num, "B");
    }
    let delimiter = 1000_f64;
    let exponent = cmp::min(
        (num.ln() / delimiter.ln()).floor() as i32,
        (units.len() - 1) as i32,
    );
    let pretty_bytes = format!("{:.2}", num / delimiter.powi(exponent))
        .parse::<f64>()
        .unwrap()
        * 1_f64;
    let unit = units[exponent as usize];
    format!("{}{}", pretty_bytes, unit)
}

pub fn initialize_panic_handler() -> Result<()> {
    let (panic_hook, eyre_hook) = color_eyre::config::HookBuilder::default()
        .panic_section(format!(
            "This is a bug. Consider reporting it at {}",
            env!("CARGO_PKG_REPOSITORY")
        ))
        .capture_span_trace_by_default(false)
        .display_location_section(false)
        .display_env_section(false)
        .into_hooks();
    eyre_hook.install()?;
    std::panic::set_hook(Box::new(move |panic_info| {
        if let Ok(mut t) = crate::tui::Tui::new()
            && let Err(r) = t.exit()
        {
            error!("Unable to exit Terminal: {:?}", r);
        }

        let report = format!("{}", panic_hook.panic_report(panic_info));
        log::error!("Error: {}", strip_ansi_escapes::strip_str(&report));

        // `cfg!` rather than `#[cfg]`: both panic reporters stay referenced
        // in every profile (no unused-dependency warnings)
        if cfg!(debug_assertions) {
            // Better Panic stacktrace that is only enabled when debugging.
            better_panic::Settings::auto()
                .most_recent_first(false)
                .lineno_suffix(true)
                .verbosity(better_panic::Verbosity::Full)
                .create_panic_handler()(panic_info);
        } else {
            use human_panic::{handle_dump, metadata, print_msg};
            let meta = metadata!()
                .authors(env!("CARGO_PKG_AUTHORS"))
                .homepage(env!("CARGO_PKG_REPOSITORY"))
                .support(concat!(env!("CARGO_PKG_REPOSITORY"), "/issues"));

            let file_path = handle_dump(&meta, panic_info);
            // human-panic message, then the color-eyre stack trace
            let _ = print_msg(file_path, &meta);
            eprintln!("{report}");
        }

        std::process::exit(libc::EXIT_FAILURE);
    }));
    Ok(())
}

/// Data (log) and config directories of the user who started netscanner,
/// when that differs from the effective user (a `sudo` or setuid run). Under
/// `sudo`, `$HOME` is root's, but files are accessed with the invoking
/// user's permissions, so the directories must be in that user's home.
/// Same layout as `directories::ProjectDirs` for this project.
fn invoking_user_dirs() -> Option<(PathBuf, PathBuf)> {
    crate::privs::invoking_user()?;
    let home = crate::privs::user_home_dir()?;
    if cfg!(target_os = "macos") {
        let dir = home
            .join("Library/Application Support")
            .join(concat!("com.kdheepak.", env!("CARGO_PKG_NAME")));
        Some((dir.clone(), dir))
    } else {
        Some((
            home.join(".local/share").join(env!("CARGO_PKG_NAME")),
            home.join(".config").join(env!("CARGO_PKG_NAME")),
        ))
    }
}

pub fn get_data_dir() -> PathBuf {
    if let Some(s) = DATA_FOLDER.clone() {
        s
    } else if let Some((data, _)) = invoking_user_dirs() {
        data
    } else if let Some(proj_dirs) = project_directory() {
        proj_dirs.data_local_dir().to_path_buf()
    } else {
        PathBuf::from(".").join(".data")
    }
}

pub fn get_config_dir() -> PathBuf {
    if let Some(s) = CONFIG_FOLDER.clone() {
        s
    } else if let Some((_, config)) = invoking_user_dirs() {
        config
    } else if let Some(proj_dirs) = project_directory() {
        proj_dirs.config_local_dir().to_path_buf()
    } else {
        PathBuf::from(".").join(".config")
    }
}

pub fn initialize_logging() -> Result<()> {
    let directory = get_data_dir();
    let log_path = directory.join(&*LOG_FILE);

    // -- created as the invoking user (a setuid run must not let the caller
    // aim root at an arbitrary file); logging is optional, so a failure only
    // disables the log file instead of aborting startup
    let log_file: Box<dyn std::io::Write + Send> = match crate::privs::as_invoking_user(|| {
        std::fs::create_dir_all(&directory)?;
        crate::privs::write_options(false).open(&log_path)
    }) {
        Ok(file) => Box::new(file),
        Err(e) => {
            eprintln!(
                "netscanner: logging disabled, cannot open {}: {e}",
                log_path.display()
            );
            Box::new(std::io::sink())
        }
    };

    let env_filter_str = std::env::var("RUST_LOG")
        .or_else(|_| std::env::var(&*LOG_ENV))
        .unwrap_or_else(|_| format!("{}=info", env!("CARGO_CRATE_NAME")));

    let env_filter = tracing_subscriber::filter::EnvFilter::new(env_filter_str);

    let log_file = Mutex::new(log_file);

    let file_subscriber = tracing_subscriber::fmt::layer()
        .with_file(true)
        .with_line_number(true)
        .with_writer(log_file)
        .with_target(false)
        .with_ansi(false)
        .with_filter(env_filter);

    // 4. SAFETY: try_init prevents crashes if logging is initialized twice (e.g. tests)
    let _ = tracing_subscriber::registry()
        .with(file_subscriber)
        .with(ErrorLayer::default())
        .try_init();

    Ok(())
}

/// Similar to the `std::dbg!` macro, but generates `tracing` events rather
/// than printing to stdout.
///
/// By default, the verbosity level for the generated events is `DEBUG`, but
/// this can be customized.
#[macro_export]
macro_rules! trace_dbg {
    (target: $target:expr, level: $level:expr, $ex:expr) => {{
        match $ex {
            value => {
                tracing::event!(target: $target, $level, ?value, stringify!($ex));
                value
            }
        }
    }};
    (level: $level:expr, $ex:expr) => {
        trace_dbg!(target: module_path!(), level: $level, $ex)
    };
    (target: $target:expr, $ex:expr) => {
        trace_dbg!(target: $target, level: tracing::Level::DEBUG, $ex)
    };
    ($ex:expr) => {
        trace_dbg!(level: tracing::Level::DEBUG, $ex)
    };
}

pub fn version() -> String {
    let author = clap::crate_authors!();

    let commit_hash = GIT_COMMIT_HASH;

    // let current_exe_path = PathBuf::from(clap::crate_name!()).display().to_string();
    let config_dir_path = get_config_dir().display().to_string();
    let data_dir_path = get_data_dir().display().to_string();

    format!(
        "\
{commit_hash}

Authors: {author}

Config directory: {config_dir_path}
Data directory: {data_dir_path}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_ips_from_cidr_v4_matches_v4_helper() {
        let cidr: IpCidr = "192.168.1.0/30".parse().unwrap();
        assert_eq!(
            get_ips_from_cidr(cidr).unwrap(),
            get_ips4_from_cidr("192.168.1.0/30".parse().unwrap())
                .into_iter()
                .map(IpAddr::V4)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn get_ips_from_cidr_v6_enumerates_compressed() {
        let cidr: IpCidr = "2001:db8::/126".parse().unwrap();
        let ips = get_ips_from_cidr(cidr).unwrap();
        assert_eq!(
            ips,
            vec![
                "2001:db8::".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse::<IpAddr>().unwrap(),
                "2001:db8::3".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn get_ips_from_cidr_cap_errors_on_large_v6() {
        // 2001:db8::/64 holds 2^64 hosts — far beyond the cap
        let cidr: IpCidr = "2001:db8::/64".parse().unwrap();
        let err = get_ips_from_cidr(cidr).unwrap_err().to_string();
        assert!(err.contains("enumeration cap"), "unexpected error: {err}");
    }

    #[test]
    fn get_ips_from_cidr_allows_range_at_cap() {
        // /112 holds exactly 65_536 hosts — at the cap, not beyond
        let cidr: IpCidr = "2001:db8::/112".parse().unwrap();
        assert!(get_ips_from_cidr(cidr).is_ok());
    }

    #[test]
    fn cidr_size_hint_counts_hosts() {
        assert_eq!(cidr_size_hint("192.168.1.0/24".parse().unwrap()), Some(256));
        assert_eq!(cidr_size_hint("2001:db8::/120".parse().unwrap()), Some(256));
        assert_eq!(cidr_size_hint("2001:db8::1/128".parse().unwrap()), Some(1));
        // v4 /0 holds 2^32 hosts — fits u64
        assert_eq!(
            cidr_size_hint("0.0.0.0/0".parse().unwrap()),
            Some(1u64 << 32)
        );
        // 2^64 hosts and more do not fit u64
        assert_eq!(cidr_size_hint("2001:db8::/64".parse().unwrap()), None);
        assert_eq!(cidr_size_hint("::/0".parse().unwrap()), None);
    }

    #[test]
    fn ipaddr_sort_orders_v4_before_v6() {
        // pin std Ord semantics so result tables never interleave families
        let v4: IpAddr = "192.168.1.1".parse().unwrap();
        let v6: IpAddr = "fe80::1".parse().unwrap();
        let mut ips = vec![v6, v4];
        ips.sort();
        assert_eq!(ips, vec![v4, v6]);
    }
}
