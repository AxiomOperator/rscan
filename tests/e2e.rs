//! End-to-end tests against a real virtual network.
//!
//! `tests/e2e/netns.sh` builds a private lab (scanner + three peer network
//! namespaces on a bridge, see that script for the topology) and runs the
//! netscanner binary inside it as a non-root user with file capabilities.
//! The lab is built once per test process; every test asserts on the JSON
//! output of one CLI command.
//!
//! These tests are opt-in (they need Linux, user namespaces or sudo, iproute2,
//! util-linux, setcap and python3):
//!
//! ```text
//! NETSCANNER_E2E=1 cargo test --test e2e -- --nocapture
//! scripts/dev.sh e2e          # or: just e2e
//! ```
//!
//! Without `NETSCANNER_E2E=1` every test returns early (and passes).
//! `NETSCANNER_E2E_SKIP=name1,name2` skips individual tests by function name,
//! e.g. `NETSCANNER_E2E_SKIP=discovers_ping_blocked_host_via_arp` while
//! ARP-first discovery has not landed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_netscanner");

/// Commands run inside the lab: (output name, netscanner arguments).
const COMMANDS: &[(&str, &str)] = &[
    ("interfaces", "interfaces --json"),
    ("scan_v4", "scan 10.99.0.0/24 --interface veth0 --json"),
    ("scan_v6", "scan fd99::/120 --interface veth0 --json"),
    ("ports", "ports 10.99.0.10 --ports 22,8080,9 --json"),
    ("wifi", "wifi --json"),
];

struct Lab {
    dir: PathBuf,
    meta: Value,
}

struct CmdOutput {
    rc: i32,
    stdout: String,
    stderr: String,
}

static LAB: OnceLock<Result<Lab, String>> = OnceLock::new();

/// Whether `test` should run; prints why not otherwise.
fn enabled(test: &str) -> bool {
    if std::env::var("NETSCANNER_E2E").as_deref() != Ok("1") {
        eprintln!("skipping e2e test {test}: set NETSCANNER_E2E=1 to run (see tests/e2e.rs)");
        return false;
    }
    let skip = std::env::var("NETSCANNER_E2E_SKIP").unwrap_or_default();
    if skip.split(',').map(str::trim).any(|s| s == test) {
        eprintln!("skipping e2e test {test}: listed in NETSCANNER_E2E_SKIP");
        return false;
    }
    true
}

fn lab() -> &'static Lab {
    match LAB.get_or_init(build_lab) {
        Ok(lab) => lab,
        Err(e) => panic!("e2e lab setup failed:\n{e}"),
    }
}

fn build_lab() -> Result<Lab, String> {
    // fixed location, replaced on every run, so logs are easy to find
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("e2e");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e2e/netns.sh");

    eprintln!("e2e: building lab in {} (binary {BIN})", dir.display());
    let out = Command::new("bash")
        .arg(&script)
        .arg(BIN)
        .arg(&dir)
        .args(COMMANDS.iter().map(|(name, args)| format!("{name}={args}")))
        .output()
        .map_err(|e| format!("failed to run {}: {e}", script.display()))?;
    let log = fs::read_to_string(dir.join("harness.log")).unwrap_or_default();
    if !out.status.success() {
        let hint = if out.status.code() == Some(77) {
            "\n(exit 77: no usable namespace mode — see the message above)"
        } else {
            ""
        };
        return Err(format!(
            "harness exited with {}{hint}\n--- stderr ---\n{}\n--- harness.log ---\n{log}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
        ));
    }
    let meta = fs::read_to_string(dir.join("lab.json"))
        .map_err(|e| format!("lab.json missing: {e}\n--- harness.log ---\n{log}"))
        .and_then(|s| serde_json::from_str(&s).map_err(|e| format!("lab.json: {e}\n{s}")))?;
    Ok(Lab { dir, meta })
}

impl Lab {
    fn output(&self, name: &str) -> CmdOutput {
        let read = |ext: &str| fs::read_to_string(self.dir.join(format!("{name}.{ext}")));
        let rc = read("rc")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or_else(|| self.fail(name, "command did not run (no .rc file)"));
        CmdOutput {
            rc,
            stdout: read("json").unwrap_or_default(),
            stderr: read("stderr").unwrap_or_default(),
        }
    }

    /// Parse a successful command's JSON envelope and return it.
    fn envelope(&self, name: &str, command: &str) -> Value {
        let out = self.output(name);
        let v: Value = serde_json::from_str(&out.stdout)
            .unwrap_or_else(|e| self.fail(name, &format!("stdout is not JSON: {e}")));
        let ok = out.rc == 0
            && v["schema_version"] == 1
            && v["command"] == command
            && v["error"].is_null()
            && v["timestamp"].is_string()
            && v["duration_ms"].is_u64();
        if !ok {
            self.fail(name, "expected a successful JSON envelope");
        }
        v
    }

    /// Peer MACs from lab.json, keyed by IPv4 and IPv6 address.
    fn peer_macs(&self) -> BTreeMap<String, String> {
        let mut macs = BTreeMap::new();
        for p in self.meta["peers"].as_array().expect("lab.json peers") {
            let mac = p["mac"].as_str().expect("peer mac").to_lowercase();
            for key in ["ipv4", "ipv6"] {
                macs.insert(p[key].as_str().expect("peer ip").to_string(), mac.clone());
            }
        }
        macs
    }

    /// Panic with everything needed to debug a failed assertion.
    fn fail(&self, name: &str, msg: &str) -> ! {
        let read = |f: &str| fs::read_to_string(self.dir.join(f)).unwrap_or_default();
        let log = read("harness.log");
        // the setup trace is long; the tail holds the per-command diagnostics
        let tail: Vec<&str> = log.lines().rev().take(150).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        panic!(
            "e2e `{name}`: {msg}\n\
             --- exit code: {} ---\n--- stdout ---\n{}\n--- stderr ---\n{}\n\
             --- lab.json ---\n{}\n--- harness.log (last 150 lines; full: {}) ---\n{}",
            read(&format!("{name}.rc")).trim(),
            read(&format!("{name}.json")),
            read(&format!("{name}.stderr")),
            read("lab.json"),
            self.dir.join("harness.log").display(),
            tail.join("\n"),
        );
    }

    /// Assert that `scan` output `name` lists each of `ips` with the peer's MAC.
    fn assert_hosts_found(&self, name: &str, ips: &[&str]) {
        let v = self.envelope(name, "scan");
        let found: BTreeMap<String, String> = v["data"]
            .as_array()
            .unwrap_or_else(|| self.fail(name, "data is not an array"))
            .iter()
            .map(|h| {
                (
                    h["ip"].as_str().unwrap_or_default().to_string(),
                    h["mac"].as_str().unwrap_or_default().to_lowercase(),
                )
            })
            .collect();
        let macs = self.peer_macs();
        for ip in ips {
            match found.get(*ip) {
                None => self.fail(
                    name,
                    &format!("host {ip} was not discovered; found {found:?}"),
                ),
                Some(mac) if *mac != macs[*ip] => self.fail(
                    name,
                    &format!("host {ip} has MAC {mac:?}, expected {:?}", macs[*ip]),
                ),
                Some(_) => {}
            }
        }
    }
}

#[test]
fn interfaces_lists_veth0() {
    if !enabled("interfaces_lists_veth0") {
        return;
    }
    let lab = lab();
    let v = lab.envelope("interfaces", "interfaces");
    let veth0 = v["data"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i["name"] == "veth0"))
        .unwrap_or_else(|| lab.fail("interfaces", "veth0 not listed"));
    if veth0["ipv4"] != "10.99.0.1/24" {
        lab.fail("interfaces", "veth0 ipv4 is not 10.99.0.1/24");
    }
    if veth0["ipv6"] != "fd99::1/64" {
        lab.fail("interfaces", "veth0 ipv6 is not fd99::1/64");
    }
    let mac = lab.meta["scanner"]["mac"].as_str().unwrap_or_default();
    if veth0["mac"].as_str().map(str::to_lowercase).as_deref() != Some(mac) {
        lab.fail("interfaces", &format!("veth0 mac is not {mac}"));
    }
    if veth0["is_up"] != true {
        lab.fail("interfaces", "veth0 is not up");
    }
}

#[test]
fn scan_v4_finds_ping_responsive_hosts() {
    if !enabled("scan_v4_finds_ping_responsive_hosts") {
        return;
    }
    lab().assert_hosts_found("scan_v4", &["10.99.0.10", "10.99.0.12"]);
}

/// 10.99.0.11 ignores ICMP echo, so only ARP can find it. Expected to fail
/// until ARP-first host discovery is merged.
#[test]
fn discovers_ping_blocked_host_via_arp() {
    if !enabled("discovers_ping_blocked_host_via_arp") {
        return;
    }
    lab().assert_hosts_found("scan_v4", &["10.99.0.11"]);
}

#[test]
fn scan_v6_enumerates_peers() {
    if !enabled("scan_v6_enumerates_peers") {
        return;
    }
    lab().assert_hosts_found("scan_v6", &["fd99::10", "fd99::11", "fd99::12"]);
}

#[test]
fn ports_reports_open_and_closed() {
    if !enabled("ports_reports_open_and_closed") {
        return;
    }
    let lab = lab();
    let v = lab.envelope("ports", "ports");
    if v["data"]["ip"] != "10.99.0.10" {
        lab.fail("ports", "data.ip is not 10.99.0.10");
    }
    let open: Vec<u64> = v["data"]["ports"]
        .as_array()
        .unwrap_or_else(|| lab.fail("ports", "data.ports is not an array"))
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    for port in [22, 8080] {
        if !open.contains(&port) {
            lab.fail("ports", &format!("port {port} not reported open: {open:?}"));
        }
    }
    if open.contains(&9) {
        lab.fail("ports", "port 9 (closed) reported open");
    }
}

#[test]
fn wifi_without_wireless_fails_cleanly() {
    if !enabled("wifi_without_wireless_fails_cleanly") {
        return;
    }
    let lab = lab();
    let out = lab.output("wifi");
    let v: Value = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| lab.fail("wifi", &format!("stdout is not JSON: {e}")));
    if v["command"] != "wifi" || v["schema_version"] != 1 {
        lab.fail("wifi", "not a wifi JSON envelope");
    }
    // there is no wireless device in the lab: expect exit 1 with `error` set
    // (never a panic, which exits 101, or a signal)
    if out.rc != 1 || !v["error"].is_string() {
        lab.fail("wifi", "expected exit code 1 with a JSON error");
    }
    if out.stderr.contains("panicked") {
        lab.fail("wifi", "panicked");
    }
}
