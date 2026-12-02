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
    (
        "scan_ndjson",
        "scan 10.99.0.0/24 --interface veth0 --format ndjson",
    ),
    (
        "scan_csv",
        "scan 10.99.0.0/24 --interface veth0 --format csv",
    ),
    (
        "scan_multi",
        "scan 10.99.0.0/25 10.99.0.128/25 --interface veth0 --json",
    ),
    (
        "ports_services",
        "ports 10.99.0.10 --ports 22,8080 --services --json",
    ),
    (
        "ports_syn",
        "ports 10.99.0.10 --ports 22,8080,9 --syn --json",
    ),
    (
        "ports_multi",
        "ports 10.99.0.10 10.99.0.12 --ports 22,8080 --format ndjson",
    ),
    // p12's switch port goes down after the first scan summary; with
    // --missing 1 it is `left` at the next scan that misses it
    (
        "watch",
        "+linkdown=12 watch 10.99.0.0/24 --interface veth0 --interval 2 --missing 1 \
         --count 4 -T 1 --format ndjson",
    ),
    // Ctrl-C after 7 s must end the run cleanly (exit 0, complete lines)
    (
        "watch_sigint",
        "+sigint=7 watch 10.99.0.0/24 --interface veth0 --interval 2 --format ndjson",
    ),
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

    /// Parse a command's NDJSON stdout (every line must be a JSON object
    /// with a `type`).
    fn ndjson(&self, name: &str) -> Vec<Value> {
        let out = self.output(name);
        out.stdout
            .lines()
            .enumerate()
            .map(|(i, line)| match serde_json::from_str::<Value>(line) {
                Ok(v) if v["type"].is_string() => v,
                Ok(_) => self.fail(name, &format!("line {} has no `type`: {line}", i + 1)),
                Err(e) => self.fail(name, &format!("line {} is not JSON ({e}): {line}", i + 1)),
            })
            .collect()
    }

    /// NDJSON records of one `type`.
    fn records<'a>(records: &'a [Value], kind: &str) -> Vec<&'a Value> {
        records.iter().filter(|r| r["type"] == kind).collect()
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

#[test]
fn scan_ndjson_streams_hosts_then_done() {
    if !enabled("scan_ndjson_streams_hosts_then_done") {
        return;
    }
    let lab = lab();
    let name = "scan_ndjson";
    let out = lab.output(name);
    let records = lab.ndjson(name);
    if out.rc != 0 || records.is_empty() {
        lab.fail(name, "expected exit 0 with NDJSON records");
    }
    let (last, hosts) = records.split_last().unwrap();
    if last["type"] != "done" || last["command"] != "scan" || last["schema_version"] != 1 {
        lab.fail(name, "last record is not a scan `done` record");
    }
    if hosts.is_empty() || hosts.iter().any(|r| r["type"] != "host") {
        lab.fail(name, "expected only `host` records before `done`");
    }
    // upsert by ip: the final state per host
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for h in hosts {
        let ip = h["ip"].as_str().unwrap_or_default().to_string();
        let mac = h["mac"].as_str().unwrap_or_default().to_lowercase();
        let slot = found.entry(ip).or_default();
        if !mac.is_empty() {
            *slot = mac;
        }
    }
    if last["count"].as_u64() != Some(found.len() as u64) {
        lab.fail(
            name,
            &format!("done.count != {} distinct hosts", found.len()),
        );
    }
    let macs = lab.peer_macs();
    for ip in ["10.99.0.10", "10.99.0.11", "10.99.0.12"] {
        if found.get(ip) != Some(&macs[ip]) {
            lab.fail(name, &format!("{ip} missing or wrong MAC; found {found:?}"));
        }
    }
}

#[test]
fn scan_csv_has_header_and_rows() {
    if !enabled("scan_csv_has_header_and_rows") {
        return;
    }
    let lab = lab();
    let name = "scan_csv";
    let out = lab.output(name);
    if out.rc != 0 {
        lab.fail(name, "expected exit 0");
    }
    let mut reader = csv::Reader::from_reader(out.stdout.as_bytes());
    let header: Vec<String> = reader
        .headers()
        .unwrap_or_else(|e| lab.fail(name, &format!("bad CSV header: {e}")))
        .iter()
        .map(str::to_string)
        .collect();
    if header != ["ip", "mac", "hostname", "vendor"] {
        lab.fail(name, &format!("unexpected header {header:?}"));
    }
    let rows: BTreeMap<String, String> = reader
        .records()
        .map(|r| r.unwrap_or_else(|e| lab.fail(name, &format!("bad CSV row: {e}"))))
        .map(|r| (r[0].to_string(), r[1].to_lowercase()))
        .collect();
    let macs = lab.peer_macs();
    for ip in ["10.99.0.10", "10.99.0.11", "10.99.0.12"] {
        if rows.get(ip) != Some(&macs[ip]) {
            lab.fail(name, &format!("{ip} missing or wrong MAC; rows {rows:?}"));
        }
    }
}

#[test]
fn scan_multiple_targets_merges_hosts() {
    if !enabled("scan_multiple_targets_merges_hosts") {
        return;
    }
    let lab = lab();
    let name = "scan_multi";
    lab.assert_hosts_found(name, &["10.99.0.10", "10.99.0.11", "10.99.0.12"]);
    let v = lab.envelope(name, "scan");
    let ips: Vec<std::net::Ipv4Addr> = v["data"]
        .as_array()
        .unwrap_or_else(|| lab.fail(name, "data is not an array"))
        .iter()
        .filter_map(|h| h["ip"].as_str()?.parse().ok())
        .collect();
    let mut sorted = ips.clone();
    sorted.sort();
    sorted.dedup();
    if ips != sorted {
        lab.fail(name, &format!("hosts not sorted/unique: {ips:?}"));
    }
}

#[test]
fn ports_detects_services() {
    if !enabled("ports_detects_services") {
        return;
    }
    let lab = lab();
    let name = "ports_services";
    let v = lab.envelope(name, "ports");
    let services = v["data"]["services"]
        .as_array()
        .unwrap_or_else(|| lab.fail(name, "data.services is not an array"));
    let svc = |port: u64| {
        services
            .iter()
            .find(|s| s["port"] == port)
            .unwrap_or_else(|| lab.fail(name, &format!("no service entry for {port}")))
    };
    if svc(22)["banner"] != "SSH-2.0-TestServer" {
        lab.fail(name, "port 22 banner is not SSH-2.0-TestServer");
    }
    if svc(8080)["http_server"] != "e2e-test" {
        lab.fail(name, "port 8080 http_server is not e2e-test");
    }
    if v["data"]["technique"] != "connect" {
        lab.fail(name, "technique is not connect");
    }
}

#[test]
fn ports_syn_scan_with_capabilities() {
    if !enabled("ports_syn_scan_with_capabilities") {
        return;
    }
    let lab = lab();
    let name = "ports_syn";
    let v = lab.envelope(name, "ports");
    if v["data"]["technique"] != "syn" {
        lab.fail(name, "technique is not syn (fell back to connect?)");
    }
    let open: Vec<u64> = v["data"]["ports"]
        .as_array()
        .unwrap_or_else(|| lab.fail(name, "data.ports is not an array"))
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    if open != [22, 8080] {
        lab.fail(
            name,
            &format!("expected open ports [22, 8080], got {open:?}"),
        );
    }
}

#[test]
fn ports_multiple_targets_ndjson() {
    if !enabled("ports_multiple_targets_ndjson") {
        return;
    }
    let lab = lab();
    let name = "ports_multi";
    let records = lab.ndjson(name);
    if lab.output(name).rc != 0 {
        lab.fail(name, "expected exit 0");
    }
    let ports = Lab::records(&records, "port");
    for port in [22, 8080] {
        if !ports
            .iter()
            .any(|r| r["ip"] == "10.99.0.10" && r["port"] == port)
        {
            lab.fail(name, &format!("no `port` record for 10.99.0.10:{port}"));
        }
    }
    let ips: Vec<&str> = Lab::records(&records, "ports")
        .into_iter()
        .filter_map(|r| r["ip"].as_str())
        .collect();
    if ips != ["10.99.0.10", "10.99.0.12"] {
        lab.fail(
            name,
            &format!("expected one `ports` record per target, got {ips:?}"),
        );
    }
    let last = records.last().unwrap();
    if last["type"] != "done" || last["count"] != 2 {
        lab.fail(name, "last record is not `done` with count 2");
    }
}

/// IPs of the records of one `type` (`joined`, `left`).
fn event_ips<'a>(records: &'a [Value], kind: &str) -> Vec<&'a str> {
    Lab::records(records, kind)
        .into_iter()
        .filter_map(|r| r["ip"].as_str())
        .collect()
}

#[test]
fn watch_reports_joined_and_left() {
    if !enabled("watch_reports_joined_and_left") {
        return;
    }
    let lab = lab();
    let name = "watch";
    let records = lab.ndjson(name);
    if lab.output(name).rc != 0 {
        lab.fail(name, "expected exit 0 after --count 4");
    }
    let joined = event_ips(&records, "joined");
    for ip in ["10.99.0.10", "10.99.0.11", "10.99.0.12"] {
        if !joined.contains(&ip) {
            lab.fail(name, &format!("no `joined` record for {ip}"));
        }
    }
    if !event_ips(&records, "left").contains(&"10.99.0.12") {
        lab.fail(
            name,
            "no `left` record for 10.99.0.12 after its link went down",
        );
    }
    let scans = Lab::records(&records, "scan");
    if scans.len() != 4 || scans[0]["joined"].as_u64() < Some(3) {
        lab.fail(
            name,
            "expected 4 `scan` records, the first with >= 3 joined",
        );
    }
    let last = records.last().unwrap();
    if last["type"] != "done" || last["count"] != 4 {
        lab.fail(name, "last record is not `done` with count 4");
    }
}

#[test]
fn watch_stops_cleanly_on_ctrl_c() {
    if !enabled("watch_stops_cleanly_on_ctrl_c") {
        return;
    }
    let lab = lab();
    let name = "watch_sigint";
    let out = lab.output(name);
    // ndjson() also fails on a cut-off (unparsable) line
    let records = lab.ndjson(name);
    if out.rc != 0 {
        lab.fail(name, "expected exit 0 after SIGINT");
    }
    if !out.stdout.ends_with('\n') {
        lab.fail(name, "output does not end with a complete line");
    }
    let joined = event_ips(&records, "joined");
    for ip in ["10.99.0.10", "10.99.0.11", "10.99.0.12"] {
        if !joined.contains(&ip) {
            lab.fail(name, &format!("no `joined` record for {ip}"));
        }
    }
    if Lab::records(&records, "scan").is_empty() {
        lab.fail(name, "no `scan` record");
    }
    if records.last().map(|r| r["type"].as_str()) != Some(Some("done")) {
        lab.fail(name, "last record is not `done`");
    }
}
