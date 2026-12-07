// Modified by Omega Technology Group, Inc, 2026
//
// Who may start a session, by source address.
// TECH_ALLOWLIST_FILE unset or empty: refuse to start.
// TECH_ALLOWLIST_FILE=off: stock behavior (the only disable switch).
// A bad file at startup refuses to start. A bad file on SIGHUP keeps the
// last good list. This handler is not listen_signal(); that function stays
// the shutdown path.

use hbb_common::{anyhow::anyhow, bail, log, ResultType};
use ipnetwork::IpNetwork;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

struct State {
    disabled: bool,
    entries: Vec<IpNetwork>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            disabled: false,
            entries: Vec::new(),
        }
    }
}

lazy_static::lazy_static! {
    static ref STATE: std::sync::RwLock<State> = std::sync::RwLock::new(State::default());
}

enum Source {
    Disabled,
    File(String),
}

fn source() -> ResultType<Source> {
    match std::env::var("TECH_ALLOWLIST_FILE") {
        Ok(value) if value == "off" => Ok(Source::Disabled),
        Ok(value) if !value.is_empty() => Ok(Source::File(value)),
        _ => bail!("tech allowlist: TECH_ALLOWLIST_FILE is unset or empty; refusing to start"),
    }
}

fn parse_entry(line: &str) -> Result<IpNetwork, String> {
    let spec = if line.contains('/') {
        line.to_owned()
    } else if line.parse::<Ipv4Addr>().is_ok() {
        format!("{line}/32")
    } else if line.parse::<Ipv6Addr>().is_ok() {
        format!("{line}/128")
    } else {
        return Err(format!("bad line: {line}"));
    };
    spec.parse::<IpNetwork>()
        .map_err(|err| format!("bad line: {line}: {err}"))
}

fn read_entries(path: &str) -> ResultType<Vec<IpNetwork>> {
    let text =
        std::fs::read_to_string(path).map_err(|err| anyhow!("tech allowlist: {path}: {err}"))?;
    let mut entries = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = match raw.split('#').next() {
            Some(value) => value.trim(),
            None => "",
        };
        if line.is_empty() {
            continue;
        }
        match parse_entry(line) {
            Ok(net) => entries.push(net),
            Err(err) => bail!("tech allowlist: {path}: line {}: {err}", index + 1),
        }
    }
    if entries.is_empty() {
        bail!("tech allowlist: {path}: no entries");
    }
    Ok(entries)
}

fn write_state(disabled: bool, entries: Vec<IpNetwork>) {
    let mut state = STATE.write().unwrap_or_else(|err| err.into_inner());
    state.disabled = disabled;
    state.entries = entries;
}

pub fn init() -> ResultType<()> {
    match source()? {
        Source::Disabled => {
            write_state(true, Vec::new());
            log::info!("tech allowlist: disabled");
            Ok(())
        }
        Source::File(path) => {
            let entries = read_entries(&path)?;
            let count = entries.len();
            write_state(false, entries);
            log::info!("tech allowlist: {count} entries");
            Ok(())
        }
    }
}

pub fn reload() -> ResultType<()> {
    match source() {
        Err(err) => {
            log::error!("tech allowlist: reload failed: {err}");
            Err(err)
        }
        Ok(Source::Disabled) => {
            write_state(true, Vec::new());
            log::info!("tech allowlist: disabled");
            Ok(())
        }
        Ok(Source::File(path)) => match read_entries(&path) {
            Ok(entries) => {
                let count = entries.len();
                write_state(false, entries);
                log::info!("tech allowlist: reloaded, {count} entries");
                Ok(())
            }
            Err(err) => {
                log::error!("tech allowlist: reload failed: {err}");
                Err(err)
            }
        },
    }
}

/// Register SIGHUP before returning, the same way listen_signal() registers
/// its signals, but on a task that is never selected with listen_signal().
/// A failed registration refuses to start. The task ends if the stream ends.
pub fn spawn_sighup_reload() -> ResultType<()> {
    #[cfg(unix)]
    {
        use hbb_common::tokio::signal::unix::{signal, SignalKind};
        let mut hangup = signal(SignalKind::hangup())?;
        let _ = hbb_common::tokio::spawn(async move {
            loop {
                if hangup.recv().await.is_none() {
                    break;
                }
                let _ = reload();
            }
        });
    }
    Ok(())
}

#[inline]
pub fn is_allowed(addr: SocketAddr) -> bool {
    let addr = hbb_common::try_into_v4(addr);
    if addr.ip().is_loopback() {
        return true;
    }
    let state = STATE.read().unwrap_or_else(|err| err.into_inner());
    if state.disabled {
        return true;
    }
    state.entries.iter().any(|net| net.contains(addr.ip()))
}

#[inline]
pub fn log_decision(addr: SocketAddr, event: &str, allowed: bool) {
    let ip = hbb_common::try_into_v4(addr).ip();
    log::info!(
        "tech allowlist: {} {} {}",
        if allowed { "allowed" } else { "denied" },
        ip,
        event
    );
}

// hbbr logs a pair from both addresses and does not call this.
#[allow(dead_code)]
#[inline]
pub fn decide(addr: SocketAddr, event: &str) -> bool {
    let allowed = is_allowed(addr);
    log_decision(addr, event, allowed);
    allowed
}

#[cfg(test)]
mod tests {
    use super::{init, is_allowed, reload, write_state};
    use hbb_common::log;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static TEST_LOGS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    static TEMP_N: AtomicU64 = AtomicU64::new(0);

    struct TestLogger;

    impl log::Log for TestLogger {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() <= log::Level::Info
        }

        fn log(&self, record: &log::Record) {
            if self.enabled(record.metadata()) {
                if let Ok(mut lines) = TEST_LOGS.lock() {
                    lines.push(record.args().to_string());
                }
            }
        }

        fn flush(&self) {}
    }

    static TEST_LOGGER: TestLogger = TestLogger;

    struct Guard {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            std::env::remove_var("TECH_ALLOWLIST_FILE");
        }
    }

    fn guard() -> Guard {
        let lock = TEST_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let _ = log::set_logger(&TEST_LOGGER);
        log::set_max_level(log::LevelFilter::Info);
        write_state(false, Vec::new());
        std::env::remove_var("TECH_ALLOWLIST_FILE");
        Guard { _lock: lock }
    }

    fn log_len() -> usize {
        TEST_LOGS
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }

    fn logs_since(start: usize) -> Vec<String> {
        let lines = TEST_LOGS.lock().unwrap_or_else(|err| err.into_inner());
        lines.iter().skip(start).cloned().collect()
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn sock_v4(ip: Ipv4Addr) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(ip), 1)
    }

    fn sock_v6(ip: Ipv6Addr) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(ip), 1)
    }

    fn doc_a() -> Ipv4Addr {
        v4(203, 0, 113, 10)
    }

    fn doc_b() -> Ipv4Addr {
        v4(198, 51, 100, 8)
    }

    fn doc_v6() -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)
    }

    fn write_temp(body: &str) -> std::path::PathBuf {
        let n = TEMP_N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tech-allowlist-{}-{}-{}.txt",
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&path, body).unwrap();
        path
    }

    fn use_file(body: &str) -> std::path::PathBuf {
        let path = write_temp(body);
        std::env::set_var("TECH_ALLOWLIST_FILE", &path);
        path
    }

    #[test]
    fn plain_ipv4() {
        let _g = guard();
        use_file(&format!("{}\n", doc_a()));
        let start = log_len();
        init().unwrap();
        assert!(logs_since(start)
            .iter()
            .any(|line| line.contains("tech allowlist: 1 entries")));
        assert!(is_allowed(sock_v4(doc_a())));
        assert!(!is_allowed(sock_v4(doc_b())));
    }

    #[test]
    fn cidr_ipv4() {
        let _g = guard();
        use_file(&format!("{}/24\n", v4(203, 0, 113, 0)));
        init().unwrap();
        assert!(is_allowed(sock_v4(doc_a())));
        assert!(is_allowed(sock_v4(v4(203, 0, 113, 200))));
        assert!(!is_allowed(sock_v4(doc_b())));
    }

    #[test]
    fn ipv6_address_and_cidr() {
        let _g = guard();
        let net = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0);
        use_file(&format!("{}\n{}/32\n", doc_v6(), net));
        init().unwrap();
        assert!(is_allowed(sock_v6(doc_v6())));
        let inside = Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 9);
        assert!(is_allowed(sock_v6(inside)));
        let outside = Ipv6Addr::new(0x2001, 0x0db9, 0, 0, 0, 0, 0, 1);
        assert!(!is_allowed(sock_v6(outside)));
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_entry() {
        let _g = guard();
        use_file(&format!("{}\n", doc_a()));
        init().unwrap();
        let mapped = SocketAddr::new(IpAddr::V6(doc_a().to_ipv6_mapped()), 9);
        assert!(is_allowed(mapped));
        let other = SocketAddr::new(IpAddr::V6(doc_b().to_ipv6_mapped()), 9);
        assert!(!is_allowed(other));
    }

    #[test]
    fn comments_and_blank_lines() {
        let _g = guard();
        let body = format!(
            "# whose address\n\n{}\n{} # trailing comment\n\n",
            doc_a(),
            format!("{}/24", v4(198, 51, 100, 0))
        );
        use_file(&body);
        init().unwrap();
        assert!(is_allowed(sock_v4(doc_a())));
        assert!(is_allowed(sock_v4(doc_b())));
        assert!(!is_allowed(sock_v4(v4(192, 0, 2, 1))));
    }

    #[test]
    fn bad_line_refuses_to_start() {
        let _g = guard();
        use_file(&format!("{}\nnot-an-address\n", doc_a()));
        let err = init().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("bad line"), "{msg}");
        assert!(!is_allowed(sock_v4(doc_a())));
    }

    #[test]
    fn empty_file_refuses_to_start() {
        let _g = guard();
        use_file("# nobody\n\n");
        let err = init().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("no entries"), "{msg}");
    }

    #[test]
    fn unset_variable_refuses_to_start() {
        let _g = guard();
        let err = init().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unset or empty"), "{msg}");
        assert!(!is_allowed(sock_v4(doc_a())));
    }

    #[test]
    fn empty_variable_refuses_to_start() {
        let _g = guard();
        std::env::set_var("TECH_ALLOWLIST_FILE", "");
        let err = init().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unset or empty"), "{msg}");
        assert!(!is_allowed(sock_v4(doc_a())));
    }

    #[test]
    fn off_disables_and_logs() {
        let _g = guard();
        std::env::set_var("TECH_ALLOWLIST_FILE", "off");
        let start = log_len();
        init().unwrap();
        let lines = logs_since(start);
        assert!(lines.iter().any(|line| line == "tech allowlist: disabled"));
        assert!(!lines.iter().any(|line| line.contains("entries")));
        assert!(is_allowed(sock_v4(doc_a())));
        assert!(is_allowed(sock_v6(doc_v6())));
    }

    #[test]
    fn missing_file_refuses_to_start() {
        let _g = guard();
        let path = std::env::temp_dir().join(format!(
            "tech-allowlist-missing-{}-{}.txt",
            std::process::id(),
            TEMP_N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        std::env::set_var("TECH_ALLOWLIST_FILE", &path);
        let err = init().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("tech allowlist:"), "{msg}");
        assert!(!is_allowed(sock_v4(doc_a())));
    }

    #[test]
    fn reload_good_file_applies() {
        let _g = guard();
        let path = use_file(&format!("{}\n", doc_a()));
        init().unwrap();
        assert!(is_allowed(sock_v4(doc_a())));
        std::fs::write(&path, format!("{}/24\n", v4(198, 51, 100, 0))).unwrap();
        let start = log_len();
        reload().unwrap();
        let lines = logs_since(start);
        assert!(lines
            .iter()
            .any(|line| line.contains("tech allowlist: reloaded, 1 entries")));
        assert!(!is_allowed(sock_v4(doc_a())));
        assert!(is_allowed(sock_v4(doc_b())));
    }

    #[test]
    fn reload_bad_file_keeps_last_good_list() {
        let _g = guard();
        let path = use_file(&format!("{}\n", doc_a()));
        init().unwrap();
        std::fs::write(&path, "not-an-address\n").unwrap();
        let start = log_len();
        let err = reload().unwrap_err();
        assert!(err.to_string().contains("bad line"));
        let lines = logs_since(start);
        assert!(lines
            .iter()
            .any(|line| line.contains("tech allowlist: reload failed")));
        assert!(is_allowed(sock_v4(doc_a())));
        assert!(!is_allowed(sock_v4(doc_b())));

        let _ = std::fs::remove_file(&path);
        let start = log_len();
        assert!(reload().is_err());
        assert!(logs_since(start)
            .iter()
            .any(|line| line.contains("tech allowlist: reload failed")));
        assert!(is_allowed(sock_v4(doc_a())));
    }

    #[test]
    fn loopback_always_allowed() {
        let _g = guard();
        assert!(is_allowed(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            1
        )));
        assert!(is_allowed(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            1
        )));
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 1);
        assert!(is_allowed(mapped));
        use_file(&format!("{}\n", doc_a()));
        init().unwrap();
        assert!(is_allowed(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            9
        )));
        assert!(is_allowed(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            9
        )));
        assert!(!is_allowed(sock_v4(doc_b())));
    }
}
