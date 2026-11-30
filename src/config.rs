//! Runtime configuration from environment variables.
use crate::sign::Signer;
use std::{
    env,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
const MAX_CONNECTIONS_LIMIT: usize = 4096;

pub struct Config {
    pub port: u16,
    pub bind: IpAddr,
    pub max_connections: usize,
    /// Optional local-only socket reserved for monitoring requests.
    pub monitor_port: Option<u16>,
    pub geo_dir: String,
    /// Accept forwarded headers only from these TCP peers.
    pub trust_proxy: bool,
    /// Behind Cloudflare: client IP from CF-Connecting-IP (needs trust_proxy).
    pub trust_cf: bool,
    pub trusted_proxies: Vec<IpNetwork>,
    pub rdns_timeout: Duration,
    /// Burst and sustained requests per client per minute; 0 disables.
    pub rate_per_minute: u32,
    /// Lowercased names of headers our own reverse proxy adds; they are
    /// not attributed to the checked proxy.
    pub edge_headers: Vec<String>,
    /// Bearer token required by `/metrics`; the endpoint is disabled when unset.
    pub metrics_token: Option<String>,
    /// Signs /judge answers: the `SIGNING_KEY` seed, or a key generated at
    /// startup when it is not set.
    pub signer: Signer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNetwork {
    addr: IpAddr,
    prefix: u8,
}

impl IpNetwork {
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.addr, addr.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(addr)) => {
                let shift = 32 - self.prefix;
                u32::from(network) >> shift == u32::from(addr) >> shift
            }
            (IpAddr::V6(network), IpAddr::V6(addr)) => {
                let shift = 128 - self.prefix;
                u128::from(network) >> shift == u128::from(addr) >> shift
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for IpNetwork {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (raw_addr, raw_prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (raw, None),
        };
        let addr = raw_addr
            .parse::<IpAddr>()
            .map_err(|_| format!("not an IP address: {raw_addr:?}"))?
            .to_canonical();
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match raw_prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .map_err(|_| format!("invalid prefix length: {prefix:?}"))?,
            None => max_prefix,
        };
        if prefix == 0 {
            return Err("prefix 0 would trust every peer; list the actual proxies".to_string());
        }
        if prefix > max_prefix {
            return Err(format!("prefix must be 1 to {max_prefix}, got {prefix}"));
        }
        Ok(Self { addr, prefix })
    }
}

/// `TRUSTED_PROXIES`: the immediate reverse proxies' addresses or networks.
/// Empty entries are ignored, but an empty allowlist cannot enable TRUST_PROXY.
pub fn parse_trusted_proxies(raw: Option<&str>) -> Result<Vec<IpNetwork>, String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse()
                .map_err(|err| format!("TRUSTED_PROXIES: {entry:?}: {err}"))
        })
        .collect()
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok()
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| env::var(name))
    }

    fn from_lookup(lookup: impl Fn(&str) -> Result<String, env::VarError>) -> Result<Self, String> {
        let get = |name: &str| parse_var(name, lookup(name));
        let trust_proxy = parse_flag("TRUST_PROXY", get("TRUST_PROXY")?.as_deref())?;
        let mut trusted_proxies = parse_trusted_proxies(get("TRUSTED_PROXIES")?.as_deref())?;
        if trust_proxy && trusted_proxies.is_empty() {
            return Err(
                "TRUST_PROXY=1 requires TRUSTED_PROXIES with the reverse proxy IPs/CIDRs"
                    .to_string(),
            );
        }
        if !trust_proxy && !trusted_proxies.is_empty() {
            tracing::warn!("TRUSTED_PROXIES is ignored without TRUST_PROXY=1");
            trusted_proxies.clear();
        }
        // Parsed either way, so a typo stops startup even when it has no
        // effect yet. CF headers are proxy headers too: without TRUST_PROXY
        // the service must resolve the IP from the socket, never from client
        // headers.
        let trust_cf = parse_flag("TRUST_CF", get("TRUST_CF")?.as_deref())?;
        if trust_cf && !trust_proxy {
            tracing::warn!("TRUST_CF is ignored without TRUST_PROXY=1 (no reverse proxy in front)");
        }
        let trust_cf = trust_proxy && trust_cf;
        let mut edge_headers = parse_edge_headers(get("EDGE_HEADERS")?.as_deref())?;
        if !trust_proxy && !edge_headers.is_empty() {
            tracing::warn!(
                "EDGE_HEADERS is ignored without TRUST_PROXY=1 (no reverse proxy in front)"
            );
            edge_headers.clear();
        }
        let port = parse_port(get("PORT")?.as_deref())?;
        Ok(Self {
            port,
            bind: parse_bind(get("BIND_ADDR")?.as_deref())?,
            max_connections: parse_max_connections(get("MAX_CONNECTIONS")?.as_deref())?,
            monitor_port: parse_monitor_port(get("MONITOR_PORT")?.as_deref(), port)?,
            geo_dir: geo_dir(get("GEO_DIR")?.as_deref()),
            trust_proxy,
            trust_cf,
            trusted_proxies,
            rdns_timeout: parse_rdns_timeout(get("RDNS_TIMEOUT")?.as_deref())?,
            rate_per_minute: parse_number(
                "RATE_LIMIT_PER_MINUTE",
                get("RATE_LIMIT_PER_MINUTE")?.as_deref(),
                6000,
            )?,
            edge_headers,
            metrics_token: get("METRICS_TOKEN")?.filter(|t| !t.trim().is_empty()),
            signer: parse_signer(get("SIGNING_KEY")?.as_deref())?,
        })
    }
}

/// A number setting: unset or blank takes the default, anything else must
/// parse, so a typo stops startup instead of silently becoming the default.
fn parse_number<T: std::str::FromStr>(
    name: &str,
    raw: Option<&str>,
    default: T,
) -> Result<T, String> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .map_err(|_| format!("{name}: not a valid number: {v:?}")),
    }
}

fn parse_port(raw: Option<&str>) -> Result<u16, String> {
    match parse_number("PORT", raw, 8000)? {
        0 => Err("PORT: expected 1 to 65535, got 0".to_string()),
        port => Ok(port),
    }
}

fn parse_max_connections(raw: Option<&str>) -> Result<usize, String> {
    let n = parse_number("MAX_CONNECTIONS", raw, DEFAULT_MAX_CONNECTIONS)?;
    if !(1..=MAX_CONNECTIONS_LIMIT).contains(&n) {
        return Err(format!(
            "MAX_CONNECTIONS: expected 1 to {MAX_CONNECTIONS_LIMIT}, got {n}"
        ));
    }
    Ok(n)
}

fn parse_monitor_port(raw: Option<&str>, public_port: u16) -> Result<Option<u16>, String> {
    if raw.is_some_and(|value| value.trim() == "auto") {
        return Ok(Some(if public_port == 8001 { 8002 } else { 8001 }));
    }
    let port = parse_number("MONITOR_PORT", raw, 0)?;
    if port == public_port {
        return Err("MONITOR_PORT: must differ from PORT".into());
    }
    Ok((port != 0).then_some(port))
}

/// `GEO_DIR`: unset or blank is the image's folder, like the other settings;
/// a blank value used to be opened as the path "" and left geo empty.
pub fn geo_dir(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        Some(dir) => dir.to_string(),
        None => "/app/geo".to_string(),
    }
}

/// Prefer the independent monitoring listener when configured.
pub fn probe_addr() -> Option<SocketAddr> {
    let port = parse_port(var("PORT").as_deref()).ok()?;
    if let Some(port) = parse_monitor_port(var("MONITOR_PORT").as_deref(), port).ok()? {
        return Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    let ip = match parse_bind(var("BIND_ADDR").as_deref()).ok()? {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    Some(SocketAddr::new(ip, port))
}

/// `1/true/yes/on` or `0/false/no/off` (any case); unset or empty is off.
/// Anything else is an error: these flags decide which client headers are
/// trusted, so a typo must not silently change that.
pub fn parse_flag(name: &str, raw: Option<&str>) -> Result<bool, String> {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "0" | "false" | "no" | "off") => Ok(false),
        Some("1" | "true" | "yes" | "on") => Ok(true),
        Some(other) => Err(format!("{name}: expected 1/0 or true/false, got {other:?}")),
    }
}

/// `BIND_ADDR`: listen address, `0.0.0.0` by default; `::` (or `[::]`)
/// listens on IPv6 as well where the host allows dual-stack sockets.
pub fn parse_bind(raw: Option<&str>) -> Result<IpAddr, String> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        Some(v) => v
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| format!("BIND_ADDR: not an IP address: {v:?}")),
    }
}

/// `EDGE_HEADERS`: comma-separated header names that our reverse proxy adds
/// itself (e.g. nginx `X-Real-IP`). X-Forwarded-For is not accepted here:
/// its edge hops are already stripped via TRUST_PROXY, and ignoring it
/// entirely would hide leaks.
pub fn parse_edge_headers(raw: Option<&str>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for name in raw.unwrap_or("").split(',').map(str::trim) {
        if name.is_empty() {
            continue;
        }
        let name = name.to_ascii_lowercase();
        if axum::http::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(format!("EDGE_HEADERS: invalid header name {name:?}"));
        }
        if name == "x-forwarded-for" {
            return Err("EDGE_HEADERS must not contain x-forwarded-for".to_string());
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// Longest `RDNS_TIMEOUT`: a lookup must end well inside the request timeout.
pub const RDNS_TIMEOUT_MAX_SECS: f64 = 10.0;

/// `RDNS_TIMEOUT` in seconds, `0` turns rDNS off. Negative, NaN and
/// infinite values are rejected before `Duration::from_secs_f64`, which
/// panics on them.
pub fn parse_rdns_timeout(raw: Option<&str>) -> Result<Duration, String> {
    let secs: f64 = parse_number("RDNS_TIMEOUT", raw, 1.5)?;
    if !(0.0..=RDNS_TIMEOUT_MAX_SECS).contains(&secs) {
        return Err(format!(
            "RDNS_TIMEOUT: expected 0 to {RDNS_TIMEOUT_MAX_SECS} seconds, got {secs}"
        ));
    }
    Ok(Duration::from_secs_f64(secs))
}

/// `SIGNING_KEY`: a fixed key, or a generated one when unset or blank.
pub fn parse_signer(raw: Option<&str>) -> Result<Signer, String> {
    match raw {
        Some(seed) if !seed.trim().is_empty() => Signer::from_seed_b64(seed),
        _ => Signer::generate(),
    }
}

/// A variable's value at startup. One that is not Unicode stops startup instead
/// of silently counting as unset and changing a security-sensitive setting such
/// as `METRICS_TOKEN`.
fn parse_var(name: &str, raw: Result<String, env::VarError>) -> Result<Option<String>, String> {
    match raw {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid Unicode")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_geo_dir_is_the_default() {
        assert_eq!(geo_dir(None), "/app/geo");
        assert_eq!(geo_dir(Some("  ")), "/app/geo");
        assert_eq!(geo_dir(Some("./geo")), "./geo");
    }

    #[test]
    fn signing_key_is_fixed_generated_or_rejected() {
        let fixed = parse_signer(Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")).unwrap();
        assert!(!fixed.ephemeral);
        assert_eq!(fixed.key_id, "56475aa7");

        for unset in [None, Some(""), Some("   ")] {
            assert!(parse_signer(unset).unwrap().ephemeral);
        }

        assert!(parse_signer(Some("not base64!")).is_err());
    }

    #[test]
    fn a_variable_that_is_not_unicode_is_an_error() {
        let parse = |raw| parse_var("METRICS_TOKEN", raw);
        assert_eq!(parse(Ok("t".to_string())), Ok(Some("t".to_string())));
        assert_eq!(parse(Err(env::VarError::NotPresent)), Ok(None));
        let err = parse(Err(env::VarError::NotUnicode("secret".into()))).unwrap_err();
        assert_eq!(err, "METRICS_TOKEN is not valid Unicode");
    }

    #[test]
    fn no_setting_that_is_not_unicode_passes_as_unset() {
        for name in [
            "TRUST_PROXY",
            "TRUST_CF",
            "TRUSTED_PROXIES",
            "EDGE_HEADERS",
            "PORT",
            "BIND_ADDR",
            "MAX_CONNECTIONS",
            "MONITOR_PORT",
            "GEO_DIR",
            "RDNS_TIMEOUT",
            "RATE_LIMIT_PER_MINUTE",
            "METRICS_TOKEN",
            "SIGNING_KEY",
        ] {
            let err = Config::from_lookup(|var| {
                if var == name {
                    Err(env::VarError::NotUnicode("secret".into()))
                } else {
                    Err(env::VarError::NotPresent)
                }
            })
            .err();
            assert_eq!(
                err.as_deref(),
                Some(format!("{name} is not valid Unicode").as_str())
            );
        }
    }

    #[test]
    fn unset_settings_take_their_defaults() {
        let cfg = Config::from_lookup(|_| Err(env::VarError::NotPresent)).unwrap();
        assert_eq!(cfg.port, 8000);
        assert_eq!(cfg.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(cfg.monitor_port, None);
        assert!(!cfg.trust_proxy && !cfg.trust_cf);
        assert!(cfg.trusted_proxies.is_empty());
        assert!(cfg.metrics_token.is_none());
        assert!(cfg.signer.ephemeral);
    }

    #[test]
    fn rdns_timeout_parsing_is_panic_free() {
        let default = Ok(Duration::from_secs_f64(1.5));
        assert_eq!(parse_rdns_timeout(None), default);
        assert_eq!(parse_rdns_timeout(Some("")), default);
        assert_eq!(
            parse_rdns_timeout(Some("2.5")),
            Ok(Duration::from_secs_f64(2.5))
        );
        assert_eq!(parse_rdns_timeout(Some("0")), Ok(Duration::ZERO));
        assert_eq!(parse_rdns_timeout(Some("10")), Ok(Duration::from_secs(10)));
        for bad in ["-1", "nan", "inf", "1e9", "10.5", "1,5", "1.5s"] {
            assert!(parse_rdns_timeout(Some(bad)).is_err(), "{bad}");
        }
        // The longest lookup still ends well inside the request timeout.
        assert!(Duration::from_secs_f64(RDNS_TIMEOUT_MAX_SECS) <= crate::app::REQUEST_TIMEOUT / 2);
    }

    #[test]
    fn bad_numbers_stop_startup_instead_of_becoming_defaults() {
        let with = |name: &'static str, value: &'static str| {
            Config::from_lookup(move |var| {
                if var == name {
                    Ok(value.to_string())
                } else {
                    Err(env::VarError::NotPresent)
                }
            })
        };
        for (name, value) in [
            ("PORT", "80a"),
            ("PORT", "0"),
            ("PORT", "65536"),
            ("MAX_CONNECTIONS", "0"),
            ("MAX_CONNECTIONS", "4097"),
            ("MONITOR_PORT", "8000"),
            ("MONITOR_PORT", "65536"),
            ("RATE_LIMIT_PER_MINUTE", "100/min"),
            ("RATE_LIMIT_PER_MINUTE", "-1"),
            ("RDNS_TIMEOUT", "abc"),
            ("TRUST_CF", "ture"),
        ] {
            let err = with(name, value).err().unwrap_or_default();
            assert!(err.starts_with(name), "{name}={value}: {err:?}");
        }
        assert_eq!(with("PORT", " 8080 ").unwrap().port, 8080);
        assert_eq!(
            with("RATE_LIMIT_PER_MINUTE", "0").unwrap().rate_per_minute,
            0
        );
        assert_eq!(with("PORT", "").unwrap().port, 8000);
        assert_eq!(with("MAX_CONNECTIONS", "512").unwrap().max_connections, 512);
        assert_eq!(
            with("MONITOR_PORT", "8001").unwrap().monitor_port,
            Some(8001)
        );
        assert_eq!(with("MONITOR_PORT", "0").unwrap().monitor_port, None);
        assert_eq!(parse_monitor_port(Some("auto"), 8000), Ok(Some(8001)));
        assert_eq!(parse_monitor_port(Some("auto"), 8001), Ok(Some(8002)));
    }

    #[test]
    fn trust_cf_needs_trust_proxy_and_an_allowlist() {
        let cfg = Config::from_lookup(|var| match var {
            "TRUST_CF" => Ok("1".to_string()),
            _ => Err(env::VarError::NotPresent),
        })
        .unwrap();
        assert!(!cfg.trust_proxy && !cfg.trust_cf);
        let cfg = Config::from_lookup(|var| match var {
            "TRUST_CF" | "TRUST_PROXY" => Ok("1".to_string()),
            "TRUSTED_PROXIES" => Ok("127.0.0.1, ::1/128".to_string()),
            _ => Err(env::VarError::NotPresent),
        })
        .unwrap();
        assert!(cfg.trust_proxy && cfg.trust_cf);
        assert_eq!(cfg.trusted_proxies.len(), 2);
    }

    #[test]
    fn trusted_proxy_networks_match_ipv4_and_ipv6() {
        let networks = parse_trusted_proxies(Some(
            " 192.0.2.128/25, 127.0.0.1, 2001:db8::/32, ::1/128,, ",
        ))
        .unwrap();
        let contains = |index: usize, addr: &str| networks[index].contains(addr.parse().unwrap());
        assert!(contains(0, "192.0.2.128"));
        assert!(contains(0, "192.0.2.255"));
        assert!(!contains(0, "192.0.2.127"));
        assert!(contains(1, "127.0.0.1"));
        assert!(!contains(1, "127.0.0.2"));
        assert!(contains(2, "2001:db8:ffff::1"));
        assert!(!contains(2, "2001:db9::1"));
        assert!(!contains(2, "::1"));
        assert!(contains(3, "::1"));
        assert!(!contains(3, "127.0.0.1"));

        let v4: IpNetwork = "192.0.2.0/24".parse().unwrap();
        assert!(v4.contains("::ffff:192.0.2.7".parse().unwrap()));
        let mapped: IpNetwork = "::ffff:192.0.2.7".parse().unwrap();
        assert!(mapped.contains("192.0.2.7".parse().unwrap()));
    }

    #[test]
    fn trusted_proxy_networks_reject_invalid_or_unrestricted_entries() {
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "192.0.2.1/33",
            "2001:db8::1/129",
            "192.0.2.1/",
            "192.0.2.1/24/1",
            "localhost",
            "[::1]",
        ] {
            let err = parse_trusted_proxies(Some(bad)).unwrap_err();
            assert!(err.starts_with("TRUSTED_PROXIES"), "{bad}: {err}");
        }
        for empty in [None, Some(""), Some(" , ,")] {
            let err = Config::from_lookup(|var| match var {
                "TRUST_PROXY" => Ok("1".to_string()),
                "TRUSTED_PROXIES" => empty.map(str::to_string).ok_or(env::VarError::NotPresent),
                _ => Err(env::VarError::NotPresent),
            })
            .err()
            .unwrap();
            assert!(err.contains("requires TRUSTED_PROXIES"), "{empty:?}: {err}");
        }
        let err = Config::from_lookup(|var| match var {
            "TRUSTED_PROXIES" => Ok("not-an-ip".to_string()),
            _ => Err(env::VarError::NotPresent),
        })
        .err()
        .unwrap();
        assert!(err.starts_with("TRUSTED_PROXIES"));
    }

    #[test]
    fn flags_accept_common_spellings_and_reject_typos() {
        for on in ["1", "true", "TRUE", "yes", "On", " 1 "] {
            assert_eq!(parse_flag("X", Some(on)), Ok(true), "{on}");
        }
        for off in ["0", "false", "No", "off", ""] {
            assert_eq!(parse_flag("X", Some(off)), Ok(false), "{off}");
        }
        assert_eq!(parse_flag("X", None), Ok(false));
        assert!(parse_flag("X", Some("ture")).is_err());
        assert!(parse_flag("X", Some("2")).is_err());
    }

    #[test]
    fn bind_addr_parsing() {
        assert_eq!(parse_bind(None), Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert_eq!(
            parse_bind(Some("  ")),
            Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(
            parse_bind(Some("::")),
            Ok(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );
        assert_eq!(
            parse_bind(Some("[::]")),
            Ok(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );
        assert_eq!(
            parse_bind(Some("127.0.0.1")),
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(parse_bind(Some("localhost")).is_err());
    }

    #[test]
    fn edge_headers_are_normalized_and_validated() {
        assert_eq!(parse_edge_headers(None), Ok(vec![]));
        assert_eq!(
            parse_edge_headers(Some(" X-Real-IP, via,,x-real-ip ")),
            Ok(vec!["x-real-ip".to_string(), "via".to_string()])
        );
        assert!(parse_edge_headers(Some("X-Forwarded-For")).is_err());
        assert!(parse_edge_headers(Some("bad header")).is_err());
    }
}
