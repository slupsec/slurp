//! "Open browser": launch Chrome, Chromium or Edge with its own profile, proxied through Slurp and
//! trusting only the Slurp CA, so HTTPS is captured without touching the system trust store.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// SHA-256 of the CA's SubjectPublicKeyInfo, base64: the form Chromium's
/// `--ignore-certificate-errors-spki-list` expects. The proxy sends the CA in every chain.
pub(crate) fn spki_hash(pem: &[u8]) -> Option<String> {
    use base64::Engine;
    let der = rustls_pemfile::certs(&mut std::io::Cursor::new(pem)).next()?.ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let digest = ring::digest::digest(&ring::digest::SHA256, cert.tbs_certificate.subject_pki.raw);
    Some(base64::engine::general_purpose::STANDARD.encode(digest.as_ref()))
}

/// The address the browser should use: a wildcard listener is reached over loopback.
pub(crate) fn reachable(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), address.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(Ipv6Addr::LOCALHOST.into(), address.port()),
        _ => address,
    }
}

pub(crate) fn start_page(url: Option<&str>) -> Result<String, String> {
    let Some(url) = url.map(str::trim).filter(|url| !url.is_empty()) else {
        return Ok("about:blank".into());
    };
    let parsed = reqwest::Url::parse(url).map_err(|_| "Enter a full http:// or https:// URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("Only http:// and https:// URLs can be opened".into());
    }
    Ok(parsed.to_string())
}

/// Command-line arguments for the proxied browser. The URL always comes last, after `--`,
/// so a page address can never be read as a browser switch.
pub(crate) fn arguments(proxy: SocketAddr, spki: &str, profile: &Path, url: &str) -> Vec<String> {
    vec![
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server=http://{proxy}"),
        // Chromium skips the proxy for localhost by default; capture it too.
        "--proxy-bypass-list=<-loopback>".into(),
        format!("--ignore-certificate-errors-spki-list={spki}"),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        // Keep the browser's own background traffic out of the history.
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        "--disable-quic".into(),
        // Background features that would otherwise fill HTTP History on their own: model
        // downloads, the Google New Tab page, translation, media casting and pings.
        format!("--disable-features={}", DISABLED_FEATURES.join(",")),
        "--no-pings".into(),
        "--disable-domain-reliability".into(),
        "--disable-client-side-phishing-detection".into(),
        "--disable-breakpad".into(),
        "--disable-default-apps".into(),
        "--disable-search-engine-choice-screen".into(),
        "--metrics-recording-only".into(),
        // Lets Slurp (and AI clients through MCP) drive this browser over CDP. Loopback only,
        // on a random port, and only for this dedicated profile.
        "--remote-debugging-address=127.0.0.1".into(),
        "--remote-debugging-port=0".into(),
        "--".into(),
        url.into(),
    ]
}

const DISABLED_FEATURES: &[&str] = &[
    "OptimizationHints",
    "OptimizationHintsFetching",
    "OptimizationGuideModelDownloading",
    "OptimizationTargetPrediction",
    "OptimizationGuideOnDeviceModel",
    "NtpOneGoogleBar",
    "NtpLogo",
    "NtpRealbox",
    "NtpMiddleSlotPromo",
    "NtpModules",
    "NtpShortcuts",
    "MediaRouter",
    "DialMediaRouteProvider",
    "Translate",
    "AutofillServerCommunication",
    "NetworkTimeServiceQuerying",
    "InterestFeedContentSuggestions",
    "ChromeLabs",
    "LensOverlay",
];

/// Profile settings that stop omnibox suggestions, Chrome sign-in and translation offers.
/// Merged into the profile before each launch, so the user's other settings are kept.
pub(crate) fn quiet_preferences(profile: &Path) -> Result<(), String> {
    let directory = profile.join("Default");
    std::fs::create_dir_all(&directory).map_err(|error| format!("Cannot prepare the browser profile: {error}"))?;
    let path = directory.join("Preferences");
    let mut prefs: serde_json::Value = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    for (section, key, value) in [
        ("search", "suggest_enabled", serde_json::json!(false)),
        ("signin", "allowed", serde_json::json!(false)),
        ("translate", "enabled", serde_json::json!(false)),
        ("browser", "has_seen_welcome_page", serde_json::json!(true)),
    ] {
        let entry = &mut prefs[section];
        if !entry.is_object() {
            *entry = serde_json::json!({});
        }
        entry[key] = value;
    }
    std::fs::write(&path, serde_json::to_vec(&prefs).unwrap_or_default()).map_err(|error| format!("Cannot prepare the browser profile: {error}"))
}

pub(crate) fn profile_directory() -> Result<PathBuf, String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).ok_or("Home directory not set")?;
    let path = PathBuf::from(home).join(".slurp").join("browser-profile");
    std::fs::create_dir_all(&path).map_err(|error| format!("Cannot create the browser profile: {error}"))?;
    Ok(path)
}

pub(crate) fn browser_name(path: &Path) -> String {
    let text = path.to_string_lossy().to_ascii_lowercase();
    if text.contains("edge") { "Microsoft Edge" } else if text.contains("brave") { "Brave" } else if text.contains("chromium") { "Chromium" } else { "Google Chrome" }.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_preferences_keep_the_users_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("Default")).unwrap();
        std::fs::write(dir.path().join("Default/Preferences"), r#"{"search":{"other":1},"homepage":"https://example.com"}"#).unwrap();
        quiet_preferences(dir.path()).unwrap();
        let prefs: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.path().join("Default/Preferences")).unwrap()).unwrap();
        assert_eq!(prefs["search"], serde_json::json!({"other":1,"suggest_enabled":false}));
        assert_eq!(prefs["homepage"], "https://example.com");
        assert_eq!(prefs["signin"]["allowed"], false);
        let fresh = tempfile::tempdir().unwrap();
        quiet_preferences(fresh.path()).unwrap();
        assert!(fresh.path().join("Default/Preferences").exists());
    }

    #[test]
    fn hashes_the_ca_public_key_for_chromium() {
        let dir = std::env::temp_dir().join(format!("slurp-browser-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = proxy_core::CertificateAuthority::load_or_create(&dir).unwrap();
        let pem = ca.ca_cert_pem();
        let hash = spki_hash(pem.as_bytes()).unwrap();
        // 32-byte SHA-256 in standard base64.
        assert_eq!(hash.len(), 44);
        assert!(hash.ends_with('='));
        // Stable for the same CA, and different for another one.
        assert_eq!(spki_hash(pem.as_bytes()), Some(hash.clone()));
        let other = std::env::temp_dir().join(format!("slurp-browser-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&other).unwrap();
        let second = proxy_core::CertificateAuthority::load_or_create(&other).unwrap();
        assert_ne!(spki_hash(second.ca_cert_pem().as_bytes()), Some(hash));
        assert_eq!(spki_hash(b"not a certificate"), None);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(other);
    }

    #[test]
    fn only_http_urls_become_start_pages() {
        assert_eq!(start_page(None).unwrap(), "about:blank");
        assert_eq!(start_page(Some("  ")).unwrap(), "about:blank");
        assert_eq!(start_page(Some("https://example.com/a?b=1")).unwrap(), "https://example.com/a?b=1");
        for bad in ["file:///etc/passwd", "javascript:alert(1)", "chrome://settings", "--disable-web-security", "example.com", "http://"] {
            assert!(start_page(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn arguments_proxy_everything_and_keep_the_url_last() {
        let args = arguments("127.0.0.1:8888".parse().unwrap(), "SPKI=", Path::new("/tmp/profile"), "https://example.com/");
        assert!(args.contains(&"--proxy-server=http://127.0.0.1:8888".to_string()));
        assert!(args.contains(&"--proxy-bypass-list=<-loopback>".to_string()));
        assert!(args.contains(&"--ignore-certificate-errors-spki-list=SPKI=".to_string()));
        assert!(args.contains(&"--user-data-dir=/tmp/profile".to_string()));
        assert_eq!(&args[args.len() - 2..], ["--", "https://example.com/"]);
        assert!(!args.iter().any(|a| a == "--ignore-certificate-errors"), "never trust every certificate");
        assert!(args.iter().any(|a| a.starts_with("--disable-features=") && a.contains("OptimizationGuideModelDownloading") && a.contains("NtpOneGoogleBar")));
        assert!(args.contains(&"--remote-debugging-address=127.0.0.1".to_string()));
    }

    #[test]
    fn wildcard_listeners_are_reached_over_loopback() {
        assert_eq!(reachable("0.0.0.0:8888".parse().unwrap()).to_string(), "127.0.0.1:8888");
        assert_eq!(reachable("[::]:8888".parse().unwrap()).to_string(), "[::1]:8888");
        assert_eq!(reachable("192.168.1.5:8888".parse().unwrap()).to_string(), "192.168.1.5:8888");
    }
}
