use sha2::{Digest, Sha256};
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct SiteRuleDisplay {
    pub label: String,
    pub domain: String,
    pub title_hints: Vec<String>,
    pub enabled: bool,
}

/// Zero-plaintext domain matcher using salted SHA-256 label hashes so disk/service manifests
/// never expose raw website names.
#[derive(Clone, Debug)]
pub struct DomainRuleSet {
    pub salt: [u8; 32],
    pub hashes: HashSet<[u8; 32]>,
    pub title_suffixes_lower: Vec<String>,
}

/// Anchored end-of-title suffixes derived strictly at runtime from known preset domains.
/// Stored `title_hints` from config files and custom user domains are intentionally ignored
/// so substrings like `"open"` (from `open.spotify.com`) or `" / x"` can never kill unrelated tabs.
pub fn preset_title_suffixes(domain: &str) -> &'static [&'static str] {
    match domain.trim().trim_end_matches('.').trim_start_matches("www.").to_ascii_lowercase().as_str() {
        "instagram.com" | "threads.net" => &["instagram", "threads"],
        "snapchat.com" | "snap.com" => &["snapchat"],
        "web.whatsapp.com" | "whatsapp.com" => &["whatsapp"],
        "x.com" | "twitter.com" => &["twitter", "x"],
        "tiktok.com" => &["tiktok"],
        "facebook.com" | "messenger.com" => &["facebook", "messenger"],
        "reddit.com" => &["reddit"],
        "youtube.com" | "youtu.be" => &["youtube"],
        "discord.com" | "discordapp.com" => &["discord"],
        "web.telegram.org" | "telegram.org" => &["telegram"],
        _ => &[],
    }
}

pub const GENERIC_SUBDOMAIN_LABELS: &[&str] = &[
    "www", "web", "app", "apps", "m", "mobile", "my", "mail", "docs", "login", "signin",
    "account", "accounts", "auth", "chat", "music", "store", "shop", "open", "home",
    "live", "portal", "cloud", "media", "play", "watch", "feed", "studio", "drive",
    "api", "cdn", "news",
];

/// Derives a plain human label from a hostname without picking generic subdomains like `open`.
pub fn clean_site_display_label(domain: &str) -> String {
    let norm = normalize_host(domain).unwrap_or_else(|| domain.trim().to_ascii_lowercase());
    let labels: Vec<&str> = norm.split('.').filter(|s| !s.is_empty()).collect();
    let picked = labels
        .iter()
        .take(labels.len().saturating_sub(1).max(1))
        .find(|lbl| !GENERIC_SUBDOMAIN_LABELS.iter().any(|g| g.eq_ignore_ascii_case(lbl)))
        .copied()
        .unwrap_or(labels.first().copied().unwrap_or(&norm));
    let mut chs = picked.chars();
    match chs.next() {
        Some(f) => format!("{}{}", f.to_ascii_uppercase(), chs.as_str()),
        None => norm,
    }
}

fn strip_browser_chrome_suffix(raw: &str) -> &str {
    const CHROME_SUFFIXES: &[&str] = &[
        " - google chrome",
        " – google chrome",
        " — google chrome",
        " - microsoft edge",
        " – microsoft edge",
        " — microsoft edge",
        " - brave",
        " – brave",
        " — brave",
        " - mozilla firefox",
        " – mozilla firefox",
        " — mozilla firefox",
        " - opera",
        " – opera",
        " — opera",
        " - vivaldi",
        " – vivaldi",
        " — vivaldi",
        " - chromium",
        " – chromium",
        " — chromium",
        " - arc",
        " – arc",
        " — arc",
        " - incognito",
        " - inprivate",
    ];
    let mut cur = raw.trim();
    loop {
        let low = cur.to_ascii_lowercase();
        let mut stripped = false;
        for suf in CHROME_SUFFIXES {
            if low.ends_with(suf) && cur.len() >= suf.len() {
                let keep = cur.len() - suf.len();
                if cur.is_char_boundary(keep) {
                    cur = cur[..keep].trim();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    cur
}

fn strip_unread_badge_prefix(raw: &str) -> &str {
    let s = raw.trim_start();
    if let Some(rest) = s.strip_prefix('(') {
        if let Some(end) = rest.find(')') {
            let inside = &rest[..end];
            if !inside.is_empty() && inside.bytes().all(|b| b.is_ascii_digit() || b == b'+') {
                return rest[end + 1..].trim_start();
            }
        }
    }
    s
}

impl DomainRuleSet {
    pub fn from_rules(salt: [u8; 32], rules: &[SiteRuleDisplay]) -> Self {
        let mut hashes = HashSet::new();
        let mut suffixes = Vec::new();
        for host in expand_site_hosts(rules) {
            hashes.insert(hash_host(&salt, &host));
        }
        for r in rules {
            if !r.enabled {
                continue;
            }
            if let Some(norm) = normalize_host(&r.domain) {
                hashes.insert(hash_host(&salt, &norm));
                for &suf in preset_title_suffixes(&norm) {
                    if !suffixes.iter().any(|x: &String| x == suf) {
                        suffixes.push(suf.to_string());
                    }
                }
            }
        }
        Self {
            salt,
            hashes,
            title_suffixes_lower: suffixes,
        }
    }

    /// Checks normalized host and every parent domain label (e.g. `m.instagram.com` -> `instagram.com`).
    pub fn matches_host(&self, raw_host: &str) -> bool {
        let Some(mut cur) = normalize_host(raw_host) else {
            return false;
        };
        loop {
            if self.hashes.contains(&hash_host(&self.salt, &cur)) {
                return true;
            }
            let Some(dot) = cur.find('.') else {
                break;
            };
            cur = cur[dot + 1..].to_string();
            if cur.is_empty() {
                break;
            }
        }
        false
    }

    /// Matches strictly by parsed host — never substring-matches URLs or paths.
    pub fn matches_url_only(&self, url_or_text: &str) -> bool {
        let trimmed = url_or_text.trim();
        if trimmed.is_empty() {
            return false;
        }
        extract_host_from_input(trimmed)
            .is_some_and(|host| self.matches_host(&host))
    }

    /// Matches browser window/tab titles strictly against anchored preset end-of-title suffixes.
    pub fn matches_title_anchored(&self, raw_title: &str) -> bool {
        let trimmed = strip_browser_chrome_suffix(raw_title);
        let core = strip_unread_badge_prefix(trimmed).trim().to_ascii_lowercase();
        if core.is_empty() {
            return false;
        }
        const SEPS: [&str; 6] = [" - ", " – ", " — ", " | ", " / ", " · "];
        const X_PREFIXES: [&str; 8] = [
            "home / x",
            "explore / x",
            "notifications / x",
            "messages / x",
            "bookmarks / x",
            "profile / x",
            "search / x",
            "settings / x",
        ];
        for suf in &self.title_suffixes_lower {
            if core == *suf {
                return true;
            }
            if suf == "x" {
                if X_PREFIXES.iter().any(|p| core == *p) || core.ends_with(") / x") {
                    return true;
                }
                continue;
            }
            for sep in SEPS {
                if let Some(prefix) = core.strip_suffix(suf.as_str()) {
                    if prefix.ends_with(sep) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn matches_url_or_title(&self, url_or_text: &str) -> bool {
        let trimmed = url_or_text.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(host) = extract_host_from_input(trimmed) {
            return self.matches_host(&host);
        }
        self.matches_title_anchored(trimmed)
    }

    /// Exports only salted SHA-256 digests (`0` plaintext domain strings on disk).
    pub fn export_zero_plaintext_manifest(&self) -> String {
        let mut out = format!("SALT={}\n", to_hex(&self.salt));
        let mut sorted: Vec<[u8; 32]> = self.hashes.iter().copied().collect();
        sorted.sort_unstable();
        for h in sorted {
            out.push_str("SHA256=");
            out.push_str(&to_hex(&h));
            out.push('\n');
        }
        out
    }
}

pub fn normalize_host(input: &str) -> Option<String> {
    let mut s = input.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(pos) = s.find("://") {
        s = &s[pos + 3..];
    }
    if let Some(slash) = s.find(['/', '\\', '?', '#']) {
        s = &s[..slash];
    }
    if let Some(at) = s.rfind('@') {
        s = &s[at + 1..];
    }
    s = s.trim();
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            s = &s[1..end];
        }
    } else if let Some(colon) = s.rfind(':') {
        if s[colon + 1..].chars().all(|c| c.is_ascii_digit()) {
            s = &s[..colon];
        }
    }
    let mut host = s.trim().trim_end_matches('.').to_ascii_lowercase();
    while let Some(rest) = host.strip_prefix("www.") {
        host = rest.to_string();
    }
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host)
}

fn extract_host_from_input(text: &str) -> Option<String> {
    let first = text.split_whitespace().next()?;
    if first.contains("://") || first.contains('.') || first.eq_ignore_ascii_case("localhost") {
        normalize_host(first)
    } else {
        None
    }
}

pub fn extract_host_from_proxy_target(target: &str) -> Option<String> {
    let mut s = target.trim();
    if let Some(pos) = s.find("://") {
        s = &s[pos + 3..];
    }
    if let Some(slash) = s.find(['/', '\\', '?', '#']) {
        s = &s[..slash];
    }
    if let Some(at) = s.rfind('@') {
        s = &s[at + 1..];
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn hash_host(salt: &[u8; 32], normalized_host: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"FLOCK-DOMAIN-V1");
    h.update(salt);
    h.update(normalized_host.as_bytes());
    h.finalize().into()
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn expand_site_hosts(rules: &[SiteRuleDisplay]) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    let mut push_uniq = |h: &str| {
        let Some(norm) = normalize_host(h) else { return };
        if !domains.iter().any(|x| x == &norm) {
            domains.push(norm);
        }
    };
    let common_prefixes = [
        "", "www.", "m.", "mobile.", "web.", "app.", "api.", "accounts.", "login.", "auth.",
        "static.", "cdn.", "media.", "graph.",
    ];

    for s in rules.iter().filter(|x| x.enabled) {
        let Some(norm) = normalize_host(&s.domain) else {
            continue;
        };
        for pfx in common_prefixes {
            if pfx.is_empty() {
                push_uniq(&norm);
            } else if !norm.starts_with(pfx) {
                push_uniq(&format!("{pfx}{norm}"));
            }
        }
        let companions: &[&str] = match norm.as_str() {
            "instagram.com" | "www.instagram.com" => &[
                "i.instagram.com",
                "help.instagram.com",
                "about.instagram.com",
                "l.instagram.com",
                "cdninstagram.com",
                "static.cdninstagram.com",
                "scontent.cdninstagram.com",
                "edge-chat.instagram.com",
                "threads.net",
                "www.threads.net",
                "threads.com",
                "www.threads.com",
                "ig.me",
            ],
            "snapchat.com" | "www.snapchat.com" | "web.snapchat.com" => &[
                "snapchat.com",
                "www.snapchat.com",
                "web.snapchat.com",
                "accounts.snapchat.com",
                "app.snapchat.com",
                "chat.snapchat.com",
                "story.snapchat.com",
                "map.snapchat.com",
                "feelinsonice.com",
                "snap.com",
                "www.snap.com",
                "sc-cdn.net",
                "cf-st.sc-cdn.net",
                "bolt-gcdn.sc-cdn.net",
                "bitmoji.com",
                "www.bitmoji.com",
            ],
            "web.whatsapp.com" | "whatsapp.com" => &[
                "whatsapp.com",
                "www.whatsapp.com",
                "web.whatsapp.com",
                "whatsapp.net",
                "v.whatsapp.net",
                "mmg.whatsapp.net",
                "pps.whatsapp.net",
                "static.whatsapp.net",
                "media.fna.whatsapp.net",
                "wa.me",
            ],
            "x.com" | "twitter.com" => &[
                "x.com",
                "www.x.com",
                "mobile.x.com",
                "api.x.com",
                "twitter.com",
                "www.twitter.com",
                "mobile.twitter.com",
                "api.twitter.com",
                "t.co",
                "twimg.com",
                "abs.twimg.com",
                "pbs.twimg.com",
                "video.twimg.com",
            ],
            "tiktok.com" => &[
                "tiktok.com",
                "www.tiktok.com",
                "m.tiktok.com",
                "vm.tiktok.com",
                "vt.tiktok.com",
                "tiktokv.com",
                "tiktokcdn.com",
            ],
            "facebook.com" | "messenger.com" => &[
                "facebook.com",
                "www.facebook.com",
                "m.facebook.com",
                "mbasic.facebook.com",
                "web.facebook.com",
                "l.facebook.com",
                "messenger.com",
                "www.messenger.com",
                "fb.com",
                "fbcdn.net",
                "connect.facebook.net",
            ],
            "reddit.com" => &[
                "reddit.com",
                "www.reddit.com",
                "old.reddit.com",
                "new.reddit.com",
                "sh.reddit.com",
                "m.reddit.com",
                "out.reddit.com",
                "redd.it",
                "i.redd.it",
                "v.redd.it",
                "redditmedia.com",
            ],
            "youtube.com" => &[
                "youtube.com",
                "www.youtube.com",
                "m.youtube.com",
                "music.youtube.com",
                "youtu.be",
                "youtube-nocookie.com",
                "youtubei.googleapis.com",
            ],
            "discord.com" | "discordapp.com" => &[
                "discord.com",
                "www.discord.com",
                "ptb.discord.com",
                "canary.discord.com",
                "discordapp.com",
                "cdn.discordapp.com",
                "media.discordapp.net",
                "gateway.discord.gg",
                "discord.gg",
            ],
            "telegram.org" | "web.telegram.org" => &[
                "telegram.org",
                "web.telegram.org",
                "desktop.telegram.org",
                "t.me",
                "telegram.me",
            ],
            _ => &[],
        };
        for c in companions {
            push_uniq(c);
        }
    }
    domains
}

/// Validates that a hostname strictly conforms to RFC-1123 ASCII multi-label syntax
/// (excluding bare hostnames, IP literals, and reserved names such as `localhost`).
pub fn is_valid_hosts_sinkhole_domain(raw: &str) -> bool {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s == "localhost"
        || s.ends_with(".localhost")
        || s.ends_with(".local")
        || s.ends_with(".arpa")
        || s == "windowsupdate.com"
        || s.ends_with(".windowsupdate.com")
        || s == "update.microsoft.com"
        || s.ends_with(".update.microsoft.com")
        || s == "remotedesktop.google.com"
        || s.ends_with(".remotedesktop.google.com")
        || s == "msftconnecttest.com"
        || s.ends_with(".msftconnecttest.com")
        || s == "msftncsi.com"
        || s.ends_with(".msftncsi.com")
    {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for lbl in &labels {
        if lbl.is_empty() || lbl.len() > 63 {
            return false;
        }
        let bytes = lbl.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Returns literal domain strings (preserving `www.` and explicit subdomains/CDNs) for
/// OS `hosts` sinkhole entries, since Windows `hosts` does not perform wildcard or `www.` folding.
pub fn expand_hosts_sinkhole_domains(rules: &[SiteRuleDisplay]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add_raw = |raw: &str| {
        let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if is_valid_hosts_sinkhole_domain(&s) && !out.iter().any(|x| x == &s) {
            out.push(s);
        }
    };
    for h in expand_site_hosts(rules) {
        add_raw(&h);
        if h.matches('.').count() == 1 {
            add_raw(&format!("www.{h}"));
        }
    }
    out
}

pub fn sample_preset_sites() -> Vec<SiteRuleDisplay> {
    vec![
        SiteRuleDisplay {
            label: "Instagram".into(),
            domain: "instagram.com".into(),
            title_hints: vec![],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "Snapchat".into(),
            domain: "snapchat.com".into(),
            title_hints: vec![],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "WhatsApp Web".into(),
            domain: "web.whatsapp.com".into(),
            title_hints: vec![],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "X / Twitter".into(),
            domain: "x.com".into(),
            title_hints: vec![],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "TikTok".into(),
            domain: "tiktok.com".into(),
            title_hints: vec![],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Facebook / Messenger".into(),
            domain: "facebook.com".into(),
            title_hints: vec![],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Reddit".into(),
            domain: "reddit.com".into(),
            title_hints: vec![],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "YouTube".into(),
            domain: "youtube.com".into(),
            title_hints: vec![],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Discord Web".into(),
            domain: "discord.com".into(),
            title_hints: vec![],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Telegram Web".into(),
            domain: "web.telegram.org".into(),
            title_hints: vec![],
            enabled: false,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_parsing_treats_backslash_as_delimiter() {
        assert_eq!(
            normalize_host(r"https://evil.example\@instagram.com/feed"),
            Some("evil.example".into())
        );
        assert_eq!(
            normalize_host(r"https://instagram.com\@evil.example/"),
            Some("instagram.com".into())
        );
        assert_eq!(
            normalize_host("https://instagram.com/@user"),
            Some("instagram.com".into())
        );
        assert_eq!(
            extract_host_from_proxy_target(r"http://instagram.com\@good.example/"),
            Some("instagram.com".into())
        );
    }

    #[test]
    fn hosts_sinkhole_domain_validation_rejects_reserved_and_invalid() {
        assert!(is_valid_hosts_sinkhole_domain("instagram.com"));
        assert!(is_valid_hosts_sinkhole_domain("sub-1.example.co.uk"));
        assert!(!is_valid_hosts_sinkhole_domain("localhost"));
        assert!(!is_valid_hosts_sinkhole_domain("foo.localhost"));
        assert!(!is_valid_hosts_sinkhole_domain("windowsupdate.com"));
        assert!(!is_valid_hosts_sinkhole_domain("ctldl.windowsupdate.com"));
        assert!(!is_valid_hosts_sinkhole_domain("127.0.0.1"));
        assert!(!is_valid_hosts_sinkhole_domain("bad_host.com"));
        assert!(!is_valid_hosts_sinkhole_domain("-bad.com"));
        assert!(!is_valid_hosts_sinkhole_domain("bad..com"));
        assert!(!is_valid_hosts_sinkhole_domain("singlelabel"));

        let rules = vec![
            SiteRuleDisplay {
                label: "bad1".into(),
                domain: "localhost".into(),
                title_hints: vec![],
                enabled: true,
            },
            SiteRuleDisplay {
                label: "bad2".into(),
                domain: "windowsupdate.com".into(),
                title_hints: vec![],
                enabled: true,
            },
            SiteRuleDisplay {
                label: "bad3".into(),
                domain: "evil host.com".into(),
                title_hints: vec![],
                enabled: true,
            },
            SiteRuleDisplay {
                label: "ok".into(),
                domain: "example.com".into(),
                title_hints: vec![],
                enabled: true,
            },
        ];
        let expanded = expand_hosts_sinkhole_domains(&rules);
        assert!(!expanded.iter().any(|d| d.contains("localhost")));
        assert!(!expanded.iter().any(|d| d.contains("windowsupdate")));
        assert!(expanded.iter().any(|d| d == "example.com"));
    }

    #[test]
    fn runtime_hints_prevent_open_substring_and_url_false_positives() {
        let rules = vec![
            SiteRuleDisplay {
                label: "Open".into(),
                domain: "open.spotify.com".into(),
                title_hints: vec!["open".into()],
                enabled: true,
            },
            SiteRuleDisplay {
                label: "X / Twitter".into(),
                domain: "x.com".into(),
                title_hints: vec![" / x".into()],
                enabled: true,
            },
            SiteRuleDisplay {
                label: "Facebook".into(),
                domain: "facebook.com".into(),
                title_hints: vec!["facebook".into()],
                enabled: true,
            },
        ];
        let set = DomainRuleSet::from_rules([7u8; 32], &rules);
        // Host matching still blocks open.spotify.com & x.com URLs
        assert!(set.matches_url_only("https://open.spotify.com/track/123"));
        assert!(set.matches_url_only("https://x.com/home"));
        // Unrelated URLs and titles must NOT match
        assert!(!set.matches_url_only("https://openai.com/research"));
        assert!(!set.matches_url_or_title("https://openai.com/research"));
        assert!(!set.matches_title_anchored("Open source - Google Chrome"));
        assert!(!set.matches_title_anchored("OpenAI - Google Chrome"));
        assert!(!set.matches_title_anchored("How to delete facebook - Google Chrome"));
        assert!(!set.matches_title_anchored("Algebra A / X - Google Chrome"));
        // Real anchored preset titles DO match
        assert!(set.matches_title_anchored("(3) Facebook - Google Chrome"));
        assert!(set.matches_title_anchored("Notifications - Facebook - Microsoft Edge"));
        assert!(set.matches_title_anchored("Home / X - Google Chrome"));
        assert!(set.matches_title_anchored("Jane (@jane) / X - Brave"));
        assert!(set.matches_title_anchored("X"));
        // Custom domain gets NO title killing (network blocking handles it)
        assert!(!set.matches_title_anchored("Spotify - Google Chrome"));
        // Protected remote-desktop / connectivity hosts must never be sinkholed
        assert!(!is_valid_hosts_sinkhole_domain("remotedesktop.google.com"));
        assert!(!is_valid_hosts_sinkhole_domain("msftconnecttest.com"));
        assert!(!is_valid_hosts_sinkhole_domain("www.msftncsi.com"));
    }
}
