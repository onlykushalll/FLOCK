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
    pub title_hints_lower: Vec<String>,
}

impl DomainRuleSet {
    pub fn from_rules(salt: [u8; 32], rules: &[SiteRuleDisplay]) -> Self {
        let mut hashes = HashSet::new();
        let mut hints = Vec::new();
        for host in expand_site_hosts(rules) {
            hashes.insert(hash_host(&salt, &host));
        }
        for r in rules {
            if !r.enabled {
                continue;
            }
            if let Some(norm) = normalize_host(&r.domain) {
                hashes.insert(hash_host(&salt, &norm));
            }
            for h in &r.title_hints {
                let lc = h.trim().to_ascii_lowercase();
                if !lc.is_empty() && !hints.contains(&lc) {
                    hints.push(lc);
                }
            }
        }
        Self {
            salt,
            hashes,
            title_hints_lower: hints,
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

    pub fn matches_url_or_title(&self, url_or_text: &str) -> bool {
        let trimmed = url_or_text.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(host) = extract_host_from_input(trimmed) {
            if self.matches_host(&host) {
                return true;
            }
        }
        let lc = trimmed.to_ascii_lowercase();
        self.title_hints_lower.iter().any(|h| lc.contains(h.as_str()))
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
            title_hints: vec!["instagram".into(), "threads.net".into()],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "Snapchat".into(),
            domain: "snapchat.com".into(),
            title_hints: vec!["snapchat".into(), "snap.com".into()],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "WhatsApp Web".into(),
            domain: "web.whatsapp.com".into(),
            title_hints: vec!["whatsapp".into()],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "X / Twitter".into(),
            domain: "x.com".into(),
            title_hints: vec![" / x".into(), "twitter.com".into()],
            enabled: true,
        },
        SiteRuleDisplay {
            label: "TikTok".into(),
            domain: "tiktok.com".into(),
            title_hints: vec!["tiktok".into()],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Facebook / Messenger".into(),
            domain: "facebook.com".into(),
            title_hints: vec!["facebook".into(), "messenger".into()],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Reddit".into(),
            domain: "reddit.com".into(),
            title_hints: vec!["reddit".into()],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "YouTube".into(),
            domain: "youtube.com".into(),
            title_hints: vec!["youtube".into(), "youtu.be".into()],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Discord Web".into(),
            domain: "discord.com".into(),
            title_hints: vec!["discord".into()],
            enabled: false,
        },
        SiteRuleDisplay {
            label: "Telegram Web".into(),
            domain: "web.telegram.org".into(),
            title_hints: vec!["telegram".into()],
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
}
