use crate::shield::app_guard::{wide, wide_path, AppRuleDisplay};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmSubLayerAdd0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_MATCH_EQUAL, FWP_SID, FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
};
use windows_sys::Win32::Security::SID;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

#[link(name = "userenv")]
extern "system" {
    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: *const u16,
        ppsid_app_container_sid: *mut *mut SID,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn FreeSid(p_sid: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

const FLOCK_WFP_SUBLAYER_GUID: GUID = GUID::from_u128(0x88b4a4b2_4f65_4a12_9e22_71c92a55f101);
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// Well-known public DoH resolvers blocked strictly on port 443 (preserving port 53 UDP DNS).
pub const PUBLIC_DOH_RESOLVER_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "9.9.9.10",
    "149.112.112.10",
    "9.9.9.11",
    "149.112.112.11",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "94.140.14.140",
    "94.140.14.141",
    "76.76.2.0",
    "76.76.10.0",
    "76.76.2.1",
    "76.76.2.2",
    "185.228.168.9",
    "185.228.168.10",
    "185.228.168.168",
    "45.90.28.0",
    "45.90.30.0",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2606:4700:4700::1112",
    "2606:4700:4700::1113",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
    "2620:fe::10",
    "2620:fe::11",
    "2620:119:35::35",
    "2620:119:53::53",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2606:1a40::",
    "2606:1a40:1::",
];

pub fn ipv4_to_wfp_host_u32(ip: Ipv4Addr) -> u32 {
    u32::from(ip)
}

pub fn discover_browser_binaries_for_wfp(extra_paths: &[PathBuf]) -> Vec<PathBuf> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let pf86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    let local = std::env::var("LOCALAPPDATA")
        .unwrap_or_else(|_| r"C:\Users\Default\AppData\Local".into());

    let candidates = [
        // Chrome stable / Beta / Dev / Canary
        format!(r"{pf}\Google\Chrome\Application\chrome.exe"),
        format!(r"{pf}\Google\Chrome\Application\chrome_proxy.exe"),
        format!(r"{pf86}\Google\Chrome\Application\chrome.exe"),
        format!(r"{pf86}\Google\Chrome\Application\chrome_proxy.exe"),
        format!(r"{local}\Google\Chrome\Application\chrome.exe"),
        format!(r"{local}\Google\Chrome\Application\chrome_proxy.exe"),
        format!(r"{pf}\Google\Chrome Beta\Application\chrome.exe"),
        format!(r"{pf}\Google\Chrome Dev\Application\chrome.exe"),
        format!(r"{local}\Google\Chrome SxS\Application\chrome.exe"),
        // Edge stable / Beta / Dev / Canary
        format!(r"{pf86}\Microsoft\Edge\Application\msedge.exe"),
        format!(r"{pf86}\Microsoft\Edge\Application\msedge_proxy.exe"),
        format!(r"{pf}\Microsoft\Edge\Application\msedge.exe"),
        format!(r"{pf}\Microsoft\Edge\Application\msedge_proxy.exe"),
        format!(r"{local}\Microsoft\Edge\Application\msedge.exe"),
        format!(r"{local}\Microsoft\Edge\Application\msedge_proxy.exe"),
        format!(r"{pf86}\Microsoft\Edge Beta\Application\msedge.exe"),
        format!(r"{pf86}\Microsoft\Edge Dev\Application\msedge.exe"),
        format!(r"{local}\Microsoft\Edge SxS\Application\msedge.exe"),
        // Brave stable / Beta / Nightly
        format!(r"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        format!(r"{local}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        format!(r"{pf}\BraveSoftware\Brave-Browser-Beta\Application\brave.exe"),
        format!(r"{local}\BraveSoftware\Brave-Browser-Beta\Application\brave.exe"),
        format!(r"{pf}\BraveSoftware\Brave-Browser-Nightly\Application\brave.exe"),
        format!(r"{local}\BraveSoftware\Brave-Browser-Nightly\Application\brave.exe"),
        // Firefox & forks (LibreWolf, Floorp, Zen, Waterfox)
        format!(r"{pf}\Mozilla Firefox\firefox.exe"),
        format!(r"{pf86}\Mozilla Firefox\firefox.exe"),
        format!(r"{local}\Mozilla Firefox\firefox.exe"),
        format!(r"{pf}\LibreWolf\librewolf.exe"),
        format!(r"{local}\LibreWolf\librewolf.exe"),
        format!(r"{pf}\Ablaze Floorp\floorp.exe"),
        format!(r"{local}\Programs\Ablaze Floorp\floorp.exe"),
        format!(r"{pf}\Zen Browser\zen.exe"),
        format!(r"{local}\Programs\Zen Browser\zen.exe"),
        format!(r"{pf}\Waterfox\waterfox.exe"),
        format!(r"{local}\Waterfox\waterfox.exe"),
        // Vivaldi / Thorium / Arc / Opera / Opera GX (never msedgewebview2.exe)
        format!(r"{pf}\Vivaldi\Application\vivaldi.exe"),
        format!(r"{local}\Vivaldi\Application\vivaldi.exe"),
        format!(r"{pf}\Thorium\Application\thorium.exe"),
        format!(r"{local}\Thorium\Application\thorium.exe"),
        format!(r"{local}\Programs\Arc\Arc.exe"),
        format!(r"{pf}\Opera\opera.exe"),
        format!(r"{local}\Programs\Opera\opera.exe"),
        format!(r"{pf}\Opera GX\opera.exe"),
        format!(r"{local}\Programs\Opera GX\opera.exe"),
    ];

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                out.push(p);
            }
        }
    };
    for c in candidates {
        push_if_file(PathBuf::from(c));
    }
    for ep in extra_paths {
        push_if_file(ep.clone());
    }
    out
}

/// Crash-safe dynamic Windows Filtering Platform (BFE) session.
/// Uses `FWPM_SESSION_FLAG_DYNAMIC` so Windows automatically deletes every sublayer and filter
/// immediately if the locking process exits normally, is terminated, or crashes.
pub struct WfpDynamicSession {
    engine: HANDLE,
    pub filter_count: usize,
    pub warnings: Vec<String>,
}

// BFE session handles are process-wide RPC handles; access is serialized by caller Mutex.
unsafe impl Send for WfpDynamicSession {}

impl WfpDynamicSession {
    pub fn engage(
        browsers: &[PathBuf],
        blocked_apps: &[AppRuleDisplay],
    ) -> Result<Self, String> {
        let mut sess = Self::open_dynamic_only()?;
        sess.add_sublayer()?;

        // 1. System-wide HTTP/3 QUIC (UDP 443) + DNS-over-TLS (TCP/UDP 853) kernel ALE block
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            sess.add_proto_port_block(layer, IPPROTO_UDP, 443, "FlockWFP_BlockQUIC")?;
            sess.add_proto_port_block(layer, IPPROTO_TCP, 853, "FlockWFP_BlockDoT_TCP")?;
            sess.add_proto_port_block(layer, IPPROTO_UDP, 853, "FlockWFP_BlockDoT_UDP")?;
        }

        // 2. Block direct HTTPS/QUIC (port 443) to known public DoH servers while keeping DNS UDP/53 open
        for raw in PUBLIC_DOH_RESOLVER_IPS {
            if let Ok(ip) = raw.parse::<IpAddr>() {
                if let Err(e) = sess.add_ip_port_block(ip, 443, "FlockWFP_BlockPublicDoH443") {
                    sess.warnings.push(e);
                }
            }
        }

        // 3. Force browsers exclusively through LoopbackFilterProxy (permit 127.0.0.0/8 + ::1/128
        //    and private RFC1918 LAN at weight 15; block direct external 80/443 at weight 1).
        //    Skip any browser enabled in `blocked_apps` so weight 15/10 PERMIT rules cannot
        //    override `add_app_full_block`'s / `add_package_full_block`'s weight 3 BLOCK rule.
        let full_blocked_exes: HashSet<String> = blocked_apps
            .iter()
            .filter(|a| {
                if !a.enabled || !a.exe_path.contains('\\') {
                    return false;
                }
                let lc = a.exe_path.to_ascii_lowercase();
                Path::new(&a.exe_path).is_file()
                    && (!lc.contains(r"\windowsapps\") || a.uwp_pfn.is_some())
            })
            .map(|a| a.exe_path.to_ascii_lowercase())
            .collect();
        for browser in browsers {
            let key = browser.to_string_lossy().to_ascii_lowercase();
            if full_blocked_exes.contains(&key) {
                continue;
            }
            if let Err(e) = sess.add_browser_force_proxy(browser) {
                sess.warnings.push(e);
            }
        }

        // 4. Full kernel network block for enabled desktop EXEs and AppContainer/UWP PackageIDs
        for app in blocked_apps.iter().filter(|a| a.enabled) {
            if app.exe_path.contains('\\') {
                let p = Path::new(&app.exe_path);
                let lc = app.exe_path.to_ascii_lowercase();
                if p.is_file() && !lc.contains(r"\windowsapps\") {
                    if let Err(e) = sess.add_app_full_block(p) {
                        sess.warnings.push(e);
                    }
                }
            }
            if let Some(ref pfn) = app.uwp_pfn {
                if let Err(e) = sess.add_package_full_block(pfn) {
                    sess.warnings.push(e);
                }
            }
        }

        Ok(sess)
    }

    /// Opens an empty dynamic BFE session (safe for checking WFP engine availability with 0 rules).
    pub fn open_dynamic_only() -> Result<Self, String> {
        let name_w = wide("FlockShieldDynamicSession");
        let desc_w = wide("Crash-safe dynamic enforcement session for Flock Shield");
        let mut session: FWPM_SESSION0 = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: name_w.as_ptr() as *mut u16,
            description: desc_w.as_ptr() as *mut u16,
        };
        let mut engine: HANDLE = ptr::null_mut();
        let rc = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        };
        if rc != 0 || engine.is_null() {
            return Err(format!("FwpmEngineOpen0 failed (0x{rc:08X})"));
        }
        Ok(Self {
            engine,
            filter_count: 0,
            warnings: Vec::new(),
        })
    }

    fn add_sublayer(&self) -> Result<(), String> {
        let name_w = wide("FlockShieldDynamicSubLayer");
        let desc_w = wide("High-priority dynamic blocking sublayer");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: FLOCK_WFP_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_w.as_ptr() as *mut u16,
                description: desc_w.as_ptr() as *mut u16,
            },
            weight: 0x7FFF,
            ..Default::default()
        };
        const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
        let rc = unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()) };
        if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
            return Err(format!("FwpmSubLayerAdd0 failed (0x{rc:08X})"));
        }
        Ok(())
    }

    fn add_filter_with_conds(
        &mut self,
        layer: GUID,
        action_type: u32,
        weight: u8,
        name: &str,
        conds: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let name_w = wide(name);
        let desc_w = wide("Flock Shield dynamic WFP rule");
        let mut filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_w.as_ptr() as *mut u16,
                description: desc_w.as_ptr() as *mut u16,
            },
            layerKey: layer,
            subLayerKey: FLOCK_WFP_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                    uint8: weight,
                },
            },
            numFilterConditions: conds.len() as u32,
            filterCondition: conds.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action_type,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0u64;
        let rc = unsafe { FwpmFilterAdd0(self.engine, &mut filter, ptr::null_mut(), &mut id) };
        if rc != 0 {
            return Err(format!("FwpmFilterAdd0({name}) failed (0x{rc:08X})"));
        }
        self.filter_count += 1;
        Ok(())
    }

    fn add_proto_port_block(
        &mut self,
        layer: GUID,
        proto: u8,
        port: u16,
        name: &str,
    ) -> Result<(), String> {
        let mut conds = [
            cond_proto(proto),
            cond_remote_port(port),
        ];
        self.add_filter_with_conds(layer, FWP_ACTION_BLOCK, 2, name, &mut conds)
    }

    fn add_ip_port_block(&mut self, ip: IpAddr, port: u16, name: &str) -> Result<(), String> {
        match ip {
            IpAddr::V4(v4) => {
                let mut mask = FWP_V4_ADDR_AND_MASK {
                    addr: ipv4_to_wfp_host_u32(v4),
                    mask: 0xFFFF_FFFF,
                };
                let mut conds = [cond_v4_addr(&mut mask), cond_remote_port(port)];
                self.add_filter_with_conds(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_BLOCK,
                    2,
                    name,
                    &mut conds,
                )
            }
            IpAddr::V6(v6) => {
                let mut mask = FWP_V6_ADDR_AND_MASK {
                    addr: v6.octets(),
                    prefixLength: 128,
                };
                let mut conds = [cond_v6_addr(&mut mask), cond_remote_port(port)];
                self.add_filter_with_conds(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWP_ACTION_BLOCK,
                    2,
                    name,
                    &mut conds,
                )
            }
        }
    }

    fn add_browser_force_proxy(&mut self, exe_path: &Path) -> Result<(), String> {
        let blob = WfpAppIdBlob::from_path(exe_path)?;
        let bn = exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("browser");

        // Weight 15 PERMIT: Loopback (127.0.0.0/8, ::1/128) + Private RFC1918/Link-Local LAN
        for (addr, mask) in [
            (Ipv4Addr::new(127, 0, 0, 0), 0xFF00_0000u32),
            (Ipv4Addr::new(10, 0, 0, 0), 0xFF00_0000u32),
            (Ipv4Addr::new(169, 254, 0, 0), 0xFFFF_0000u32),
            (Ipv4Addr::new(172, 16, 0, 0), 0xFFF0_0000u32),
            (Ipv4Addr::new(192, 168, 0, 0), 0xFFFF_0000u32),
        ] {
            let mut m = FWP_V4_ADDR_AND_MASK {
                addr: ipv4_to_wfp_host_u32(addr),
                mask,
            };
            let mut conds = [cond_app_id(blob.ptr), cond_v4_addr(&mut m)];
            self.add_filter_with_conds(
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT,
                15,
                &format!("FlockWFP_PermitLocal_{bn}"),
                &mut conds,
            )?;
        }

        // Permit IPv6 loopback, ULA (fc00::/7), and link-local (fe80::/10)
        for (v6_addr, prefix) in [
            (Ipv6Addr::LOCALHOST, 128u8),
            (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        ] {
            let mut v6_m = FWP_V6_ADDR_AND_MASK {
                addr: v6_addr.octets(),
                prefixLength: prefix,
            };
            let mut conds_v6_loop = [cond_app_id(blob.ptr), cond_v6_addr(&mut v6_m)];
            self.add_filter_with_conds(
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWP_ACTION_PERMIT,
                15,
                &format!("FlockWFP_PermitV6Local_{bn}_{prefix}"),
                &mut conds_v6_loop,
            )?;
        }

        // Permit classic UDP/53 DNS so non-proxy lookups fail fast via hosts sinkhole, while
        // blocking ALL direct external TCP/UDP ports (80, 443, 8080, 8443, SOCKS/Tor, QUIC, DoT, etc.).
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            let mut dns_conds = [cond_app_id(blob.ptr), cond_proto(IPPROTO_UDP), cond_remote_port(53)];
            self.add_filter_with_conds(
                layer,
                FWP_ACTION_PERMIT,
                10,
                &format!("FlockWFP_PermitDNS53_{bn}"),
                &mut dns_conds,
            )?;
            let mut blk_conds = [cond_app_id(blob.ptr)];
            self.add_filter_with_conds(
                layer,
                FWP_ACTION_BLOCK,
                1,
                &format!("FlockWFP_ForceProxyAll_{bn}"),
                &mut blk_conds,
            )?;
        }
        Ok(())
    }

    fn add_app_full_block(&mut self, exe_path: &Path) -> Result<(), String> {
        let blob = WfpAppIdBlob::from_path(exe_path)?;
        let bn = exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app");
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            let mut conds = [cond_app_id(blob.ptr)];
            self.add_filter_with_conds(
                layer,
                FWP_ACTION_BLOCK,
                3,
                &format!("FlockWFP_BlockApp_{bn}"),
                &mut conds,
            )?;
        }
        Ok(())
    }

    fn add_package_full_block(&mut self, pfn: &str) -> Result<(), String> {
        let trimmed = pfn.trim();
        if trimmed.is_empty()
            || trimmed.contains('\\')
            || trimmed.contains('/')
            || trimmed.contains("..")
            || trimmed.chars().any(|c| c.is_control())
        {
            return Err(format!("rejected invalid PFN for WFP package block: {pfn}"));
        }
        let sid = AppContainerSid::from_pfn(trimmed)?;
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            let mut conds = [cond_package_id(sid.ptr)];
            self.add_filter_with_conds(
                layer,
                FWP_ACTION_BLOCK,
                3,
                &format!("FlockWFP_BlockPkg_{trimmed}"),
                &mut conds,
            )?;
        }
        Ok(())
    }
}

struct AppContainerSid {
    ptr: *mut SID,
}

impl AppContainerSid {
    fn from_pfn(pfn: &str) -> Result<Self, String> {
        let name_w = wide(pfn);
        let mut sid: *mut SID = ptr::null_mut();
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
        if hr < 0 || sid.is_null() {
            return Err(format!(
                "DeriveAppContainerSidFromAppContainerName({pfn}) failed (0x{:08X})",
                hr as u32
            ));
        }
        Ok(Self { ptr: sid })
    }
}

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                // MUST pair DeriveAppContainerSidFromAppContainerName with FreeSid (not LocalFree).
                FreeSid(self.ptr as *mut core::ffi::c_void);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

impl Drop for WfpDynamicSession {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
            self.engine = ptr::null_mut();
        }
    }
}

struct WfpAppIdBlob {
    ptr: *mut FWP_BYTE_BLOB,
}

impl WfpAppIdBlob {
    fn from_path(path: &Path) -> Result<Self, String> {
        let wp = wide_path(path);
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(wp.as_ptr(), &mut blob) };
        if rc != 0 || blob.is_null() {
            return Err(format!(
                "FwpmGetAppIdFromFileName0({}) failed (0x{rc:08X})",
                path.display()
            ));
        }
        Ok(Self { ptr: blob })
    }
}

impl Drop for WfpAppIdBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let mut raw = self.ptr as *mut core::ffi::c_void;
                FwpmFreeMemory0(&mut raw);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

fn cond_app_id(blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_APP_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_BYTE_BLOB_TYPE,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                byteBlob: blob,
            },
        },
    }
}

fn cond_package_id(sid: *mut SID) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SID,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                sid,
            },
        },
    }
}

fn cond_proto(proto: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                uint8: proto,
            },
        },
    }
}

fn cond_remote_port(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                uint16: port,
            },
        },
    }
}

fn cond_v4_addr(mask: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                v4AddrMask: mask as *mut FWP_V4_ADDR_AND_MASK,
            },
        },
    }
}

fn cond_v6_addr(mask: &mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V6_ADDR_MASK,
            Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                v6AddrMask: mask as *mut FWP_V6_ADDR_AND_MASK,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfp_constants_and_ip_parsing_valid() {
        assert_eq!(ipv4_to_wfp_host_u32(Ipv4Addr::new(127, 0, 0, 1)), 0x7F00_0001);
        assert_eq!(ipv4_to_wfp_host_u32(Ipv4Addr::new(192, 168, 1, 0)), 0xC0A8_0100);
        for raw in PUBLIC_DOH_RESOLVER_IPS {
            assert!(raw.parse::<IpAddr>().is_ok(), "invalid DoH IP literal: {raw}");
        }
        let browsers = discover_browser_binaries_for_wfp(&[]);
        // Should never panic and only return real existing executables
        for b in &browsers {
            assert!(b.is_file(), "non-existent browser returned: {}", b.display());
        }
    }
}
