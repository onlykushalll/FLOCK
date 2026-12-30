use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=flock.rc");
    println!("cargo:rerun-if-changed=flock.manifest");
    println!("cargo:rerun-if-changed=../assets/notes.ico");
    println!("cargo:rerun-if-env-changed=FLOCK_PEPPER_HEX");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    write_split_pepper(&out_dir);

    let rc = find_rc_exe();
    if let Some(rc_path) = rc {
        let res_path = out_dir.join("flock.res");
        let status = Command::new(&rc_path)
            .args([
                "/nologo",
                "/fo",
                res_path.to_str().expect("utf8 path"),
                "flock.rc",
            ])
            .status();
        if let Ok(s) = status {
            if s.success() && res_path.exists() {
                println!("cargo:rustc-link-arg-bin=flock={}", res_path.display());
            }
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    let kits = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if !kits.exists() {
        return None;
    }
    let mut versions: Vec<PathBuf> = fs::read_dir(kits)
        .ok()?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.join("x64").join("rc.exe").exists())
        .collect();
    versions.sort();
    versions.pop().map(|p| p.join("x64").join("rc.exe"))
}

fn write_split_pepper(out_dir: &Path) {
    // Default domain-separated 32-byte application pepper unless overridden at build time
    // via FLOCK_PEPPER_HEX. Split across 4 obfuscated shares using a per-build mask so the
    // literal pepper never appears contiguously in .rdata.
    let default_pepper: [u8; 32] = [
        0x7a, 0xc3, 0x19, 0x8e, 0x4b, 0xf2, 0x60, 0xd1,
        0x25, 0x9c, 0x54, 0x0f, 0xe8, 0x37, 0xb6, 0x42,
        0x8d, 0x1e, 0xa3, 0x69, 0x0c, 0xd4, 0x71, 0x95,
        0x3b, 0xe0, 0x58, 0x2a, 0xc7, 0x64, 0x11, 0xf9,
    ];
    let pepper = match env::var("FLOCK_PEPPER_HEX") {
        Ok(raw) if !raw.trim().is_empty() => parse_hex_32(Some(&raw)).unwrap_or_else(|| {
            panic!("FLOCK_PEPPER_HEX must be exactly 64 hex characters (32 bytes)")
        }),
        _ => default_pepper,
    };

    // Deterministic build-time mask derived from timestamp/pid without pulling extra crates.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15)
        ^ (std::process::id() as u64).wrapping_mul(0xbf58476d1ce4e5b9);
    let mut state = seed | 1;
    let mut next_byte = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 24) as u8
    };

    let mut s0 = [0u8; 32];
    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    let mut s3 = [0u8; 32];
    for i in 0..32 {
        s0[i] = next_byte();
        s1[i] = next_byte();
        s2[i] = next_byte();
        s3[i] = pepper[i] ^ s0[i] ^ s1[i] ^ s2[i] ^ ((i as u8).wrapping_mul(0x5d).wrapping_add(0x31));
    }

    let code = format!(
        "pub const PEPPER_SHARE_0: [u8; 32] = {:?};\n\
         pub const PEPPER_SHARE_1: [u8; 32] = {:?};\n\
         pub const PEPPER_SHARE_2: [u8; 32] = {:?};\n\
         pub const PEPPER_SHARE_3: [u8; 32] = {:?};\n",
        s0, s1, s2, s3
    );
    fs::write(out_dir.join("pepper_shares.rs"), code).expect("write pepper_shares.rs");
}

fn parse_hex_32(input: Option<&str>) -> Option<[u8; 32]> {
    let s = input?.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
