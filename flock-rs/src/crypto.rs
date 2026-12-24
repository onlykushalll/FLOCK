use crate::mem::{csprng_fill, PinnedBuffer};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

mod pepper_gen {
    include!(concat!(env!("OUT_DIR"), "/pepper_shares.rs"));
}

/// Reassembles the compile-time XOR-split pepper exclusively inside a VirtualLock'd PinnedBuffer.
pub fn reconstruct_pepper() -> Result<PinnedBuffer, String> {
    let mut out = PinnedBuffer::new(32)?;
    let dst = out.as_mut_slice();
    for i in 0..32 {
        let tweak = (i as u8).wrapping_mul(0x5d).wrapping_add(0x31);
        dst[i] = pepper_gen::PEPPER_SHARE_0[i]
            ^ pepper_gen::PEPPER_SHARE_1[i]
            ^ pepper_gen::PEPPER_SHARE_2[i]
            ^ pepper_gen::PEPPER_SHARE_3[i]
            ^ tweak;
    }
    Ok(out)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        let d = h.finalize();
        k_pad[..32].copy_from_slice(&d);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out: [u8; 32] = outer.finalize().into();

    k_pad.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let blocks = (out_len + 31) / 32;
    let mut out = Vec::with_capacity(blocks * 32);
    for block_idx in 1..=(blocks as u32) {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac_sha256(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        u.zeroize();
        t.zeroize();
    }
    out.truncate(out_len);
    out
}

/// Single-pass Argon2id derivation combining password + runtime-reassembled pepper.
/// Memory parameter defaults to 64 MiB (safe on 3.5 GB free RAM, freed immediately after KDF).
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 32],
    mem_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<PinnedBuffer, String> {
    let pepper = reconstruct_pepper()?;
    let mut combined = PinnedBuffer::new(password.len() + 1 + 32)?;
    let buf = combined.as_mut_slice();
    buf[..password.len()].copy_from_slice(password);
    buf[password.len()] = 0xFF;
    buf[password.len() + 1..].copy_from_slice(pepper.as_slice());

    let params = Params::new(mem_kib.max(8192), t_cost.max(2), p_cost.max(1), Some(32))
        .map_err(|e| format!("Argon2 params error: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = PinnedBuffer::new(32)?;
    a2.hash_password_into(combined.as_slice(), salt, out.as_mut_slice())
        .map_err(|e| format!("Argon2id failed: {e}"))?;
    Ok(out)
}

pub fn derive_slot_key(master: &[u8; 32], nonce: &[u8; 12]) -> Result<PinnedBuffer, String> {
    let mut input = [0u8; 25];
    input[..13].copy_from_slice(b"FLOCK-V4-SLOT");
    input[13..].copy_from_slice(nonce);
    let mut raw = hmac_sha256(master, &input);
    let res = PinnedBuffer::from_slice(&raw);
    raw.zeroize();
    res
}

pub fn derive_item_key(root_key: &[u8; 32], item_id: u64) -> [u8; 32] {
    let mut msg = [0u8; 20];
    msg[..12].copy_from_slice(b"FLOCK-ITEMV4");
    msg[12..].copy_from_slice(&item_id.to_le_bytes());
    let k = hmac_sha256(root_key, &msg);
    msg.zeroize();
    k
}

pub fn aes_gcm_seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), String> {
    let mut nonce_bytes = [0u8; 12];
    csprng_fill(&mut nonce_bytes)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "bad AES key".to_string())?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut buf = Vec::with_capacity(plaintext.len() + 16);
    buf.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(nonce, aad, &mut buf)
        .map_err(|_| "AES-GCM seal failed".to_string())?;
    buf.extend_from_slice(tag.as_slice());
    Ok((nonce_bytes, buf))
}

pub fn aes_gcm_open_pinned(
    key: &[u8; 32],
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<PinnedBuffer, String> {
    if ct_and_tag.len() < 16 {
        return Err("ciphertext too short".to_string());
    }
    let pt_len = ct_and_tag.len() - 16;
    let (ct, tag_slice) = ct_and_tag.split_at(pt_len);
    let mut buf = PinnedBuffer::from_slice(ct)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "bad AES key".to_string())?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let tag = aes_gcm::Tag::from_slice(tag_slice);
    cipher
        .decrypt_in_place_detached(nonce, aad, buf.as_mut_slice(), tag)
        .map_err(|_| "auth tag mismatch".to_string())?;
    Ok(buf)
}

pub struct AesStreamCipher(Aes256Gcm);

impl AesStreamCipher {
    pub fn new(key: &[u8; 32]) -> Result<Self, String> {
        let c = Aes256Gcm::new_from_slice(key).map_err(|_| "bad AES key".to_string())?;
        Ok(Self(c))
    }

    pub fn seal_in_place(
        &self,
        nonce_bytes: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 16], String> {
        let nonce = Nonce::from_slice(nonce_bytes);
        let tag = self
            .0
            .encrypt_in_place_detached(nonce, aad, buf)
            .map_err(|_| "AES-GCM chunk seal failed".to_string())?;
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    pub fn open_in_place(
        &self,
        nonce_bytes: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag_bytes: &[u8; 16],
    ) -> Result<(), String> {
        let nonce = Nonce::from_slice(nonce_bytes);
        let tag = aes_gcm::Tag::from_slice(tag_bytes);
        self.0
            .decrypt_in_place_detached(nonce, aad, buf, tag)
            .map_err(|_| "chunk auth tag mismatch".to_string())
    }
}

// ============================================================================
// Pure-Rust Constant-Time X25519 (RFC 7748) for Asymmetric Sealed Audit Ring
// ============================================================================
type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const FE_121665: Fe = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn car25519(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn unpack25519(n: &[u8; 32]) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn pack25519(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = FE_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = (t[i] >> 8) as u8;
    }
    o
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = FE_ZERO;
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = FE_ZERO;
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

pub fn x25519(scalar: &[u8; 32], u_point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = unpack25519(u_point);
    let mut a = FE_ONE;
    let mut b = x;
    let mut c = FE_ZERO;
    let mut d = FE_ONE;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let g = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &FE_121665);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&g);
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }

    z.zeroize();
    let inv = fe_inv(&c);
    let out = fe_mul(&a, &inv);
    pack25519(&out)
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

pub fn mask_audit_pubkey(pubkey: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"FLOCK-AUDIT-MASK");
    h.update(salt);
    let mask: [u8; 32] = h.finalize().into();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = pubkey[i] ^ mask[i];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc7748_x25519_kat() {
        let alice_priv: [u8; 32] = decode_hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )
        .try_into()
        .unwrap();
        let bob_priv: [u8; 32] = decode_hex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )
        .try_into()
        .unwrap();
        let alice_pub = x25519_base(&alice_priv);
        let bob_pub = x25519_base(&bob_priv);
        assert_eq!(
            alice_pub.as_slice(),
            decode_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").as_slice()
        );
        assert_eq!(
            bob_pub.as_slice(),
            decode_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").as_slice()
        );
        let s1 = x25519(&alice_priv, &bob_pub);
        let s2 = x25519(&bob_priv, &alice_pub);
        assert_eq!(s1, s2);
        assert_eq!(
            s1.as_slice(),
            decode_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742").as_slice()
        );
    }

    #[test]
    fn rfc4231_and_pbkdf2_kat() {
        let key = vec![0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            mac.as_slice(),
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7").as_slice()
        );
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1, 32);
        assert_eq!(
            dk.as_slice(),
            decode_hex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b").as_slice()
        );
    }

    #[test]
    fn pepper_and_argon2_aes_roundtrip() {
        let p1 = reconstruct_pepper().unwrap();
        let p2 = reconstruct_pepper().unwrap();
        assert!(constant_time_eq(p1.as_slice(), p2.as_slice()));
        let salt = [0x11u8; 32];
        let mk = derive_master_key(b"test-pass", &salt, 16384, 2, 1).unwrap();
        let key_arr: &[u8; 32] = mk.as_slice().try_into().unwrap();
        let (nonce, ct) = aes_gcm_seal(key_arr, b"aad", b"hello flock").unwrap();
        let opened = aes_gcm_open_pinned(key_arr, &nonce, b"aad", &ct).unwrap();
        assert_eq!(opened.as_slice(), b"hello flock");
    }
}
