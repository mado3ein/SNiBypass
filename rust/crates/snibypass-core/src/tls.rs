//! TLS ClientHello helpers for SNI spoofing (port of `snibypass/tls.py`):
//! parse a single-record ClientHello and locate the SNI span, rewrite the
//! SNI (lengths fixed at every level), pick an equal-length fake SNI, build
//! the 517-byte synthetic hello for the ghost recipe, and build TCP
//! Timestamp/NOP options for the decoy packet.
//!
//! The synthetic hello layout is adapted from patterniha/SNI-Spoofing
//! (GPL-3.0), the same template family used by GhostSNI. See NOTICE.

use crate::rng::Rng;
use crate::tls_template::TEMPLATE_HEX;

pub const TLS_HANDSHAKE: u8 = 0x16;
pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const MAX_SNI_LEN: usize = 253;
pub const TLS_CLOSE_NOTIFY: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloInfo {
    pub sni: String,
    pub sni_start: usize,
    pub sni_end: usize,
    pub record_len: usize,
    pub hello_len: usize,
    pub ext_pos: usize,
    pub ext_body: usize,
    pub list_len_pos: usize,
    pub sni_len_pos: usize,
}

fn u16be(data: &[u8], pos: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize)
}

/// Parse a complete, single-record TLS ClientHello and return its SNI span.
/// `None` when the payload is not a full ClientHello with a host_name SNI.
pub fn parse_client_hello(data: &[u8]) -> Option<HelloInfo> {
    if data.len() < 5 + 4 + 2 + 32 + 1 || data[0] != TLS_HANDSHAKE || data[1] != 0x03 {
        return None;
    }
    let record_len = u16be(data, 3)?;
    let record_end = 5 + record_len;
    if record_end > data.len() || data[5] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hello_len = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | data[8] as usize;
    if 9 + hello_len > record_end {
        return None;
    }
    let mut pos = 9 + 2 + 32; // legacy_version + random
    if pos >= record_end {
        return None;
    }
    pos += 1 + data[pos] as usize; // session id
    let cipher_len = u16be(data, pos)?;
    if pos + 2 > record_end {
        return None;
    }
    pos += 2 + cipher_len;
    if pos + 1 > record_end {
        return None;
    }
    pos += 1 + data[pos] as usize; // compression methods
    if pos + 2 > record_end {
        return None;
    }
    let extensions_len = u16be(data, pos)?;
    let extensions_start = pos + 2;
    let extensions_end = (extensions_start + extensions_len).min(record_end);
    pos = extensions_start;
    while pos + 4 <= extensions_end {
        let ext_type = u16be(data, pos)? as u16;
        let ext_len = u16be(data, pos + 2)?;
        let ext_body = pos + 4;
        if ext_body + ext_len > extensions_end {
            return None;
        }
        if ext_type == EXT_SERVER_NAME {
            if ext_len < 5 {
                return None;
            }
            let list_len = u16be(data, ext_body)?;
            if *data.get(ext_body + 2)? != 0 || list_len < 3 {
                return None;
            }
            let name_len = u16be(data, ext_body + 3)?;
            let name_start = ext_body + 5;
            let name_end = name_start + name_len;
            if name_end > ext_body + ext_len || name_end > record_end {
                return None;
            }
            let sni = std::str::from_utf8(&data[name_start..name_end])
                .ok()?
                .to_string();
            if !sni.is_ascii() {
                return None;
            }
            return Some(HelloInfo {
                sni,
                sni_start: name_start,
                sni_end: name_end,
                record_len,
                hello_len,
                ext_pos: pos,
                ext_body,
                list_len_pos: ext_body,
                sni_len_pos: name_start - 2,
            });
        }
        pos = ext_body + ext_len;
    }
    None
}

pub fn read_sni(payload: &[u8]) -> Option<String> {
    parse_client_hello(payload).map(|i| i.sni)
}

/// Return `payload` with the SNI replaced by `new_name`; every length field
/// (SNI name, SNI list, extension, handshake, TLS record) is adjusted.
pub fn rewrite_sni(payload: &[u8], new_name: &str) -> Option<Vec<u8>> {
    let info = parse_client_hello(payload)?;
    let name = new_name.as_bytes();
    if name.is_empty() || name.len() > MAX_SNI_LEN || !new_name.is_ascii() {
        return None;
    }
    let old_len = info.sni_end - info.sni_start;
    let delta = name.len() as i64 - old_len as i64;
    if delta == 0 {
        let mut out = payload.to_vec();
        out[info.sni_start..info.sni_end].copy_from_slice(name);
        return Some(out);
    }
    let mut out = Vec::with_capacity(payload.len() + name.len());
    out.extend_from_slice(&payload[..info.sni_start]);
    out.extend_from_slice(name);
    out.extend_from_slice(&payload[info.sni_end..]);
    let put16 = |out: &mut [u8], pos: usize, val: i64| {
        out[pos..pos + 2].copy_from_slice(&(val as u16).to_be_bytes());
    };
    put16(&mut out, info.sni_len_pos, name.len() as i64);
    put16(
        &mut out,
        info.list_len_pos,
        u16be(payload, info.list_len_pos)? as i64 + delta,
    );
    put16(
        &mut out,
        info.ext_pos + 2,
        u16be(payload, info.ext_pos + 2)? as i64 + delta,
    );
    put16(&mut out, 3, info.record_len as i64 + delta);
    let new_hello = (info.hello_len as i64 + delta) as u32;
    out[6] = (new_hello >> 16) as u8;
    out[7] = (new_hello >> 8) as u8;
    out[8] = new_hello as u8;
    Some(out)
}

fn template() -> Vec<u8> {
    (0..TEMPLATE_HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&TEMPLATE_HEX[i..i + 2], 16).unwrap_or(0))
        .collect()
}

/// Build a 517-byte TLS 1.3 ClientHello carrying `sni` (ghost recipe).
/// Panics only if `sni` length is outside 1..=200, like the Python ValueError;
/// callers validate pool entries first (injector filters `len <= 200`).
pub fn make_client_hello(sni: &str, rng: &mut Rng) -> Vec<u8> {
    let raw = sni.as_bytes();
    assert!(
        (1..=200).contains(&raw.len()) && sni.is_ascii(),
        "SNI length out of range (1..200)"
    );
    let t = template();
    let template_sni_len = 6; // "mci.ir"
    let mut out = Vec::with_capacity(517);
    out.extend_from_slice(&t[..11]); // _STATIC1
    let mut rnd = [0u8; 32];
    rng.fill_bytes(&mut rnd);
    out.extend_from_slice(&rnd);
    out.push(0x20); // _STATIC2: session-id length
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);
    out.extend_from_slice(&session_id);
    out.extend_from_slice(&t[76..120]); // _STATIC3
                                        // server_name extension
    out.extend_from_slice(&((raw.len() + 5) as u16).to_be_bytes());
    out.extend_from_slice(&((raw.len() + 3) as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    out.extend_from_slice(raw);
    out.extend_from_slice(&t[127 + template_sni_len..262 + template_sni_len]); // _STATIC4
    let mut key_share = [0u8; 32];
    rng.fill_bytes(&mut key_share);
    out.extend_from_slice(&key_share);
    out.extend_from_slice(&[0x00, 0x15]); // _STATIC5: padding extension type
    let pad = 219 - raw.len();
    out.extend_from_slice(&(pad as u16).to_be_bytes());
    out.resize(out.len() + pad, 0);
    debug_assert_eq!(out.len(), 517);
    out
}

fn labels_to_len(total: usize, rng: &mut Rng) -> Option<Vec<String>> {
    if total == 0 {
        return Some(Vec::new());
    }
    let mut k = 1usize;
    let chars = loop {
        let chars = total.checked_sub(k - 1)?;
        if chars < k {
            return None;
        }
        if chars <= 63 * k {
            break chars;
        }
        k += 1;
    };
    let mut lengths = vec![1usize; k];
    let mut remaining = chars - k;
    for len in &mut lengths {
        let add = remaining.min(62);
        *len += add;
        remaining -= add;
    }
    Some(
        lengths
            .iter()
            .map(|&ln| (0..ln).map(|_| rng.lower_letter() as char).collect())
            .collect(),
    )
}

/// Pick a whitelisted SNI, preferring one whose length equals `length`:
/// 1. exact-length pool domain; 2. padded subdomain (if allowed) or a random
/// pool domain; 3. closest-length pool entry.
pub fn same_length_sni(
    length: usize,
    pool: &[String],
    rng: &mut Rng,
    allow_padded: bool,
) -> String {
    let clean: Vec<&String> = pool.iter().filter(|d| !d.is_empty()).collect();
    if clean.is_empty() {
        return "soft98.ir".to_string();
    }
    let exact: Vec<&&String> = clean.iter().filter(|d| d.len() == length).collect();
    if !exact.is_empty() {
        return exact[rng.below(exact.len())].to_string();
    }
    if !allow_padded {
        return clean[rng.below(clean.len())].clone();
    }
    let mut candidates = Vec::new();
    for d in &clean {
        if length < d.len() + 2 {
            continue;
        }
        let need_prefix = length - d.len() - 1;
        let Some(labels) = labels_to_len(need_prefix, rng) else {
            continue;
        };
        let name = format!("{}.{}", labels.join("."), d);
        if name.len() == length && name.len() <= MAX_SNI_LEN && labels.iter().all(|l| l.len() <= 63)
        {
            candidates.push(name);
        }
    }
    if !candidates.is_empty() {
        return candidates[rng.below(candidates.len())].clone();
    }
    if let Some(shorter) = clean
        .iter()
        .filter(|d| d.len() < length)
        .max_by_key(|d| d.len())
    {
        return shorter.to_string();
    }
    clean
        .iter()
        .min_by_key(|d| d.len().abs_diff(length))
        .map(|d| d.to_string())
        .unwrap_or_else(|| "soft98.ir".to_string())
}

// ---------------------------------------------------------------- TCP options
/// Keep real options (MSS/WS/SACK...) from a captured header, drop NOP/TS/EOL.
pub fn clean_tcp_options(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let kind = raw[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            break;
        }
        let length = raw[i + 1] as usize;
        if length < 2 || i + length > raw.len() {
            break;
        }
        if kind != 8 {
            out.extend_from_slice(&raw[i..i + length]);
        }
        i += length;
    }
    out
}

/// Compose a padded option block: kept real options + NOP*noop + Timestamp.
pub fn build_ts_nop_options(
    existing: &[u8],
    noop: usize,
    tsval: Option<u32>,
    tsecr: u32,
) -> Vec<u8> {
    let tsval = tsval.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u32)
            .unwrap_or(0)
    });
    let build = |base: Vec<u8>| {
        let mut out = base;
        out.resize(out.len() + noop, 1);
        out.push(8);
        out.push(10);
        out.extend_from_slice(&tsval.to_be_bytes());
        out.extend_from_slice(&tsecr.to_be_bytes());
        while out.len() % 4 != 0 {
            out.push(1);
        }
        out
    };
    let out = build(clean_tcp_options(existing));
    if out.len() > 40 {
        build(Vec::new())
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_hello_roundtrip() {
        let mut rng = Rng::new();
        for sni in [
            "soft98.ir",
            "a.ir",
            "very-long-subdomain.example-iranian-site.ir",
        ] {
            let hello = make_client_hello(sni, &mut rng);
            assert_eq!(hello.len(), 517, "{sni}");
            assert_eq!(read_sni(&hello).as_deref(), Some(sni));
        }
    }

    #[test]
    fn rewrite_same_and_different_length() {
        let mut rng = Rng::new();
        let hello = make_client_hello("soft98.ir", &mut rng);
        let same = rewrite_sni(&hello, "aparat.com").unwrap(); // 9 vs 10 -> adjusts
        assert_eq!(read_sni(&same).as_deref(), Some("aparat.com"));
        assert_eq!(same.len(), hello.len() + 1);
        let exact = rewrite_sni(&hello, "digikala.ir").unwrap(); // 9 == 9? digikala.ir = 11
        assert_eq!(read_sni(&exact).as_deref(), Some("digikala.ir"));
        let exact2 = rewrite_sni(&hello, "snapp.irx").unwrap();
        assert_eq!(exact2.len(), hello.len());
        assert_eq!(read_sni(&exact2).as_deref(), Some("snapp.irx"));
        assert!(rewrite_sni(b"not tls at all........", "x.ir").is_none());
        assert!(parse_client_hello(&hello[..100]).is_none()); // truncated segment
    }

    #[test]
    fn same_length_selection() {
        let mut rng = Rng::new();
        let pool: Vec<String> = crate::config::DEFAULT_FAKE_SNIS
            .iter()
            .map(|s| s.to_string())
            .collect();
        let exact = same_length_sni(9, &pool, &mut rng, false);
        assert_eq!(exact.len(), 9);
        assert!(pool.contains(&exact));
        for len in [12usize, 20, 40, 80] {
            let picked = same_length_sni(len, &pool, &mut rng, true);
            assert_eq!(picked.len(), len, "{picked}");
            assert!(pool.iter().any(|d| picked.ends_with(d.as_str())));
        }
        let unpadded = same_length_sni(30, &pool, &mut rng, false);
        assert!(pool.contains(&unpadded));
        assert_eq!(same_length_sni(10, &[], &mut rng, true), "soft98.ir");
    }

    #[test]
    fn ts_nop_options() {
        // MSS(4) + NOP + TS(10) -> keep MSS, add NOP*4 + TS, padded to /4
        let existing = [2, 4, 0x05, 0xb4, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1];
        let out = build_ts_nop_options(&existing, 4, Some(0x11223344), 0);
        assert_eq!(out.len() % 4, 0);
        assert_eq!(&out[..4], &[2, 4, 0x05, 0xb4]);
        assert!(out.windows(2).any(|w| w == [8, 10]));
        assert!(out.windows(4).any(|w| w == [0x11, 0x22, 0x33, 0x44]));
    }
}
