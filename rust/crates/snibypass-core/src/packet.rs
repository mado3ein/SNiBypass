//! Pure IPv4/TCP packet builders for the decoy methods.
//!
//! The Python original mutated pydivert `Packet` objects; here the builders
//! operate on raw packet bytes, so they are unit-testable on any OS and the
//! Windows WinDivert layer only has to recv/send byte buffers. Checksums
//! (IPv4 header + TCP) are recomputed here, matching pydivert's
//! `recalculate_checksum=True` for decoys.

use crate::tls::build_ts_nop_options;

pub const MIN_OFFSET: u32 = 2048;
const MASK32: u32 = 0xFFFF_FFFF;

/// Parsed view of an IPv4/TCP packet (offsets into the raw buffer).
#[derive(Clone, Copy, Debug)]
pub struct TcpPacketView {
    pub ip_header_len: usize,
    pub tcp_header_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub dst_ip: [u8; 4],
    pub seq: u32,
    pub ack_num: u32,
    pub flags: u8,
    pub payload_start: usize,
}

pub mod flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
}

pub fn parse_ipv4_tcp(packet: &[u8]) -> Option<TcpPacketView> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ip_header_len = (packet[0] & 0x0F) as usize * 4;
    if ip_header_len < 20 || packet.len() < ip_header_len + 20 || packet[9] != 6 {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let packet_len = if total_len == 0 {
        packet.len()
    } else {
        total_len.min(packet.len())
    };
    let tcp = ip_header_len;
    let tcp_header_len = (packet[tcp + 12] >> 4) as usize * 4;
    if tcp_header_len < 20 || tcp + tcp_header_len > packet_len {
        return None;
    }
    Some(TcpPacketView {
        ip_header_len,
        tcp_header_len,
        src_port: u16::from_be_bytes([packet[tcp], packet[tcp + 1]]),
        dst_port: u16::from_be_bytes([packet[tcp + 2], packet[tcp + 3]]),
        dst_ip: [packet[16], packet[17], packet[18], packet[19]],
        seq: u32::from_be_bytes([
            packet[tcp + 4],
            packet[tcp + 5],
            packet[tcp + 6],
            packet[tcp + 7],
        ]),
        ack_num: u32::from_be_bytes([
            packet[tcp + 8],
            packet[tcp + 9],
            packet[tcp + 10],
            packet[tcp + 11],
        ]),
        flags: packet[tcp + 13],
        payload_start: tcp + tcp_header_len,
    })
}

impl TcpPacketView {
    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        let end = if total_len == 0 {
            packet.len()
        } else {
            total_len.min(packet.len())
        };
        &packet[self.payload_start.min(end)..end]
    }
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Recompute IPv4 total length, header checksum and TCP checksum in place.
pub fn recalculate_checksums(packet: &mut [u8]) {
    let Some(view) = parse_ipv4_tcp(packet) else {
        return;
    };
    let total = packet.len() as u16;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[10] = 0;
    packet[11] = 0;
    let ip_sum = checksum(&packet[..view.ip_header_len]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let tcp_start = view.ip_header_len;
    packet[tcp_start + 16] = 0;
    packet[tcp_start + 17] = 0;
    let tcp_len = packet.len() - tcp_start;
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&packet[12..20]); // src + dst
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&packet[tcp_start..]);
    let tcp_sum = checksum(&pseudo);
    packet[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_sum.to_be_bytes());
}

fn bump_ip_id(packet: &mut [u8]) {
    let id = u16::from_be_bytes([packet[4], packet[5]]).wrapping_add(1);
    packet[4..6].copy_from_slice(&id.to_be_bytes());
}

/// Clone `base`, replace payload and (optionally) TCP options, then let the
/// caller mutate flags/seq/window before checksums are fixed.
fn clone_with_payload(base: &[u8], payload: &[u8], options: Option<&[u8]>) -> Option<Vec<u8>> {
    let view = parse_ipv4_tcp(base)?;
    let tcp_start = view.ip_header_len;
    let mut out = Vec::with_capacity(
        tcp_start + 20 + options.map_or(view.tcp_header_len - 20, |o| o.len()) + payload.len(),
    );
    out.extend_from_slice(&base[..tcp_start + 20]);
    match options {
        Some(opts) => {
            if opts.len() % 4 != 0 || opts.len() > 40 {
                return None;
            }
            out.extend_from_slice(opts);
            let header_len = 20 + opts.len();
            out[tcp_start + 12] = (((header_len / 4) as u8) << 4) | (out[tcp_start + 12] & 0x0F);
        }
        None => out.extend_from_slice(&base[tcp_start + 20..view.payload_start]),
    }
    out.extend_from_slice(payload);
    let total = out.len() as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    bump_ip_id(&mut out);
    Some(out)
}

fn set_fields(packet: &mut [u8], seq: u32, flag_bits: u8, window: Option<u16>) {
    let view = parse_ipv4_tcp(packet).expect("builder produced a valid packet");
    let tcp = view.ip_header_len;
    packet[tcp + 4..tcp + 8].copy_from_slice(&seq.to_be_bytes());
    packet[tcp + 13] = (packet[tcp + 13] & 0xC0) | (flag_bits & 0x3F);
    if let Some(window) = window {
        packet[tcp + 14..tcp + 16].copy_from_slice(&window.to_be_bytes());
    }
    recalculate_checksums(packet);
}

fn ts_nop_options_for(base: &[u8]) -> Vec<u8> {
    let view = parse_ipv4_tcp(base).expect("base packet parsed by caller");
    let tcp = view.ip_header_len;
    let existing = &base[tcp + 20..tcp + view.tcp_header_len];
    build_ts_nop_options(existing, 4, None, 0)
}

/// ghost: out-of-window synthetic ClientHello shaped as ACK+RST, window 0,
/// Timestamp/NOP options. With `offset == 0` (GhostSNI "wrong_seq auto") the
/// decoy ends exactly at syn+1, like a retransmission of delivered bytes.
pub fn build_ghost_main(
    base: &[u8],
    syn_seq: u32,
    fake_hello: &[u8],
    offset: u32,
) -> Option<Vec<u8>> {
    let options = ts_nop_options_for(base);
    let mut decoy = clone_with_payload(base, fake_hello, Some(&options))?;
    let seq = if offset > 0 {
        syn_seq.wrapping_add(1).wrapping_sub(offset) & MASK32
    } else {
        syn_seq
            .wrapping_add(1)
            .wrapping_sub(fake_hello.len() as u32)
            & MASK32
    };
    set_fields(&mut decoy, seq, flags::ACK | flags::RST, Some(0));
    Some(decoy)
}

/// ghost: plaintext TLS close_notify on the same old sequence (separate packet).
pub fn build_ghost_alert(base: &[u8], seq: u32, alert_payload: &[u8]) -> Option<Vec<u8>> {
    let options = ts_nop_options_for(base);
    let mut alert = clone_with_payload(base, alert_payload, Some(&options))?;
    set_fields(&mut alert, seq & MASK32, flags::ACK | flags::PSH, Some(0));
    Some(alert)
}

/// mask: out-of-window clone of the real ClientHello (PSH+ACK, no RST/alert).
pub fn build_mask_decoy(base: &[u8], decoy_payload: &[u8], offset: u32) -> Option<Vec<u8>> {
    let view = parse_ipv4_tcp(base)?;
    let mut decoy = clone_with_payload(base, decoy_payload, None)?;
    let seq = view.seq.wrapping_sub(offset.max(MIN_OFFSET)) & MASK32;
    set_fields(&mut decoy, seq, flags::ACK | flags::PSH, None);
    Some(decoy)
}

/// Distance behind the real sequence; always keeps the decoy out of window.
pub fn mask_offset(
    random_offset: bool,
    configured: u32,
    decoy_len: usize,
    rng: &mut crate::rng::Rng,
) -> u32 {
    let minimum = MIN_OFFSET.max(decoy_len as u32 + 1);
    if random_offset {
        rng.randint(minimum, 0xFFFF)
    } else {
        minimum.max(configured)
    }
}

#[cfg(test)]
pub(crate) fn sample_packet(payload: &[u8], seq: u32, flag_bits: u8) -> Vec<u8> {
    // 192.168.1.2:51000 -> 185.207.197.240:443, MSS option, window 64240
    let mut pkt = vec![0u8; 20 + 24 + payload.len()];
    pkt[0] = 0x45;
    let total = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
    pkt[16..20].copy_from_slice(&[185, 207, 197, 240]);
    pkt[20..22].copy_from_slice(&51000u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&777u32.to_be_bytes());
    pkt[32] = 6 << 4; // 24-byte TCP header
    pkt[33] = flag_bits;
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    pkt[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
    pkt[44..].copy_from_slice(payload);
    recalculate_checksums(&mut pkt);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::TLS_CLOSE_NOTIFY;

    fn verify_checksums(pkt: &[u8]) -> bool {
        let view = parse_ipv4_tcp(pkt).unwrap();
        if checksum(&pkt[..view.ip_header_len]) != 0 {
            return false;
        }
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((pkt.len() - view.ip_header_len) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[view.ip_header_len..]);
        checksum(&pseudo) == 0
    }

    #[test]
    fn mask_decoy_shape() {
        let hello = vec![0x16u8; 300];
        let base = sample_packet(&hello, 100_000, flags::ACK | flags::PSH);
        let decoy = build_mask_decoy(&base, &hello, 32768).unwrap();
        let v = parse_ipv4_tcp(&decoy).unwrap();
        assert_eq!(v.seq, 100_000 - 32768);
        assert!(v.has(flags::PSH) && v.has(flags::ACK) && !v.has(flags::RST));
        assert_eq!(v.payload(&decoy), &hello[..]);
        assert!(verify_checksums(&decoy));
        assert_eq!(u16::from_be_bytes([decoy[4], decoy[5]]), 0x1235); // ip id +1
    }

    #[test]
    fn ghost_decoy_and_alert_shape() {
        let ack = sample_packet(&[], 5001, flags::ACK);
        let fake = vec![0x16u8; 517];
        let main = build_ghost_main(&ack, 5000, &fake, 0).unwrap();
        let v = parse_ipv4_tcp(&main).unwrap();
        assert_eq!(v.seq, 5001 - 517);
        assert!(v.has(flags::RST) && v.has(flags::ACK) && !v.has(flags::PSH));
        assert_eq!(u16::from_be_bytes([main[20 + 14], main[20 + 15]]), 0); // window 0
        assert!(verify_checksums(&main));
        // TS option present
        let opts = &main[40..20 + v.tcp_header_len];
        assert!(opts.windows(2).any(|w| w == [8, 10]));

        let alert = build_ghost_alert(&ack, v.seq, &TLS_CLOSE_NOTIFY).unwrap();
        let av = parse_ipv4_tcp(&alert).unwrap();
        assert!(av.has(flags::PSH) && !av.has(flags::RST));
        assert_eq!(av.payload(&alert), &TLS_CLOSE_NOTIFY[..]);
        assert!(verify_checksums(&alert));
    }

    #[test]
    fn mask_offset_bounds() {
        let mut rng = crate::rng::Rng::new();
        assert_eq!(mask_offset(false, 32768, 517, &mut rng), 32768);
        assert_eq!(mask_offset(false, 100, 5000, &mut rng), 5001);
        for _ in 0..100 {
            let off = mask_offset(true, 32768, 517, &mut rng);
            assert!((2048..=0xFFFF).contains(&off));
        }
    }
}
