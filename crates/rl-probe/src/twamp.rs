//! TWAMP-Light test packets (RFC 5357 §4.1.2 and §4.2.1, unauthenticated
//! mode), as sent by the UDP probe and answered by the reflector
//! (architecture doc §21.11 H5, H6).
//!
//! A sender packet is a sequence number, a timestamp and an error
//! estimate, then padding. A reflector answers with its own sequence
//! number, its send time (T3) and error estimate, the time the test packet
//! arrived (T2), and the sender's sequence number, timestamp, error
//! estimate and arriving TTL: 41 bytes, then padding.
//!
//! A Routelith reflector also writes, in the padding at [`MARK_AT`], a
//! short mark and the DSCP the test packet arrived with, so the sender can
//! see a network that rewrites it. Other reflectors leave the padding
//! alone, so the mark is simply absent.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bytes before a sender packet's padding.
pub const SENDER_HEADER: usize = 14;
/// Bytes before a reflected packet's padding.
pub const REFLECTED_HEADER: usize = 41;
/// Where the DSCP mark starts in a reflected packet.
pub const MARK_AT: usize = REFLECTED_HEADER;
const MARK: &[u8; 3] = b"RLd";
const MARK_VERSION: u8 = 1;
/// Bytes of the mark: magic, version, TOS byte, flags.
pub const MARK_LEN: usize = 6;

/// Seconds from 1900 (NTP's epoch) to 1970.
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// The error estimate's S bit: the clock is synchronised to UTC.
const SYNCED: u16 = 0x8000;
/// Error estimate of about 1 ms (scale 22, multiplier 1: 2^22 / 2^32 s).
const ERROR_1MS: u16 = (22 << 8) | 1;

/// A 64-bit NTP timestamp: seconds since 1900 in the high half, the
/// fraction in the low.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NtpTime(pub u64);

impl NtpTime {
    pub fn from_system(t: SystemTime) -> NtpTime {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
        let secs = (d.as_secs() + NTP_UNIX_OFFSET) & 0xffff_ffff;
        let frac = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
        NtpTime((secs << 32) | frac)
    }

    pub fn now() -> NtpTime {
        NtpTime::from_system(SystemTime::now())
    }

    /// `self - earlier` in nanoseconds; negative when `earlier` is later.
    /// Era wrap (2036) is taken as the shorter way round.
    pub fn nanos_since(self, earlier: NtpTime) -> i64 {
        // Fixed point 32.32: the wrapping difference read as signed is
        // right for any two times within 68 years of each other.
        let diff = i64::from_ne_bytes(self.0.wrapping_sub(earlier.0).to_ne_bytes());
        let secs = diff >> 32;
        let frac = diff & 0xffff_ffff;
        secs * 1_000_000_000 + ((frac * 1_000_000_000) >> 32)
    }
}

/// An error estimate saying whether the clock is synchronised.
pub fn error_estimate(synced: bool) -> u16 {
    if synced {
        SYNCED | ERROR_1MS
    } else {
        ERROR_1MS
    }
}

pub fn is_synced(error_estimate: u16) -> bool {
    error_estimate & SYNCED != 0
}

/// A sender test packet of `len` bytes (at least [`SENDER_HEADER`]).
pub fn sender_packet(seq: u32, t1: NtpTime, synced: bool, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len.max(SENDER_HEADER)];
    p[0..4].copy_from_slice(&seq.to_be_bytes());
    p[4..12].copy_from_slice(&t1.0.to_be_bytes());
    p[12..14].copy_from_slice(&error_estimate(synced).to_be_bytes());
    p
}

/// What a sender packet says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderFields {
    pub seq: u32,
    pub timestamp: NtpTime,
    pub error_estimate: u16,
}

pub fn parse_sender(p: &[u8]) -> Option<SenderFields> {
    if p.len() < SENDER_HEADER {
        return None;
    }
    Some(SenderFields {
        seq: u32::from_be_bytes(p[0..4].try_into().ok()?),
        timestamp: NtpTime(u64::from_be_bytes(p[4..12].try_into().ok()?)),
        error_estimate: u16::from_be_bytes(p[12..14].try_into().ok()?),
    })
}

/// The reflector's answer, as many bytes as the test packet had (never
/// more), or `None` for a test packet too short to answer without
/// amplifying. `tos` is the TOS byte it arrived with, when known.
#[allow(clippy::too_many_arguments)] // the fields of the packet
pub fn reflected_packet(
    test: &[u8],
    reflector_seq: u32,
    t2: NtpTime,
    t3: NtpTime,
    synced: bool,
    ttl: Option<u8>,
    tos: Option<u8>,
) -> Option<Vec<u8>> {
    let s = parse_sender(test)?;
    if test.len() < REFLECTED_HEADER {
        return None;
    }
    let mut p = vec![0u8; test.len()];
    p[0..4].copy_from_slice(&reflector_seq.to_be_bytes());
    p[4..12].copy_from_slice(&t3.0.to_be_bytes());
    p[12..14].copy_from_slice(&error_estimate(synced).to_be_bytes());
    p[16..24].copy_from_slice(&t2.0.to_be_bytes());
    p[24..28].copy_from_slice(&s.seq.to_be_bytes());
    p[28..36].copy_from_slice(&s.timestamp.0.to_be_bytes());
    p[36..38].copy_from_slice(&s.error_estimate.to_be_bytes());
    p[40] = ttl.unwrap_or(0);
    if p.len() >= MARK_AT + MARK_LEN {
        p[MARK_AT..MARK_AT + 3].copy_from_slice(MARK);
        p[MARK_AT + 3] = MARK_VERSION;
        p[MARK_AT + 4] = tos.unwrap_or(0);
        p[MARK_AT + 5] = u8::from(tos.is_some());
    }
    Some(p)
}

/// What a reflected packet says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reflected {
    /// T3: when the reflector sent it.
    pub sent: NtpTime,
    pub error_estimate: u16,
    /// T2: when the test packet arrived.
    pub received: NtpTime,
    pub sender_seq: u32,
    pub sender_timestamp: NtpTime,
    pub sender_ttl: u8,
    /// From a Routelith reflector that could read it: the TOS byte the
    /// test packet arrived with.
    pub tos_seen: Option<u8>,
}

pub fn parse_reflected(p: &[u8]) -> Option<Reflected> {
    if p.len() < REFLECTED_HEADER {
        return None;
    }
    let u64_at = |i: usize| p[i..i + 8].try_into().ok().map(u64::from_be_bytes);
    let marked = p.len() >= MARK_AT + MARK_LEN
        && &p[MARK_AT..MARK_AT + 3] == MARK
        && p[MARK_AT + 3] == MARK_VERSION
        && p[MARK_AT + 5] & 1 == 1;
    Some(Reflected {
        sent: NtpTime(u64_at(4)?),
        error_estimate: u16::from_be_bytes(p[12..14].try_into().ok()?),
        received: NtpTime(u64_at(16)?),
        sender_seq: u32::from_be_bytes(p[24..28].try_into().ok()?),
        sender_timestamp: NtpTime(u64_at(28)?),
        sender_ttl: p[40],
        tos_seen: marked.then(|| p[MARK_AT + 4]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntp_time_round_trips_and_subtracts() {
        let t = UNIX_EPOCH + Duration::new(1_764_000_000, 250_000_000);
        let n = NtpTime::from_system(t);
        assert_eq!(n.0 >> 32, 1_764_000_000 + NTP_UNIX_OFFSET);
        let later = NtpTime::from_system(t + Duration::from_micros(1500));
        let d = later.nanos_since(n);
        assert!((1_499_000..=1_500_001).contains(&d), "{d}");
        assert!((-1_500_001..=-1_499_000).contains(&n.nanos_since(later)));
    }

    #[test]
    fn a_test_packet_is_reflected_with_the_same_length_and_the_mark() {
        let t1 = NtpTime::now();
        let test = sender_packet(7, t1, true, 64);
        assert_eq!(test.len(), 64);
        let s = parse_sender(&test).unwrap();
        assert_eq!((s.seq, s.timestamp), (7, t1));
        assert!(is_synced(s.error_estimate));
        let (t2, t3) = (NtpTime(t1.0 + 10), NtpTime(t1.0 + 20));
        let r = reflected_packet(&test, 3, t2, t3, false, Some(61), Some(0xb8)).unwrap();
        assert_eq!(r.len(), 64, "never more bytes than received");
        let back = parse_reflected(&r).unwrap();
        assert_eq!(back.sender_seq, 7);
        assert_eq!(back.sender_timestamp, t1);
        assert_eq!((back.received, back.sent), (t2, t3));
        assert_eq!(back.sender_ttl, 61);
        assert_eq!(back.tos_seen, Some(0xb8));
        assert!(!is_synced(back.error_estimate));
    }

    #[test]
    fn short_test_packets_are_not_answered_and_unmarked_replies_have_no_tos() {
        let test = sender_packet(1, NtpTime::now(), false, 30);
        assert!(reflected_packet(&test, 1, NtpTime(1), NtpTime(2), false, None, None).is_none());
        // Room for the header, not the mark: answered without it.
        let test = sender_packet(1, NtpTime::now(), false, 44);
        let r = reflected_packet(&test, 1, NtpTime(1), NtpTime(2), false, None, Some(4)).unwrap();
        assert_eq!(parse_reflected(&r).unwrap().tos_seen, None);
        // A reflector that cannot read the TOS says so.
        let test = sender_packet(1, NtpTime::now(), false, 48);
        let r = reflected_packet(&test, 1, NtpTime(1), NtpTime(2), false, None, None).unwrap();
        assert_eq!(parse_reflected(&r).unwrap().tos_seen, None);
        assert!(parse_sender(&[0; 13]).is_none() && parse_reflected(&[0; 40]).is_none());
    }
}
