// SPDX-License-Identifier: MPL-2.0
//! K-line (ISO 14230 KWP2000, OBD pin 7) through the vLinker MC+ for the Tech 2's own
//! KW2000 link (VCI protocol 0x1308). The guest firmware builds every frame (format,
//! target, source, data, checksum); this side only re-addresses it for ELM (`ATSH`) and
//! hands the raw reply frame back.
//!
//! Vehicle-checked on a 2006 9-5 (DICE, address 0x41): `ATSP5`, `ATKW0`, `ATAT1`, `ATST96`,
//! `ATSH8041F1` gives `BUS INIT: ...OK`, `3E` -> `7E`, `1A90` -> VIN.
//!
//! Scope limits, stated rather than hidden:
//! - Read-only by default: identification, data/DTC reads, tester present and start/stop
//!   communication pass; anything else is refused without being sent.
//! - Workshop mode (`--kline-vlinker-workshop`, never the default) also passes DTC
//!   clearing (`14`) and actuator tests (`30` I/O control, `31`-`33` routines by local
//!   identifier), each only after a fresh battery reading within 11.5-15.5 V. Security
//!   access (`27`), writes (`2E`/`3B`), downloads/programming (`34`-`37`), resets (`11`)
//!   and non-default sessions (`10` other than `81`) stay refused in every mode.
//! - StartCommunication (`81`) is not sent as data: the ELM performs the fast init itself
//!   (`ATFI`) and swallows the module's `C1` reply, and the DICE ignores a second `81`
//!   inside its session. The reply frame is rebuilt from the module's key bytes as the
//!   ELM read them on the bus (`ATKW`). An open session is closed first (`ATPC`) and left
//!   to time out, because the DICE refuses a new wake-up while its session runs.
//! - One final reply frame is returned per request ("response pending" frames are skipped).
use super::Link;
use std::{path::Path, time::Duration};

/// VCI link protocol number the original firmware gives KWP2000 on K-line.
pub const KLINE_PROTOCOL_KW2000: u16 = 0x1308;

const KLINE_SETUP: [&str; 5] = ["ATH1", "ATSP5", "ATKW0", "ATAT1", "ATST96"];

#[derive(Debug, PartialEq)]
pub(crate) struct Frame<'a> {
    pub format: u8,
    pub target: u8,
    pub source: u8,
    pub data: &'a [u8],
}

pub(crate) fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, v| a.wrapping_add(*v))
}

/// Header length (format, target, source and optional length byte) and data length.
fn layout(bytes: &[u8]) -> Option<(usize, usize)> {
    let format = *bytes.first()?;
    if format & 0x80 == 0 || bytes.len() < 3 {
        return None;
    }
    match (format & 0x3f) as usize {
        0 => Some((4, *bytes.get(3)? as usize)),
        n => Some((3, n)),
    }
}

/// Splits a complete guest frame (with checksum) into its parts.
pub(crate) fn split(frame: &[u8]) -> Result<Frame<'_>, String> {
    let (header, n) = layout(frame).ok_or("KWP frame without address bytes")?;
    if frame.len() != header + n + 1 {
        return Err(format!("KWP frame length mismatch: {frame:02X?}"));
    }
    let (body, cs) = frame.split_at(frame.len() - 1);
    if checksum(body) != cs[0] {
        return Err(format!("KWP frame checksum mismatch: {frame:02X?}"));
    }
    Ok(Frame {
        format: frame[0],
        target: frame[1],
        source: frame[2],
        data: &body[header..],
    })
}

/// Services that only read or keep the session alive.
pub(crate) fn read_only(data: &[u8]) -> bool {
    match data {
        [0x81] | [0x82] | [0x3E] | [0x3E, _] | [0x20] | [0x10, 0x81] => true,
        [0x1A, ..] | [0x21, ..] | [0x22, ..] | [0x12, ..] | [0x13, ..] | [0x17, ..] | [0x18, ..] => true,
        _ => false,
    }
}

/// Services the workshop mode adds to [`read_only`]: DTC clearing and actuator tests.
/// Nothing here reprograms a module: downloads, writes and security access are absent.
pub(crate) fn workshop(data: &[u8]) -> bool {
    matches!(data, [0x14, ..] | [0x30, _, ..] | [0x31, _, ..] | [0x32, _, ..] | [0x33, _, ..])
}

/// Battery voltage a workshop request needs (same bounds as the session's start gate).
const WORKSHOP_VOLTS: std::ops::RangeInclusive<f64> = 11.5..=15.5;

/// Converts ELM output lines into complete raw frames (checksum included) sent by `ecu`
/// to `tester`. Status lines give no frame.
pub(crate) fn parse_reply(
    lines: &[String],
    tester: u8,
    ecu: u8,
    functional: bool,
) -> Result<Vec<Vec<u8>>, String> {
    let mut frames = vec![];
    for line in lines {
        let mut text = line.trim();
        if let Some(rest) = text.strip_prefix("BUS INIT:") {
            match rest.trim().strip_prefix("...OK").or_else(|| rest.trim().strip_prefix("OK")) {
                Some(after) => text = after.trim(),
                None => continue,
            }
        }
        let tokens: Vec<_> = text.split_whitespace().collect();
        if tokens.is_empty()
            || !tokens
                .iter()
                .all(|t| t.len() == 2 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            continue;
        }
        let mut bytes: Vec<u8> = tokens
            .iter()
            .map(|t| u8::from_str_radix(t, 16).unwrap())
            .collect();
        let Some((header, n)) = layout(&bytes) else { continue };
        if bytes.len() == header + n {
            bytes.push(checksum(&bytes));
        } else if bytes.len() != header + n + 1 {
            return Err(format!("ELM K-line frame length mismatch: {line}"));
        }
        if bytes[1] != tester || (!functional && bytes[2] != ecu) {
            continue;
        }
        let data = &bytes[header..bytes.len() - 1];
        if data.len() == 3 && data[0] == 0x7F && data[2] == 0x78 {
            continue;
        }
        frames.push(bytes);
    }
    Ok(frames)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02X}")).collect()
}

/// ELM K-line state: the current `ATSH` header and whether the ELM holds (and keeps
/// alive) a session with that target.
#[derive(Default)]
pub(crate) struct KlineState {
    header: Option<[u8; 3]>,
    active: bool,
    /// Workshop mode: DTC clearing and actuator tests also pass (see [`workshop`]).
    pub(crate) workshop: bool,
    /// Last unanswered fast init per module address.
    silent: std::collections::HashMap<u8, std::time::Instant>,
}

impl KlineState {
    pub(crate) fn with_workshop(workshop: bool) -> Self {
        Self { workshop, ..Default::default() }
    }
    /// The ELM holds a session (and keeps it alive) with the current target.
    pub(crate) fn active(&self) -> bool {
        self.active
    }
    /// New K-line protocol on the ELM: no header or session survives a bus switch.
    pub(crate) fn reset_session(&mut self) {
        self.header = None;
        self.active = false;
    }
    /// A StartCommunication to a module that did not answer one within `RETRY_SILENT`.
    /// The guest retries an absent module (the 9-5 ESP on pin 8) every second or two; each
    /// attempt blocks the emulator for the bus switch and the init, enough to stop the
    /// firmware answering keys. Such a retry gets the same outcome, no reply, at once.
    pub(crate) fn recently_silent(&self, frame: &[u8]) -> Option<u8> {
        let f = split(frame).ok()?;
        (f.data == [0x81]
            && self.silent.get(&f.target).is_some_and(|t| t.elapsed() < RETRY_SILENT))
        .then_some(f.target)
    }
}

/// How long an unanswered fast init is not repeated on the bus.
const RETRY_SILENT: Duration = Duration::from_secs(20);

/// ISO 14230 P3max (5 s) plus margin: a module drops its session after this silence.
const SESSION_TIMEOUT: Duration = Duration::from_millis(5500);

/// Key bytes from `ATKW` output (`1:6B 2:8F`); `--` means none were read.
pub(crate) fn key_bytes(lines: &[String]) -> Option<(u8, u8)> {
    let text = lines.join(" ");
    let byte = |tag: &str| {
        let at = text.find(tag)? + tag.len();
        u8::from_str_radix(text.get(at..at + 2)?, 16).ok()
    };
    Some((byte("1:")?, byte("2:")?))
}

/// K-line protocol on an ELM already configured with headers and spaces on (`ATH1`,
/// `ATS1`), as both the K-line and the CAN setup leave it.
const KLINE_ENTER: [&str; 4] = ["ATSP5", "ATKW0", "ATAT1", "ATST96"];

/// One ELM K-line command. A late answer (a fast init the module does not answer can
/// take longer than its nominal time on a busy adapter) is waited for until the prompt
/// returns and then counts as no reply, so the link stays usable.
fn ask(link: &mut Link, cmd: &str, limit: Duration) -> Result<Vec<String>, String> {
    match link.reply_within(cmd, limit) {
        Ok(lines) => Ok(lines),
        Err(e) if e.starts_with("ELM command prompt timeout") && link.synchronized => {
            let end = std::time::Instant::now() + Duration::from_secs(10);
            while link.receiving {
                if std::time::Instant::now() > end {
                    link.synchronized = false;
                    return Err(format!("{e}; no prompt after 10 s more"));
                }
                link.packet()?;
            }
            link.record(serde_json::json!({"kline_late_reply_discarded":cmd}))?;
            Ok(vec![])
        }
        Err(e) => Err(e),
    }
}

/// Switches a CAN-configured link to K-line (the shared CANdi worker).
pub(crate) fn enter(link: &mut Link) -> Result<(), String> {
    link.exact("ATPC", "OK")?;
    for cmd in KLINE_ENTER {
        link.exact(cmd, "OK")?;
    }
    link.record(serde_json::json!({"bus_switch":"K-line","protocol":"ISO 14230 fast init (ATSP5)","pin":7}))
}

/// Sends one guest frame and returns the reply frames. Refused or unanswered requests
/// return no frame; the guest then times out as with a silent module.
pub(crate) fn exchange_on(
    link: &mut Link,
    state: &mut KlineState,
    frame: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    let f = split(frame)?;
    link.record(serde_json::json!({"guest_kline_tx":hex(frame)}))?;
    if !read_only(f.data) {
        if !(state.workshop && workshop(f.data)) {
            let reason = if state.workshop { "outside workshop mode" } else { "read-only session" };
            link.record(serde_json::json!({"kline_refused":{"data":hex(f.data),"target":f.target,"reason":reason}}))?;
            return Ok(vec![]);
        }
        // A workshop request changes the module: check the battery right before it.
        let volts = link.battery_voltage()?;
        if !volts.is_some_and(|v| WORKSHOP_VOLTS.contains(&v)) {
            link.record(serde_json::json!({"kline_refused":{"data":hex(f.data),"target":f.target,"reason":"battery voltage unavailable or outside 11.5-15.5 V","voltage":volts}}))?;
            return Ok(vec![]);
        }
        link.record(serde_json::json!({"kline_workshop_request":{"data":hex(f.data),"target":f.target,"voltage":volts}}))?;
    }
    let header = [f.format & 0xC0, f.target, f.source];
    if state.header != Some(header) {
        link.exact(&format!("ATSH{}", hex(&header)), "OK")?;
        state.header = Some(header);
        state.active = false;
    }
    if f.data == [0x81] {
        if let Some(target) = state.recently_silent(frame) {
            link.record(serde_json::json!({"kline_init_not_repeated":{"target":target,"reason":"no answer within the last 20 s"}}))?;
            return Ok(vec![]);
        }
        let frames = start_communication(link, state, &f)?;
        if frames.is_empty() {
            state.silent.insert(f.target, std::time::Instant::now());
        } else {
            state.silent.remove(&f.target);
        }
        return Ok(frames);
    }
    let lines = ask(link, &hex(f.data), Duration::from_secs(6))?;
    let frames = parse_reply(&lines, f.source, f.target, f.format & 0x40 != 0)?;
    if !frames.is_empty() || lines.iter().any(|l| l.starts_with("BUS INIT") && l.contains("OK")) {
        state.active = true;
    }
    link.record(serde_json::json!({"kline_rx_lines":lines,"frames":frames.iter().map(|v|hex(v)).collect::<Vec<_>>()}))?;
    Ok(frames)
}

/// Fast init on the bus; returns the module's positive reply (`C1`, key bytes).
fn start_communication(
    link: &mut Link,
    state: &mut KlineState,
    f: &Frame,
) -> Result<Vec<Vec<u8>>, String> {
    if state.active {
        link.exact("ATPC", "OK")?;
        state.active = false;
        std::thread::sleep(SESSION_TIMEOUT);
    }
    let init = ask(link, "ATFI", Duration::from_secs(10))?;
    if !init.iter().any(|l| l.starts_with("BUS INIT") && l.contains("OK")) {
        link.record(serde_json::json!({"kline_fast_init":init}))?;
        return Ok(vec![]);
    }
    state.active = true;
    let kw = ask(link, "ATKW", Duration::from_secs(3))?;
    let frames = match key_bytes(&kw) {
        Some((kb1, kb2)) => {
            let mut r = vec![0x83, f.source, f.target, 0xC1, kb1, kb2];
            r.push(checksum(&r));
            vec![r]
        }
        None => vec![],
    };
    link.record(serde_json::json!({"kline_fast_init":init,"key_bytes":kw,"frames":frames.iter().map(|v|hex(v)).collect::<Vec<_>>()}))?;
    Ok(frames)
}

/// True for a positive StopCommunication reply: the guest has left K-line.
pub(crate) fn stopped(request: &[u8], frames: &[Vec<u8>]) -> bool {
    split(request).is_ok_and(|f| f.data == [0x82])
        && frames.iter().any(|r| layout(r).is_some_and(|(h, _)| r.get(h) == Some(&0xC2)))
}

/// A K-line request for the shared worker and the channel its result comes back on.
pub(crate) type KlineRequest = (Vec<u8>, std::sync::mpsc::SyncSender<Result<Vec<Vec<u8>>, String>>);

enum Owner {
    /// This session owns the vLinker (`--kline-vlinker-token`).
    Own { link: Link, state: KlineState },
    /// The CANdi worker owns the vLinker and switches it to K-line for each request.
    Shared(std::sync::mpsc::SyncSender<KlineRequest>),
}

/// K-line access to the vLinker for the firmware's KW2000 link.
pub struct KlineSession {
    owner: Owner,
}

impl KlineSession {
    pub fn start(token: &str, directory: &Path, workshop: bool) -> Result<Self, String> {
        if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid vLinker owner token".into());
        }
        let mut link = Link::open(token, directory)?;
        link.identify()?;
        for cmd in KLINE_SETUP {
            link.exact(cmd, "OK")?;
        }
        link.configured = true;
        let policy = if workshop { "workshop (read, DTC clear, actuator tests)" } else { "read-only" };
        link.record(serde_json::json!({"kline_setup_complete":true,"protocol":"ISO 14230 fast init (ATSP5)","pin":7,"policy":policy}))?;
        Ok(Self { owner: Owner::Own { link, state: KlineState::with_workshop(workshop) } })
    }

    pub(crate) fn shared(worker: std::sync::mpsc::SyncSender<KlineRequest>) -> Self {
        Self { owner: Owner::Shared(worker) }
    }

    pub fn exchange(&mut self, frame: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        match &mut self.owner {
            Owner::Own { link, state } => exchange_on(link, state, frame),
            Owner::Shared(worker) => {
                let (reply, result) = std::sync::mpsc::sync_channel(1);
                worker
                    .send((frame.to_vec(), reply))
                    .map_err(|_| "vLinker worker closed".to_string())?;
                // Covers a re-init (5.5 s session timeout + fast init) and a bus switch.
                result
                    .recv_timeout(Duration::from_secs(30))
                    .map_err(|_| "vLinker K-line request unanswered by the worker".to_string())?
            }
        }
    }
}

impl Drop for KlineSession {
    fn drop(&mut self) {
        if let Owner::Own { link, .. } = &mut self.owner {
            let (events, _unused) = std::sync::mpsc::sync_channel(1);
            link.cleanup(&events);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn splits_guest_frame_and_checks_checksum() {
        let f = [0x82, 0x41, 0xF1, 0x1A, 0x90, 0x00];
        let mut good = f.to_vec();
        good[5] = checksum(&f[..5]);
        let s = split(&good).unwrap();
        assert_eq!((s.format, s.target, s.source, s.data), (0x82, 0x41, 0xF1, &[0x1A, 0x90][..]));
        good[5] ^= 1;
        assert!(split(&good).is_err());
        assert!(split(&[0x02, 0x1A, 0x90, 0xAC]).is_err());
    }

    #[test]
    fn length_byte_form_is_supported() {
        let mut f = vec![0x80, 0x41, 0xF1, 0x01, 0x3E];
        f.push(checksum(&f));
        assert_eq!(split(&f).unwrap().data, &[0x3E]);
    }

    #[test]
    fn silent_module_init_is_not_repeated() {
        let frame = |target: u8, data: &[u8]| {
            let mut f = vec![0x80 | data.len() as u8, target, 0xF1];
            f.extend_from_slice(data);
            f.push(checksum(&f));
            f
        };
        let mut state = KlineState::default();
        assert_eq!(state.recently_silent(&frame(0x28, &[0x81])), None);
        state.silent.insert(0x28, std::time::Instant::now());
        // Another init to the silent ESP is answered at once, without the bus.
        assert_eq!(state.recently_silent(&frame(0x28, &[0x81])), Some(0x28));
        // Other modules and other requests still go to the car.
        assert_eq!(state.recently_silent(&frame(0x41, &[0x81])), None);
        assert_eq!(state.recently_silent(&frame(0x28, &[0x1A, 0x90])), None);
        // A bus switch keeps the memory of silent modules.
        state.reset_session();
        assert_eq!(state.recently_silent(&frame(0x28, &[0x81])), Some(0x28));
        // After RETRY_SILENT the module is tried again.
        state.silent.insert(0x28, std::time::Instant::now() - RETRY_SILENT - Duration::from_millis(1));
        assert_eq!(state.recently_silent(&frame(0x28, &[0x81])), None);
    }

    #[test]
    fn workshop_policy_adds_clear_and_actuator_tests_only() {
        for data in [&[0x14, 0xFF, 0x00][..], &[0x30, 0x10, 0x07, 0x01], &[0x31, 0x01], &[0x32, 0x01], &[0x33, 0x01]] {
            assert!(!read_only(data) && workshop(data), "{data:02X?}");
        }
        // Reprogramming, security and session changes stay out in every mode.
        for data in [
            &[0x27, 0x01][..], &[0x2E, 0x90, 0x00], &[0x3B, 0x90, 0x00], &[0x34, 0x00], &[0x35, 0x00],
            &[0x36, 0x01], &[0x37], &[0x10, 0x85], &[0x10, 0x86], &[0x11, 0x01], &[0x30], &[0x31],
        ] {
            assert!(!read_only(data) && !workshop(data), "{data:02X?}");
        }
    }

    #[test]
    fn read_only_policy() {
        assert!(read_only(&[0x1A, 0x90]));
        assert!(read_only(&[0x3E]));
        assert!(read_only(&[0x81]));
        assert!(!read_only(&[0x27, 0x01]));
        assert!(!read_only(&[0x14, 0xFF, 0x00]));
        assert!(!read_only(&[0x31, 0x01]));
        assert!(!read_only(&[0x10, 0x85]));
        assert!(!read_only(&[0x3B, 0x90]));
    }

    #[test]
    fn reply_adds_missing_checksum_and_filters_other_modules() {
        let got = parse_reply(
            &lines(&["BUS INIT: ...OK", "81 F1 41 7E", "81 F1 11 7E", "NO DATA"]),
            0xF1,
            0x41,
            false,
        )
        .unwrap();
        assert_eq!(got, vec![vec![0x81, 0xF1, 0x41, 0x7E, 0x31]]);
    }

    #[test]
    fn reply_keeps_shown_checksum_and_skips_pending() {
        let got = parse_reply(
            &lines(&["83 F1 41 7F 1A 78 C6", "82 F1 41 5A 90 9E"]),
            0xF1,
            0x41,
            false,
        )
        .unwrap();
        assert_eq!(got, vec![vec![0x82, 0xF1, 0x41, 0x5A, 0x90, 0x9E]]);
    }

    #[test]
    fn key_bytes_from_elm() {
        assert_eq!(key_bytes(&lines(&["1:6B 2:8F "])), Some((0x6B, 0x8F)));
        assert_eq!(key_bytes(&lines(&["1:-- 2:--"])), None);
    }

    #[test]
    fn status_lines_give_no_frame() {
        for s in ["NO DATA", "BUS INIT: ...ERROR", "?", "UNABLE TO CONNECT", "STOPPED"] {
            assert!(parse_reply(&lines(&[s]), 0xF1, 0x41, false).unwrap().is_empty());
        }
    }
}
