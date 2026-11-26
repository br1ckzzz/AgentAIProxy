#![deny(unsafe_code)]

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::DpiStrategy;

/// Maximum TLS plaintext/handshake record size we buffer for ClientHello inspection (16 KiB + slack).
const MAX_TLS_CLIENT_HELLO_RECORD: usize = 16 * 1024 + 2048;

/// Location of the TLS SNI hostname inside a ClientHello TLS record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniLocation {
    pub host: String,
    pub ext_offset: usize,
    pub name_offset: usize,
    pub name_len: usize,
    pub split_offset: usize,
}

/// Pure-Rust TLS 1.2/1.3 ClientHello inspector.
pub struct TlsClientHelloInspector;

impl TlsClientHelloInspector {
    /// Inspects a TLS Handshake record containing a ClientHello and locates its SNI extension.
    pub fn find_sni(record: &[u8]) -> Option<SniLocation> {
        let record_len = parse_tls_handshake_record_len(record)?;
        let payload_end = 5usize.checked_add(record_len)?;
        let mut pos = 5usize;

        // Handshake header: 1-byte type (0x01 = ClientHello) + 3-byte big-endian length.
        if *record.get(pos)? != 0x01 {
            return None;
        }
        let hs_len = ((*record.get(pos + 1)? as usize) << 16)
            | ((*record.get(pos + 2)? as usize) << 8)
            | (*record.get(pos + 3)? as usize);
        pos = pos.checked_add(4)?;
        let hs_end = pos.checked_add(hs_len)?.min(payload_end);

        // ClientHello: legacy_version (2) + random (32).
        pos = pos.checked_add(34)?;
        if pos > hs_end {
            return None;
        }

        // Legacy session ID.
        let sid_len = *record.get(pos)? as usize;
        pos = pos.checked_add(1)?.checked_add(sid_len)?;
        if pos > hs_end {
            return None;
        }

        // Cipher suites.
        let cs_len = read_u16_be(record, pos)? as usize;
        pos = pos.checked_add(2)?.checked_add(cs_len)?;
        if pos > hs_end {
            return None;
        }

        // Compression methods.
        let comp_len = *record.get(pos)? as usize;
        pos = pos.checked_add(1)?.checked_add(comp_len)?;
        if pos >= hs_end {
            return None;
        }

        // Extensions block.
        let exts_len = read_u16_be(record, pos)? as usize;
        pos = pos.checked_add(2)?;
        let exts_end = pos.checked_add(exts_len)?.min(hs_end);

        while pos + 4 <= exts_end {
            let ext_offset = pos;
            let ext_type = read_u16_be(record, pos)?;
            let ext_len = read_u16_be(record, pos + 2)? as usize;
            pos = pos.checked_add(4)?;
            let ext_data_end = pos.checked_add(ext_len)?;
            if ext_data_end > exts_end {
                return None;
            }

            if ext_type == 0x0000 && ext_len >= 2 {
                let list_len = read_u16_be(record, pos)? as usize;
                let mut sni_pos = pos.checked_add(2)?;
                let sni_end = sni_pos.checked_add(list_len)?.min(ext_data_end);

                while sni_pos + 3 <= sni_end {
                    let name_type = *record.get(sni_pos)?;
                    let name_len = read_u16_be(record, sni_pos + 1)? as usize;
                    sni_pos = sni_pos.checked_add(3)?;
                    let name_end = sni_pos.checked_add(name_len)?;
                    if name_end > sni_end {
                        return None;
                    }

                    if name_type == 0x00 && name_len > 0 {
                        let host = std::str::from_utf8(&record[sni_pos..name_end])
                            .ok()?
                            .to_string();
                        let split_offset = compute_sni_split_offset(sni_pos, name_len, payload_end);
                        return Some(SniLocation {
                            host,
                            ext_offset,
                            name_offset: sni_pos,
                            name_len,
                            split_offset,
                        });
                    }
                    sni_pos = name_end;
                }
            }

            pos = ext_data_end;
        }

        None
    }
}

fn parse_tls_handshake_record_len(record: &[u8]) -> Option<usize> {
    if record.len() < 5 {
        return None;
    }
    if record[0] != 0x16 || record[1] != 0x03 || record[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record_len == 0 || record.len() < 5usize.checked_add(record_len)? {
        return None;
    }
    Some(record_len)
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let hi = *buf.get(offset)?;
    let lo = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([hi, lo]))
}

fn compute_sni_split_offset(name_offset: usize, name_len: usize, payload_end: usize) -> usize {
    if payload_end <= 7 {
        return name_offset;
    }
    let candidate = if name_len >= 2 {
        name_offset + (name_len / 2)
    } else {
        name_offset
    };
    candidate.max(6).min(payload_end - 1)
}

/// Splits a single ClientHello TLS record into two valid TLS records at mid-SNI.
pub fn split_tls_record_at_sni(record: &[u8]) -> Option<Vec<u8>> {
    let loc = TlsClientHelloInspector::find_sni(record)?;
    let record_len = parse_tls_handshake_record_len(record)?;
    let payload_end = 5usize.checked_add(record_len)?;
    if loc.split_offset <= 5 || loc.split_offset >= payload_end {
        return None;
    }

    let payload = &record[5..payload_end];
    let split_at = loc.split_offset - 5;
    let first = &payload[..split_at];
    let second = &payload[split_at..];
    if first.is_empty() || second.is_empty() {
        return None;
    }

    let first_len = u16::try_from(first.len()).ok()?;
    let second_len = u16::try_from(second.len()).ok()?;

    let mut out = Vec::with_capacity(record.len() + 5);
    out.extend_from_slice(&[0x16, record[1], record[2]]);
    out.extend_from_slice(&first_len.to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(&[0x16, record[1], record[2]]);
    out.extend_from_slice(&second_len.to_be_bytes());
    out.extend_from_slice(second);
    out.extend_from_slice(&record[payload_end..]);
    Some(out)
}

/// Splits a ClientHello TLS record into multiple TLS records of at most `chunk_size` payload bytes.
pub fn split_tls_record_chunks(record: &[u8], chunk_size: usize) -> Option<Vec<u8>> {
    if chunk_size == 0 {
        return None;
    }
    let record_len = parse_tls_handshake_record_len(record)?;
    let payload_end = 5usize.checked_add(record_len)?;
    let payload = &record[5..payload_end];

    let num_chunks = payload.len().div_ceil(chunk_size);
    let extra_headers = num_chunks.checked_mul(5)?;
    let mut out = Vec::with_capacity(record.len().saturating_add(extra_headers));

    for chunk in payload.chunks(chunk_size) {
        let len = u16::try_from(chunk.len()).ok()?;
        out.extend_from_slice(&[0x16, record[1], record[2]]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&record[payload_end..]);
    Some(out)
}

/// Pads a raw DNS query packet to a multiple of `block_size` bytes using RFC 8467 EDNS0 Padding.
pub fn pad_dns_edns0(packet: &[u8], block_size: usize) -> Vec<u8> {
    if packet.len() < 12 || block_size <= 1 {
        return packet.to_vec();
    }

    let arcount = u16::from_be_bytes([packet[10], packet[11]]);
    if let Some((opt_rdlen_off, opt_end)) = find_existing_opt_rr(packet) {
        let existing_rdlen = match read_u16_be(packet, opt_rdlen_off) {
            Some(v) => v as usize,
            None => return packet.to_vec(),
        };
        // Adding EDNS0 Padding option (4-byte option header + pad_len zero bytes).
        let min_len = packet.len() + 4;
        let rem = min_len % block_size;
        let pad_len = if rem == 0 { 0 } else { block_size - rem };
        let Ok(pad_len_u16) = u16::try_from(pad_len) else {
            return packet.to_vec();
        };
        let Ok(new_rdlen) = u16::try_from(existing_rdlen.saturating_add(4 + pad_len)) else {
            return packet.to_vec();
        };

        let mut out = Vec::with_capacity(packet.len() + 4 + pad_len);
        out.extend_from_slice(&packet[..opt_end]);
        out[opt_rdlen_off..opt_rdlen_off + 2].copy_from_slice(&new_rdlen.to_be_bytes());
        out.extend_from_slice(&12u16.to_be_bytes()); // EDNS0 Option Code 12 (Padding)
        out.extend_from_slice(&pad_len_u16.to_be_bytes());
        out.resize(out.len() + pad_len, 0u8);
        out.extend_from_slice(&packet[opt_end..]);
        return out;
    }

    let Some(new_arcount) = arcount.checked_add(1) else {
        return packet.to_vec();
    };
    // Fresh OPT RR (11 bytes) + Padding option header (4 bytes) = 15 bytes overhead.
    let min_len = packet.len() + 15;
    let rem = min_len % block_size;
    let pad_len = if rem == 0 { 0 } else { block_size - rem };
    let Ok(pad_len_u16) = u16::try_from(pad_len) else {
        return packet.to_vec();
    };
    let Ok(rdlen) = u16::try_from(4usize + pad_len) else {
        return packet.to_vec();
    };

    let mut out = Vec::with_capacity(packet.len() + 15 + pad_len);
    out.extend_from_slice(packet);
    out[10..12].copy_from_slice(&new_arcount.to_be_bytes());
    out.push(0x00); // Root domain name
    out.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT (41)
    out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Ext RCODE / EDNS0 version / flags
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&12u16.to_be_bytes()); // Option code 12 = Padding (RFC 7830)
    out.extend_from_slice(&pad_len_u16.to_be_bytes());
    out.resize(out.len() + pad_len, 0u8);
    out
}

fn find_existing_opt_rr(packet: &[u8]) -> Option<(usize, usize)> {
    let qdcount = read_u16_be(packet, 4)? as usize;
    let ancount = read_u16_be(packet, 6)? as usize;
    let nscount = read_u16_be(packet, 8)? as usize;
    let arcount = read_u16_be(packet, 10)? as usize;
    if arcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }

    for _ in 0..(ancount + nscount) {
        pos = skip_dns_rr(packet, pos)?;
    }

    for _ in 0..arcount {
        let name_end = skip_dns_name(packet, pos)?;
        let rr_type = read_u16_be(packet, name_end)?;
        let rdlen_off = name_end.checked_add(8)?;
        let rdlen = read_u16_be(packet, rdlen_off)? as usize;
        let rr_end = rdlen_off.checked_add(2)?.checked_add(rdlen)?;
        if rr_end > packet.len() {
            return None;
        }
        if rr_type == 41 {
            return Some((rdlen_off, rr_end));
        }
        pos = rr_end;
    }

    None
}

fn skip_dns_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        let len = *packet.get(pos)?;
        if (len & 0xC0) == 0xC0 {
            return pos.checked_add(2).filter(|&end| end <= packet.len());
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1)?;
        if len == 0 {
            return Some(pos);
        }
        pos = pos.checked_add(len as usize)?;
        if pos > packet.len() {
            return None;
        }
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
}

fn skip_dns_rr(packet: &[u8], pos: usize) -> Option<usize> {
    let name_end = skip_dns_name(packet, pos)?;
    let rdlen_off = name_end.checked_add(8)?;
    let rdlen = read_u16_be(packet, rdlen_off)? as usize;
    let end = rdlen_off.checked_add(2)?.checked_add(rdlen)?;
    if end > packet.len() {
        return None;
    }
    Some(end)
}

enum StreamState {
    Inspecting {
        buf: Vec<u8>,
    },
    Writing {
        segments: Vec<Vec<u8>>,
        seg_idx: usize,
        byte_offset: usize,
        need_flush: bool,
        delay_ms: u64,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    },
    PassThrough,
}

/// Async stream wrapper applying userspace TLS/TCP DPI desync on the initial ClientHello.
pub struct DpiDesyncStream<S> {
    inner: S,
    strategy: DpiStrategy,
    state: StreamState,
}

impl<S> DpiDesyncStream<S> {
    pub fn new(inner: S, strategy: DpiStrategy) -> Self {
        let state = match strategy {
            DpiStrategy::Off | DpiStrategy::ExternalPacketEngine { .. } => StreamState::PassThrough,
            _ => StreamState::Inspecting {
                buf: Vec::with_capacity(512),
            },
        };
        Self {
            inner,
            strategy,
            state,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

fn split_tls_records_into_segments(data: &[u8]) -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= data.len() {
        if data[pos] != 0x16 {
            break;
        }
        let rlen = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        let end = pos + 5 + rlen;
        if end > data.len() {
            break;
        }
        segments.push(data[pos..end].to_vec());
        pos = end;
    }
    if pos < data.len() {
        segments.push(data[pos..].to_vec());
    }
    if segments.is_empty() && !data.is_empty() {
        segments.push(data.to_vec());
    }
    segments
}

fn apply_strategy_segments(record: &[u8], strategy: &DpiStrategy) -> (Vec<Vec<u8>>, u64) {
    match strategy {
        DpiStrategy::Off | DpiStrategy::ExternalPacketEngine { .. } => (vec![record.to_vec()], 0),
        DpiStrategy::TlsRecordSplit => {
            if let Some(split) = split_tls_record_at_sni(record) {
                (split_tls_records_into_segments(&split), 0)
            } else {
                (vec![record.to_vec()], 0)
            }
        }
        DpiStrategy::TlsRecordMultiChunk { chunk_size } => {
            let size = (*chunk_size).max(1);
            if let Some(chunked) = split_tls_record_chunks(record, size) {
                (split_tls_records_into_segments(&chunked), 0)
            } else {
                (vec![record.to_vec()], 0)
            }
        }
        DpiStrategy::TcpMultiSplit { delay_ms } => {
            let mut cuts = Vec::new();
            if record.len() > 2 {
                cuts.push(2usize);
            }
            if let Some(loc) = TlsClientHelloInspector::find_sni(record) {
                if loc.split_offset > 2 && loc.split_offset < record.len() {
                    cuts.push(loc.split_offset);
                }
            } else if record.len() > 10 {
                cuts.push(record.len() / 2);
            }
            cuts.sort_unstable();
            cuts.dedup();
            let segments = slice_at_cuts(record, &cuts);
            (segments, (*delay_ms).min(50))
        }
        DpiStrategy::AutoCombo => {
            let transformed = split_tls_record_at_sni(record)
                .or_else(|| split_tls_record_chunks(record, 24))
                .unwrap_or_else(|| record.to_vec());
            let mut segments = split_tls_records_into_segments(&transformed);
            if let Some(first) = segments.first().cloned()
                && first.len() > 6
            {
                let mut expanded = Vec::with_capacity(segments.len() + 1);
                expanded.push(first[..2].to_vec());
                expanded.push(first[2..].to_vec());
                expanded.extend(segments.into_iter().skip(1));
                segments = expanded;
            }
            (segments, 1)
        }
    }
}

fn slice_at_cuts(data: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut prev = 0usize;
    for &cut in cuts {
        if cut > prev && cut < data.len() {
            segments.push(data[prev..cut].to_vec());
            prev = cut;
        }
    }
    if prev < data.len() {
        segments.push(data[prev..].to_vec());
    }
    if segments.is_empty() && !data.is_empty() {
        segments.push(data.to_vec());
    }
    segments
}

enum InspectionDecision {
    NeedMore,
    PassThroughRaw,
    CompleteTlsRecord(usize),
}

fn inspect_buffer(buf: &[u8]) -> InspectionDecision {
    if buf.is_empty() {
        return InspectionDecision::NeedMore;
    }
    if buf[0] != 0x16 {
        return InspectionDecision::PassThroughRaw;
    }
    if buf.len() >= 2 && buf[1] != 0x03 {
        return InspectionDecision::PassThroughRaw;
    }
    if buf.len() >= 3 && buf[2] > 0x04 {
        return InspectionDecision::PassThroughRaw;
    }
    if buf.len() < 5 {
        return InspectionDecision::NeedMore;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len == 0 || record_len > MAX_TLS_CLIENT_HELLO_RECORD {
        return InspectionDecision::PassThroughRaw;
    }
    if buf.len() >= 6 && buf[5] != 0x01 {
        return InspectionDecision::PassThroughRaw;
    }
    let total = 5 + record_len;
    if buf.len() >= total {
        InspectionDecision::CompleteTlsRecord(total)
    } else {
        InspectionDecision::NeedMore
    }
}

impl<S: AsyncWrite + Unpin> DpiDesyncStream<S> {
    fn start_writing(&mut self, segments: Vec<Vec<u8>>, delay_ms: u64) {
        if segments.is_empty() {
            self.state = StreamState::PassThrough;
        } else {
            self.state = StreamState::Writing {
                segments,
                seg_idx: 0,
                byte_offset: 0,
                need_flush: true,
                delay_ms,
                sleep: None,
            };
        }
    }

    fn poll_advance_writing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let StreamState::Writing {
                segments,
                seg_idx,
                byte_offset,
                need_flush,
                delay_ms,
                sleep,
            } = &mut self.state
            else {
                return Poll::Ready(Ok(()));
            };

            if let Some(timer) = sleep {
                match timer.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => *sleep = None,
                }
            }

            if *seg_idx >= segments.len() {
                self.state = StreamState::PassThrough;
                return Poll::Ready(Ok(()));
            }

            let seg = &segments[*seg_idx];
            while *byte_offset < seg.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &seg[*byte_offset..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "inner stream wrote 0 bytes",
                        )));
                    }
                    Poll::Ready(Ok(n)) => *byte_offset += n,
                }
            }

            if *need_flush {
                match Pin::new(&mut self.inner).poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => *need_flush = false,
                }
            }

            *seg_idx += 1;
            *byte_offset = 0;
            *need_flush = true;

            if *seg_idx < segments.len() && *delay_ms > 0 {
                let mut timer = Box::pin(tokio::time::sleep(Duration::from_millis(*delay_ms)));
                if timer.as_mut().poll(cx).is_pending() {
                    *sleep = Some(timer);
                    return Poll::Pending;
                }
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DpiDesyncStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DpiDesyncStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.state {
                StreamState::PassThrough => {
                    return Pin::new(&mut self.inner).poll_write(cx, data);
                }
                StreamState::Writing { .. } => match self.poll_advance_writing(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => continue,
                },
                StreamState::Inspecting { buf } => {
                    if data.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    buf.extend_from_slice(data);
                    match inspect_buffer(buf) {
                        InspectionDecision::NeedMore => {
                            return Poll::Ready(Ok(data.len()));
                        }
                        InspectionDecision::PassThroughRaw => {
                            let raw = std::mem::take(buf);
                            self.start_writing(vec![raw], 0);
                            if let Poll::Ready(Err(err)) = self.poll_advance_writing(cx) {
                                return Poll::Ready(Err(err));
                            }
                            return Poll::Ready(Ok(data.len()));
                        }
                        InspectionDecision::CompleteTlsRecord(record_end) => {
                            let full = std::mem::take(buf);
                            let (mut segments, delay_ms) =
                                apply_strategy_segments(&full[..record_end], &self.strategy);
                            if record_end < full.len() {
                                segments.push(full[record_end..].to_vec());
                            }
                            self.start_writing(segments, delay_ms);
                            if let Poll::Ready(Err(err)) = self.poll_advance_writing(cx) {
                                return Poll::Ready(Err(err));
                            }
                            return Poll::Ready(Ok(data.len()));
                        }
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.state {
            StreamState::Writing { .. } => match self.poll_advance_writing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            },
            StreamState::Inspecting { .. } | StreamState::PassThrough => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let StreamState::Inspecting { buf } = &mut self.state {
            let pending = std::mem::take(buf);
            self.start_writing(
                if pending.is_empty() {
                    Vec::new()
                } else {
                    vec![pending]
                },
                0,
            );
        }
        if matches!(self.state, StreamState::Writing { .. }) {
            match self.poll_advance_writing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
