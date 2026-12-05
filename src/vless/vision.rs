//! 100% Safe `xtls-rprx-vision` implementation (`VisionBypassTransport` + `VisionStream`):
//!
//! Replaces Go's `reflect + unsafe.Pointer` struct-field intrusion (`vision.go` / `vision_utls.go`)
//! with an explicit half-duplex outer-record-framed transport carrier (`VisionBypassTransport`):
//! 1. Splits the raw outer `BoxStream` into independent read/write halves;
//! 2. Feeds the outer TLS (`rustls` / `rama-boring` `uTLS` / REALITY) or VLESS-Encryption layer
//!    strictly at outer record boundaries (`TlsRecord` 5-byte header + length, or `U16BeRecord`)
//!    so the outer crypto engine NEVER over-reads raw spliced bytes past `COMMAND_PADDING_DIRECT`;
//! 3. Supports independent half-duplex transition to zero-double-encryption direct raw splicing
//!    (`COMMAND_PADDING_DIRECT` = `2`) on inner TLS 1.3 `ApplicationData`, flushing the outer
//!    TLS/AEAD stream completely before switching write mode, with zero `unsafe` code.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use getrandom::getrandom;
use parking_lot::Mutex;
use sing::{AsyncStream, BoxStream, Socksaddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

pub const COMMAND_PADDING_CONTINUE: u8 = 0;
pub const COMMAND_PADDING_END: u8 = 1;
pub const COMMAND_PADDING_DIRECT: u8 = 2;

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;

const XRAY_READ_SCRATCH_SIZE: usize = 16384 + 512;
const BUFFER_RESHAPE_LIMIT: usize = 8192 - 21;

/// Outer record framing discipline enforced by [`VisionBypassTransport`] while the outer
/// TLS / VLESS-Encryption layer is active, preventing over-read past `COMMAND_PADDING_DIRECT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OuterRecordFraming {
    /// Standard TLS 1.2 / 1.3 record framing: 5-byte header (`[type, major, minor, len_hi, len_lo]`) + `len` bytes.
    TlsRecord,
    /// 2-byte big-endian length-prefixed AEAD record (`[len_hi, len_lo]` + `len` bytes, e.g. VLESS Encryption).
    U16BeLengthPrefixed,
    /// Stream cipher passthrough (1 ciphertext byte == 1 plaintext byte).
    StreamPassthrough,
}

struct VisionReadCore {
    raw_read: ReadHalf<BoxStream>,
    framing: OuterRecordFraming,
    staging: BytesMut,
    outer_frame_remaining: usize,
    vision_record_gate: bool,
    record_delivered_in_turn: bool,
    direct_read_active: bool,
}

impl VisionReadCore {
    fn poll_outer_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.direct_read_active {
            // Once direct read is active, outer TLS must not consume any further raw bytes.
            return Poll::Ready(Ok(()));
        }
        if self.vision_record_gate && self.record_delivered_in_turn {
            // Yield back after delivering one complete outer record so `VisionStream` can inspect
            // its decrypted Vision header (and activate `direct_read` on `COMMAND_PADDING_DIRECT`)
            // before the outer TLS engine attempts to deframe a subsequent raw spliced record.
            // Schedule wakeup in case the completed outer record was a 0-plaintext control message
            // (e.g., TLS 1.3 NewSessionTicket).
            self.record_delivered_in_turn = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        loop {
            match self.framing {
                OuterRecordFraming::StreamPassthrough => {
                    if !self.staging.is_empty() {
                        let n = buf.remaining().min(self.staging.len());
                        buf.put_slice(&self.staging[..n]);
                        self.staging.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut self.raw_read).poll_read(cx, buf);
                }
                OuterRecordFraming::TlsRecord => {
                    if self.outer_frame_remaining > 0 && !self.staging.is_empty() {
                        let avail = self.outer_frame_remaining.min(self.staging.len());
                        let take = buf.remaining().min(avail);
                        buf.put_slice(&self.staging[..take]);
                        self.staging.advance(take);
                        self.outer_frame_remaining -= take;
                        if self.outer_frame_remaining == 0 && self.vision_record_gate {
                            self.record_delivered_in_turn = true;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if self.outer_frame_remaining == 0 && self.staging.len() >= 5 {
                        let rec_len =
                            u16::from_be_bytes([self.staging[3], self.staging[4]]) as usize;
                        self.outer_frame_remaining = 5 + rec_len;
                        continue;
                    }
                }
                OuterRecordFraming::U16BeLengthPrefixed => {
                    if self.outer_frame_remaining > 0 && !self.staging.is_empty() {
                        let avail = self.outer_frame_remaining.min(self.staging.len());
                        let take = buf.remaining().min(avail);
                        buf.put_slice(&self.staging[..take]);
                        self.staging.advance(take);
                        self.outer_frame_remaining -= take;
                        if self.outer_frame_remaining == 0 && self.vision_record_gate {
                            self.record_delivered_in_turn = true;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if self.outer_frame_remaining == 0 && self.staging.len() >= 2 {
                        let rec_len =
                            u16::from_be_bytes([self.staging[0], self.staging[1]]) as usize;
                        self.outer_frame_remaining = 2 + rec_len;
                        continue;
                    }
                }
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.raw_read).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if !self.staging.is_empty() {
                            let take = buf.remaining().min(self.staging.len());
                            buf.put_slice(&self.staging[..take]);
                            self.staging.advance(take);
                            self.outer_frame_remaining =
                                self.outer_frame_remaining.saturating_sub(take);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    self.staging.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_direct_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.staging.is_empty() {
            let n = buf.remaining().min(self.staging.len());
            buf.put_slice(&self.staging[..n]);
            self.staging.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.raw_read).poll_read(cx, buf)
    }
}

struct VisionWriteCore {
    raw_write: WriteHalf<BoxStream>,
}

/// Handle held by [`VisionStream`] to switch read and write halves independently to direct splice mode.
#[derive(Clone)]
pub struct VisionBypassHandle {
    read_core: Arc<Mutex<VisionReadCore>>,
    write_core: Arc<Mutex<VisionWriteCore>>,
    direct_read_switched: Arc<AtomicBool>,
    direct_write_switched: Arc<AtomicBool>,
}

impl VisionBypassHandle {
    pub fn enable_vision_record_gate(&self) {
        let mut guard = self.read_core.lock();
        guard.vision_record_gate = true;
        guard.record_delivered_in_turn = false;
    }

    pub fn allow_next_outer_record(&self) {
        self.read_core.lock().record_delivered_in_turn = false;
    }

    pub fn activate_direct_read(&self) {
        self.read_core.lock().direct_read_active = true;
        self.direct_read_switched.store(true, Ordering::Release);
    }

    pub fn activate_direct_write(&self) {
        self.direct_write_switched.store(true, Ordering::Release);
    }

    pub fn is_direct_read_active(&self) -> bool {
        self.direct_read_switched.load(Ordering::Acquire)
    }

    pub fn is_direct_write_active(&self) -> bool {
        self.direct_write_switched.load(Ordering::Acquire)
    }

    fn poll_direct_read(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.read_core.lock().poll_direct_read(cx, buf)
    }

    fn poll_direct_write(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut guard = self.write_core.lock();
        Pin::new(&mut guard.raw_write).poll_write(cx, buf)
    }

    fn poll_direct_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.write_core.lock();
        Pin::new(&mut guard.raw_write).poll_flush(cx)
    }

    fn poll_direct_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.write_core.lock();
        Pin::new(&mut guard.raw_write).poll_shutdown(cx)
    }
}

/// Outer stream passed into the TLS (`rustls` / `rama-boring` / REALITY) or VLESS-Encryption connector/acceptor.
pub struct VisionOuterCarrier {
    read_core: Arc<Mutex<VisionReadCore>>,
    write_core: Arc<Mutex<VisionWriteCore>>,
    local: Socksaddr,
    remote: Socksaddr,
}

impl AsyncRead for VisionOuterCarrier {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.read_core.lock().poll_outer_read(cx, buf)
    }
}

impl AsyncWrite for VisionOuterCarrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.write_core.lock();
        Pin::new(&mut guard.raw_write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.write_core.lock();
        Pin::new(&mut guard.raw_write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.write_core.lock();
        Pin::new(&mut guard.raw_write).poll_shutdown(cx)
    }
}

impl AsyncStream for VisionOuterCarrier {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote.clone())
    }
}

/// Factory pairing a [`VisionOuterCarrier`] (for the outer TLS/encryption layer) with its [`VisionBypassHandle`].
pub struct VisionBypassTransport;

impl VisionBypassTransport {
    pub fn wrap(
        raw: BoxStream,
        framing: OuterRecordFraming,
    ) -> (VisionOuterCarrier, VisionBypassHandle) {
        let local = raw.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let remote = raw.remote_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (raw_read, raw_write) = tokio::io::split(raw);
        let read_core = Arc::new(Mutex::new(VisionReadCore {
            raw_read,
            framing,
            staging: BytesMut::with_capacity(16384),
            outer_frame_remaining: 0,
            vision_record_gate: false,
            record_delivered_in_turn: false,
            direct_read_active: false,
        }));
        let write_core = Arc::new(Mutex::new(VisionWriteCore { raw_write }));
        let handle = VisionBypassHandle {
            read_core: Arc::clone(&read_core),
            write_core: Arc::clone(&write_core),
            direct_read_switched: Arc::new(AtomicBool::new(false)),
            direct_write_switched: Arc::new(AtomicBool::new(false)),
        };
        let carrier = VisionOuterCarrier {
            read_core,
            write_core,
            local,
            remote,
        };
        (carrier, handle)
    }
}

/// Safe async XTLS Vision stream (`vless/vision.go:VisionConn` parity).
pub struct VisionStream<S> {
    inner: S,
    bypass: Option<VisionBypassHandle>,
    user_uuid: [u8; 16],

    // Shared inner-TLS detection state
    is_tls: bool,
    packets_to_filter: usize,
    is_tls12_or_above: bool,
    remaining_server_hello: i32,
    cipher_suite: u16,
    enable_xtls: bool,
    can_splice: bool,

    // Read state
    within_padding_buffers: bool,
    remaining_content: isize,
    remaining_padding: isize,
    current_command: u8,
    padding_header: [u8; 5],
    padding_header_len: usize,
    direct_read: bool,
    plain_out: BytesMut,

    // Write state
    is_padding: bool,
    write_uuid: bool,
    switch_to_direct_after_flush: bool,
    flushing_final_outer_record: bool,
    direct_write: bool,
    write_out: BytesMut,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, user_uuid: [u8; 16], bypass: Option<VisionBypassHandle>) -> Self {
        if let Some(ref b) = bypass {
            b.enable_vision_record_gate();
        }
        let can_splice = bypass.is_some();
        Self {
            inner,
            bypass,
            user_uuid,
            is_tls: false,
            packets_to_filter: 8,
            is_tls12_or_above: false,
            remaining_server_hello: -1,
            cipher_suite: 0,
            enable_xtls: false,
            can_splice,
            within_padding_buffers: true,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            padding_header: [0u8; 5],
            padding_header_len: 0,
            direct_read: false,
            plain_out: BytesMut::with_capacity(16384),
            is_padding: true,
            write_uuid: true,
            switch_to_direct_after_flush: false,
            flushing_final_outer_record: false,
            direct_write: false,
            write_out: BytesMut::new(),
        }
    }

    pub fn is_direct_read(&self) -> bool {
        self.direct_read
    }

    pub fn is_direct_write(&self) -> bool {
        self.direct_write
    }

    fn filter_tls(&mut self, chunks: &[&[u8]]) {
        for buffer in chunks {
            if self.packets_to_filter == 0 {
                break;
            }
            self.packets_to_filter -= 1;
            if buffer.len() > 6 {
                if buffer[0] == 22 && buffer[1] == 3 && buffer[2] == 3 {
                    self.is_tls = true;
                    if buffer[5] == 2 {
                        self.is_tls12_or_above = true;
                        self.remaining_server_hello =
                            (((buffer[3] as i32) << 8) | (buffer[4] as i32)) + 5;
                        if buffer.len() >= 79 && self.remaining_server_hello >= 79 {
                            let session_id_len = buffer[43] as usize;
                            if buffer.len() >= 43 + session_id_len + 3 {
                                let cs_hi = buffer[43 + session_id_len + 1] as u16;
                                let cs_lo = buffer[43 + session_id_len + 2] as u16;
                                self.cipher_suite = (cs_hi << 8) | cs_lo;
                            }
                        }
                    }
                } else if buffer[..2] == TLS_CLIENT_HANDSHAKE_START && buffer[5] == 1 {
                    self.is_tls = true;
                }
            }

            if self.remaining_server_hello > 0 {
                let end = (self.remaining_server_hello as usize).min(buffer.len());
                self.remaining_server_hello -= end as i32;
                if contains_subslice(&buffer[..end], &TLS13_SUPPORTED_VERSIONS) {
                    if is_tls13_vision_cipher(self.cipher_suite) {
                        self.enable_xtls = true;
                    }
                    self.packets_to_filter = 0;
                    return;
                } else if self.remaining_server_hello == 0 {
                    self.packets_to_filter = 0;
                    return;
                }
            }
        }
    }

    fn pad_chunk_self(&mut self, content: &[u8], command: u8) {
        let content_len = content.len();
        let padding_len = if content_len < 900 && self.is_tls {
            random_below(500) + 900 - content_len
        } else {
            random_below(256)
        };
        let uuid_extra = if self.write_uuid { 16 } else { 0 };
        self.write_out
            .reserve(uuid_extra + 5 + content_len + padding_len);
        if self.write_uuid {
            self.write_out.extend_from_slice(&self.user_uuid);
            self.write_uuid = false;
        }
        self.write_out.extend_from_slice(&[
            command,
            (content_len >> 8) as u8,
            content_len as u8,
            (padding_len >> 8) as u8,
            padding_len as u8,
        ]);
        self.write_out.extend_from_slice(content);
        if padding_len > 0 {
            let start = self.write_out.len();
            self.write_out.resize(start + padding_len, 0);
            let _ = getrandom(&mut self.write_out[start..]);
        }
    }

    fn unpad(&mut self, buffer: &[u8]) -> Vec<Vec<u8>> {
        let mut idx = 0usize;
        if self.remaining_content == -1 && self.remaining_padding == -1 {
            if buffer.len() >= 21 && buffer[..16] == self.user_uuid {
                idx = 16;
                self.remaining_content = 0;
                self.remaining_padding = 0;
                self.current_command = COMMAND_PADDING_CONTINUE;
            } else {
                return vec![buffer.to_vec()];
            }
        }

        let mut chunks = Vec::new();
        while idx < buffer.len() {
            if self.remaining_content <= 0 && self.remaining_padding <= 0 {
                if self.current_command == COMMAND_PADDING_END
                    || self.current_command == COMMAND_PADDING_DIRECT
                {
                    chunks.push(buffer[idx..].to_vec());
                    break;
                }
                let take_hdr =
                    (self.padding_header.len() - self.padding_header_len).min(buffer.len() - idx);
                self.padding_header[self.padding_header_len..self.padding_header_len + take_hdr]
                    .copy_from_slice(&buffer[idx..idx + take_hdr]);
                self.padding_header_len += take_hdr;
                idx += take_hdr;
                if self.padding_header_len < self.padding_header.len() {
                    break;
                }
                self.padding_header_len = 0;
                self.current_command = self.padding_header[0];
                self.remaining_content =
                    (((self.padding_header[1] as usize) << 8) | (self.padding_header[2] as usize))
                        as isize;
                self.remaining_padding =
                    (((self.padding_header[3] as usize) << 8) | (self.padding_header[4] as usize))
                        as isize;
            } else if self.remaining_content > 0 {
                let take = (self.remaining_content as usize).min(buffer.len() - idx);
                chunks.push(buffer[idx..idx + take].to_vec());
                self.remaining_content -= take as isize;
                idx += take;
            } else {
                let take = (self.remaining_padding as usize).min(buffer.len() - idx);
                self.remaining_padding -= take as isize;
                idx += take;
            }
        }
        chunks
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain_out.is_empty() {
                let n = buf.remaining().min(this.plain_out.len());
                buf.put_slice(&this.plain_out[..n]);
                this.plain_out.advance(n);
                return Poll::Ready(Ok(()));
            }

            if this.direct_read {
                if let Some(bypass) = &this.bypass {
                    return bypass.poll_direct_read(cx, buf);
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            if let Some(bypass) = &this.bypass {
                bypass.allow_next_outer_record();
            }
            let mut scratch = [0u8; XRAY_READ_SCRATCH_SIZE];
            let mut rb = ReadBuf::new(&mut scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    if this.within_padding_buffers || this.packets_to_filter > 0 {
                        let unpacked = this.unpad(filled);
                        if this.remaining_content == 0 && this.remaining_padding == 0 {
                            match this.current_command {
                                COMMAND_PADDING_END => {
                                    this.within_padding_buffers = false;
                                    this.remaining_content = -1;
                                    this.remaining_padding = -1;
                                }
                                COMMAND_PADDING_DIRECT => {
                                    this.within_padding_buffers = false;
                                    this.direct_read = true;
                                    if let Some(bypass) = &this.bypass {
                                        bypass.activate_direct_read();
                                    }
                                }
                                COMMAND_PADDING_CONTINUE => {
                                    this.within_padding_buffers = true;
                                }
                                other => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("vision: unknown command {other}"),
                                    )));
                                }
                            }
                        } else {
                            this.within_padding_buffers =
                                this.remaining_content > 0 || this.remaining_padding > 0;
                        }

                        if this.packets_to_filter > 0 {
                            let refs: Vec<&[u8]> = unpacked.iter().map(|v| v.as_slice()).collect();
                            this.filter_tls(&refs);
                        }
                        for part in unpacked {
                            if !part.is_empty() {
                                this.plain_out.extend_from_slice(&part);
                            }
                        }
                    } else {
                        if this.packets_to_filter > 0 {
                            this.filter_tls(&[filled]);
                        }
                        this.plain_out.extend_from_slice(filled);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> VisionStream<S> {
    fn poll_drain_outer_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_out.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision outer write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.flushing_final_outer_record {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.flushing_final_outer_record = false;
                    if self.switch_to_direct_after_flush {
                        self.switch_to_direct_after_flush = false;
                        self.direct_write = true;
                        if let Some(bypass) = &self.bypass {
                            bypass.activate_direct_write();
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.poll_drain_outer_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        if this.direct_write {
            if let Some(bypass) = &this.bypass {
                return bypass.poll_direct_write(cx, buf);
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if this.packets_to_filter > 0 {
            this.filter_tls(&[buf]);
        }

        if this.is_padding {
            let input_len = buf.len();
            let is_complete = is_complete_tls_app_data_record(buf);
            let slices = reshape_buffer(buf);
            let mut switch_direct = false;

            for (i, part) in slices.iter().enumerate() {
                let is_last = i + 1 == slices.len();
                if this.is_tls
                    && part.len() > 6
                    && part[..3] == TLS_APPLICATION_DATA_START
                    && is_complete
                {
                    if this.enable_xtls && this.can_splice {
                        switch_direct = true;
                    }
                    this.is_padding = false;
                    let cmd = if is_last {
                        if switch_direct {
                            COMMAND_PADDING_DIRECT
                        } else {
                            COMMAND_PADDING_END
                        }
                    } else {
                        COMMAND_PADDING_CONTINUE
                    };
                    this.pad_chunk_self(part, cmd);
                    continue;
                } else if !this.is_tls12_or_above && this.packets_to_filter <= 1 {
                    this.is_padding = false;
                    this.pad_chunk_self(part, COMMAND_PADDING_END);
                    // Remaining slices (if any) follow unpadded in the same write!
                    for rest in &slices[i + 1..] {
                        this.write_out.extend_from_slice(rest);
                    }
                    break;
                }

                let cmd = if is_last && !this.is_padding {
                    if switch_direct {
                        COMMAND_PADDING_DIRECT
                    } else {
                        COMMAND_PADDING_END
                    }
                } else {
                    COMMAND_PADDING_CONTINUE
                };
                this.pad_chunk_self(part, cmd);
            }

            if switch_direct {
                this.switch_to_direct_after_flush = true;
                this.flushing_final_outer_record = true;
            }
            let _ = this.poll_drain_outer_pending(cx)?;
            return Poll::Ready(Ok(input_len));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain_outer_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if this.direct_write
            && let Some(bypass) = &this.bypass
        {
            return bypass.poll_direct_flush(cx);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain_outer_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if this.direct_write
            && let Some(bypass) = &this.bypass
        {
            return bypass.poll_direct_shutdown(cx);
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncStream for VisionStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

fn is_tls13_vision_cipher(cs: u16) -> bool {
    matches!(cs, 0x1301..=0x1304) && cs != TLS_AES_128_CCM_8_SHA256
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn random_below(bound: usize) -> usize {
    if bound <= 1 {
        return 0;
    }
    let mut b = [0u8; 2];
    let _ = getrandom(&mut b);
    (u16::from_be_bytes(b) as usize) % bound
}

pub fn reshape_buffer(mut b: &[u8]) -> Vec<&[u8]> {
    if b.len() < BUFFER_RESHAPE_LIMIT {
        return vec![b];
    }
    let mut out = Vec::new();
    while b.len() >= BUFFER_RESHAPE_LIMIT {
        let search_window = &b[..b.len().min(BUFFER_RESHAPE_LIMIT + 3)];
        let mut split_idx = rfind_subslice(search_window, &TLS_APPLICATION_DATA_START)
            .unwrap_or(0);
        if !(32..=BUFFER_RESHAPE_LIMIT).contains(&split_idx) {
            split_idx = 8192 / 2;
        }
        out.push(&b[..split_idx]);
        b = &b[split_idx..];
    }
    out.push(b);
    out
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|w| w == needle)
}

pub fn is_complete_tls_app_data_record(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let mut i = 0usize;
    while i < b.len() {
        if i + 5 > b.len() {
            return false;
        }
        if b[i] != 0x17 || b[i + 1] != 0x03 || b[i + 2] != 0x03 {
            return false;
        }
        let rec_len = ((b[i + 3] as usize) << 8) | (b[i + 4] as usize);
        if rec_len == 0 || i + 5 + rec_len > b.len() {
            return false;
        }
        i += 5 + rec_len;
    }
    true
}
