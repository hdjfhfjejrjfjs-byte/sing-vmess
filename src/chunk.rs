//! Async & frame-oriented VMess body chunk reader/writer engines supporting all security types
//! (`none`, `zero`, `aes-128-cfb`, `aes-128-gcm`, `chacha20-poly1305`) and request options
//! (`ChunkStream`, `ChunkMasking`, `GlobalPadding`, `AuthenticatedLength`).

use std::io;

use bytes::{Buf, BytesMut};
use getrandom::getrandom;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{
    fnv1a_32, VmessAeadCipher, VmessAeadLengthCodec, VmessAesCfb, VmessStreamLengthCodec,
    AEAD_AES_128_GCM, AEAD_CHACHA20_POLY1305, CIPHER_OVERHEAD,
};
use crate::{
    REQUEST_OPTION_AUTHENTICATED_LENGTH, REQUEST_OPTION_CHUNK_MASKING,
    REQUEST_OPTION_CHUNK_STREAM, REQUEST_OPTION_GLOBAL_PADDING, SECURITY_TYPE_AES_128_GCM,
    SECURITY_TYPE_CHACHA20_POLY1305, SECURITY_TYPE_LEGACY, SECURITY_TYPE_NONE,
    SECURITY_TYPE_ZERO, WRITE_CHUNK_SIZE,
};

#[allow(clippy::large_enum_variant)]
pub enum BodyReaderEngine {
    Raw,
    NoneChunkStream(VmessStreamLengthCodec),
    NoneChunkAuth(VmessAeadLengthCodec),
    LegacyRaw(VmessAesCfb),
    LegacyChunk {
        cfb: VmessAesCfb,
        len_codec: VmessStreamLengthCodec,
    },
    AeadStream {
        len_codec: VmessStreamLengthCodec,
        body: VmessAeadCipher,
    },
    AeadAuth {
        len_codec: VmessAeadLengthCodec,
        body: VmessAeadCipher,
    },
}

impl BodyReaderEngine {
    pub fn new(
        existing_cfb: Option<VmessAesCfb>,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        key: &[u8; 16],
        nonce: &[u8; 16],
        security: u8,
        option: u8,
    ) -> io::Result<Self> {
        let use_chunk = (option & REQUEST_OPTION_CHUNK_STREAM) != 0;
        let use_masking = (option & REQUEST_OPTION_CHUNK_MASKING) != 0;
        let use_padding = (option & REQUEST_OPTION_GLOBAL_PADDING) != 0;
        let use_auth_len = (option & REQUEST_OPTION_AUTHENTICATED_LENGTH) != 0;
        let pad_nonce = use_padding.then_some(&nonce[..]);

        match security {
            SECURITY_TYPE_NONE | SECURITY_TYPE_ZERO => {
                if use_chunk {
                    if use_auth_len {
                        let lc = VmessAeadLengthCodec::new(
                            AEAD_AES_128_GCM,
                            request_key,
                            request_nonce,
                            pad_nonce,
                        )
                        .map_err(io::Error::other)?;
                        Ok(Self::NoneChunkAuth(lc))
                    } else {
                        Ok(Self::NoneChunkStream(VmessStreamLengthCodec::new(
                            use_masking,
                            use_padding,
                            nonce,
                        )))
                    }
                } else {
                    Ok(Self::Raw)
                }
            }
            SECURITY_TYPE_LEGACY => {
                let cfb = match existing_cfb {
                    Some(c) => c,
                    None => VmessAesCfb::new(key, nonce, true).map_err(io::Error::other)?,
                };
                if use_chunk {
                    Ok(Self::LegacyChunk {
                        cfb,
                        len_codec: VmessStreamLengthCodec::new(use_masking, use_padding, nonce),
                    })
                } else {
                    Ok(Self::LegacyRaw(cfb))
                }
            }
            SECURITY_TYPE_AES_128_GCM | SECURITY_TYPE_CHACHA20_POLY1305 => {
                let kind = if security == SECURITY_TYPE_AES_128_GCM {
                    AEAD_AES_128_GCM
                } else {
                    AEAD_CHACHA20_POLY1305
                };
                let body = VmessAeadCipher::new(kind, key, nonce).map_err(io::Error::other)?;
                if use_auth_len {
                    let len_codec =
                        VmessAeadLengthCodec::new(kind, request_key, request_nonce, pad_nonce)
                            .map_err(io::Error::other)?;
                    Ok(Self::AeadAuth { len_codec, body })
                } else {
                    let len_codec =
                        VmessStreamLengthCodec::new(use_masking, use_padding, nonce);
                    Ok(Self::AeadStream { len_codec, body })
                }
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported vmess security: {other}"),
            )),
        }
    }

    /// Reads one decoded VMess chunk (or raw chunk) from `stream`.
    /// Returns `Ok(None)` on clean EOF (including zero-length VMess EOF chunk).
    pub async fn read_chunk<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
    ) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Raw => {
                let mut tmp = vec![0u8; 16384];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(None);
                }
                tmp.truncate(n);
                Ok(Some(tmp))
            }
            Self::LegacyRaw(cfb) => {
                let mut tmp = vec![0u8; 16384];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(None);
                }
                tmp.truncate(n);
                cfb.xor_key_stream(&mut tmp);
                Ok(Some(tmp))
            }
            Self::NoneChunkStream(lc) => {
                let Some(wire_len) = read_u16_or_eof(stream).await? else {
                    return Ok(None);
                };
                let (data_len, padding_len, unmasked) = lc.decode_length(wire_len);
                read_plain_and_skip_padding(stream, data_len, padding_len, unmasked).await
            }
            Self::NoneChunkAuth(lc) => {
                let Some(in18) = read_18_or_eof(stream).await? else {
                    return Ok(None);
                };
                let (data_len, padding_len, raw) =
                    lc.decode_length(&in18).map_err(invalid_data_err)?;
                read_plain_and_skip_padding(stream, data_len, padding_len, raw).await
            }
            Self::LegacyChunk { cfb, len_codec } => {
                let mut hdr = [0u8; 2];
                if !read_exact_or_clean_eof(stream, &mut hdr).await? {
                    return Ok(None);
                }
                cfb.xor_key_stream(&mut hdr);
                let wire_len = u16::from_be_bytes(hdr);
                let (data_len, padding_len, unmasked) = len_codec.decode_length(wire_len);
                if data_len < 0 {
                    return Err(bad_length_err(unmasked, padding_len));
                }
                let data_len = data_len as usize;
                // In LegacyChunk, FNV1a-32(""""" == 4 bytes) is still present even on final empty chunk
                // when `data_len == 4` (checksum of 0 bytes)! If `data_len == 0`, return EOF.
                if data_len == 0 {
                    if padding_len > 0 {
                        let mut pad = vec![0u8; padding_len];
                        stream.read_exact(&mut pad).await?;
                        cfb.xor_key_stream(&mut pad);
                    }
                    return Ok(None);
                }
                let mut buf = vec![0u8; data_len + padding_len];
                stream.read_exact(&mut buf).await?;
                cfb.xor_key_stream(&mut buf);
                buf.truncate(data_len);
                if buf.len() < 4 {
                    return Err(invalid_data_err("vmess: invalid chunk checksum"));
                }
                let expected = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                if fnv1a_32(&buf[4..]) != expected {
                    return Err(invalid_data_err("vmess: invalid chunk checksum"));
                }
                let payload = buf.split_off(4);
                if payload.is_empty() {
                    return Ok(None);
                }
                Ok(Some(payload))
            }
            Self::AeadStream { len_codec, body } => {
                let Some(wire_len) = read_u16_or_eof(stream).await? else {
                    return Ok(None);
                };
                let (data_len, padding_len, unmasked) = len_codec.decode_length(wire_len);
                read_aead_and_skip_padding(stream, body, data_len, padding_len, unmasked).await
            }
            Self::AeadAuth { len_codec, body } => {
                let Some(in18) = read_18_or_eof(stream).await? else {
                    return Ok(None);
                };
                let (data_len, padding_len, raw) =
                    len_codec.decode_length(&in18).map_err(invalid_data_err)?;
                read_aead_and_skip_padding(stream, body, data_len, padding_len, raw).await
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum BodyWriterEngine {
    Raw,
    NoneChunkStream(VmessStreamLengthCodec),
    NoneChunkAuth(VmessAeadLengthCodec),
    LegacyRaw(VmessAesCfb),
    LegacyChunk {
        cfb: VmessAesCfb,
        len_codec: VmessStreamLengthCodec,
    },
    AeadStream {
        len_codec: VmessStreamLengthCodec,
        body: VmessAeadCipher,
    },
    AeadAuth {
        len_codec: VmessAeadLengthCodec,
        body: VmessAeadCipher,
    },
}

impl BodyWriterEngine {
    pub fn new(
        existing_cfb: Option<VmessAesCfb>,
        request_key: &[u8; 16],
        request_nonce: &[u8; 16],
        key: &[u8; 16],
        nonce: &[u8; 16],
        security: u8,
        option: u8,
    ) -> io::Result<Self> {
        let use_chunk = (option & REQUEST_OPTION_CHUNK_STREAM) != 0;
        let use_masking = (option & REQUEST_OPTION_CHUNK_MASKING) != 0;
        let use_padding = (option & REQUEST_OPTION_GLOBAL_PADDING) != 0;
        let use_auth_len = (option & REQUEST_OPTION_AUTHENTICATED_LENGTH) != 0;
        let pad_nonce = use_padding.then_some(&nonce[..]);

        match security {
            SECURITY_TYPE_NONE | SECURITY_TYPE_ZERO => {
                if use_chunk {
                    if use_auth_len {
                        let lc = VmessAeadLengthCodec::new(
                            AEAD_AES_128_GCM,
                            request_key,
                            request_nonce,
                            pad_nonce,
                        )
                        .map_err(io::Error::other)?;
                        Ok(Self::NoneChunkAuth(lc))
                    } else {
                        Ok(Self::NoneChunkStream(VmessStreamLengthCodec::new(
                            use_masking,
                            use_padding,
                            nonce,
                        )))
                    }
                } else {
                    Ok(Self::Raw)
                }
            }
            SECURITY_TYPE_LEGACY => {
                let cfb = match existing_cfb {
                    Some(c) => c,
                    None => VmessAesCfb::new(key, nonce, false).map_err(io::Error::other)?,
                };
                if use_chunk {
                    Ok(Self::LegacyChunk {
                        cfb,
                        len_codec: VmessStreamLengthCodec::new(use_masking, use_padding, nonce),
                    })
                } else {
                    Ok(Self::LegacyRaw(cfb))
                }
            }
            SECURITY_TYPE_AES_128_GCM | SECURITY_TYPE_CHACHA20_POLY1305 => {
                let kind = if security == SECURITY_TYPE_AES_128_GCM {
                    AEAD_AES_128_GCM
                } else {
                    AEAD_CHACHA20_POLY1305
                };
                let body = VmessAeadCipher::new(kind, key, nonce).map_err(io::Error::other)?;
                if use_auth_len {
                    let len_codec =
                        VmessAeadLengthCodec::new(kind, request_key, request_nonce, pad_nonce)
                            .map_err(io::Error::other)?;
                    Ok(Self::AeadAuth { len_codec, body })
                } else {
                    let len_codec =
                        VmessStreamLengthCodec::new(use_masking, use_padding, nonce);
                    Ok(Self::AeadStream { len_codec, body })
                }
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported vmess security: {other}"),
            )),
        }
    }

    /// Encodes `payload` into wire bytes, slicing into `<= WRITE_CHUNK_SIZE` frames when `split_stream` is true.
    pub fn encode_data(&mut self, payload: &[u8], split_stream: bool) -> io::Result<Vec<u8>> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        if !split_stream || payload.len() <= WRITE_CHUNK_SIZE {
            let mut out = Vec::with_capacity(payload.len() + 96);
            self.encode_single_chunk_into(payload, &mut out)?;
            return Ok(out);
        }
        let mut out = Vec::with_capacity(payload.len() + (payload.len() / WRITE_CHUNK_SIZE + 1) * 96);
        for part in payload.chunks(WRITE_CHUNK_SIZE) {
            self.encode_single_chunk_into(part, &mut out)?;
        }
        Ok(out)
    }

    pub fn encode_single_chunk_into(
        &mut self,
        chunk: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        match self {
            Self::Raw => {
                out.extend_from_slice(chunk);
            }
            Self::LegacyRaw(cfb) => {
                let start = out.len();
                out.extend_from_slice(chunk);
                cfb.xor_key_stream(&mut out[start..]);
            }
            Self::NoneChunkStream(lc) => {
                let (wire_len, pad_len) = lc.encode_length(chunk.len() as u16);
                out.extend_from_slice(&wire_len.to_be_bytes());
                out.extend_from_slice(chunk);
                append_random_padding(out, pad_len as usize);
            }
            Self::NoneChunkAuth(lc) => {
                let mut hdr = [0u8; 18];
                let pad_len = lc
                    .encode_length(chunk.len() as u16, &mut hdr)
                    .map_err(invalid_data_err)?;
                out.extend_from_slice(&hdr);
                out.extend_from_slice(chunk);
                append_random_padding(out, pad_len as usize);
            }
            Self::LegacyChunk { cfb, len_codec } => {
                let csum = fnv1a_32(chunk);
                let body_len = (4 + chunk.len()) as u16;
                let (wire_len, pad_len) = len_codec.encode_length(body_len);
                let start = out.len();
                out.extend_from_slice(&wire_len.to_be_bytes());
                out.extend_from_slice(&csum.to_be_bytes());
                out.extend_from_slice(chunk);
                append_random_padding(out, pad_len as usize);
                cfb.xor_key_stream(&mut out[start..]);
            }
            Self::AeadStream { len_codec, body } => {
                let cipher_len = (chunk.len() + CIPHER_OVERHEAD) as u16;
                let (wire_len, pad_len) = len_codec.encode_length(cipher_len);
                out.extend_from_slice(&wire_len.to_be_bytes());
                let start = out.len();
                out.extend_from_slice(chunk);
                out.resize(start + chunk.len() + CIPHER_OVERHEAD, 0);
                body.seal_in_place(&mut out[start..], chunk.len())
                    .map_err(invalid_data_err)?;
                append_random_padding(out, pad_len as usize);
            }
            Self::AeadAuth { len_codec, body } => {
                let cipher_len = (chunk.len() + CIPHER_OVERHEAD) as u16;
                let mut hdr = [0u8; 18];
                let pad_len = len_codec
                    .encode_length(cipher_len, &mut hdr)
                    .map_err(invalid_data_err)?;
                out.extend_from_slice(&hdr);
                let start = out.len();
                out.extend_from_slice(chunk);
                out.resize(start + chunk.len() + CIPHER_OVERHEAD, 0);
                body.seal_in_place(&mut out[start..], chunk.len())
                    .map_err(invalid_data_err)?;
                append_random_padding(out, pad_len as usize);
            }
        }
        Ok(())
    }

    pub async fn write_packet_chunk<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut encoded = Vec::with_capacity(payload.len() + 96);
        self.encode_single_chunk_into(payload, &mut encoded)?;
        writer.write_all(&encoded).await?;
        writer.flush().await
    }
}

/// Stateful non-blocking frame decoder driving `AsyncRead::poll_read` with zero per-call heap futures.
pub struct PollBodyDecoder {
    engine: BodyReaderEngine,
    pending: Option<(usize, usize)>, // (data_len, padding_len)
    eof_reached: bool,
}

impl PollBodyDecoder {
    pub fn new(engine: BodyReaderEngine) -> Self {
        Self {
            engine,
            pending: None,
            eof_reached: false,
        }
    }

    pub fn is_eof(&self) -> bool {
        self.eof_reached
    }

    /// Consumes complete frames from `wire_in` into `plain_out`.
    /// Returns `Ok(true)` if progress was made (plaintext appended or logical EOF frame consumed),
    /// or `Ok(false)` if more wire bytes are needed.
    pub fn decode_available(
        &mut self,
        wire_in: &mut BytesMut,
        plain_out: &mut BytesMut,
    ) -> io::Result<bool> {
        if self.eof_reached {
            return Ok(false);
        }
        let mut progressed = false;
        loop {
            match &mut self.engine {
                BodyReaderEngine::Raw => {
                    if wire_in.is_empty() {
                        break;
                    }
                    plain_out.extend_from_slice(wire_in);
                    wire_in.clear();
                    progressed = true;
                    break;
                }
                BodyReaderEngine::LegacyRaw(cfb) => {
                    if wire_in.is_empty() {
                        break;
                    }
                    let start = plain_out.len();
                    plain_out.extend_from_slice(wire_in);
                    wire_in.clear();
                    cfb.xor_key_stream(&mut plain_out[start..]);
                    progressed = true;
                    break;
                }
                BodyReaderEngine::NoneChunkStream(lc) => {
                    let (data_len, pad_len) = match self.pending {
                        Some(p) => p,
                        None => {
                            if wire_in.len() < 2 {
                                break;
                            }
                            let wire_len = wire_in.get_u16();
                            let (dl, pl, unmasked) = lc.decode_length(wire_len);
                            if dl < 0 {
                                return Err(bad_length_err(unmasked, pl));
                            }
                            let pair = (dl as usize, pl);
                            self.pending = Some(pair);
                            pair
                        }
                    };
                    if wire_in.len() < data_len + pad_len {
                        break;
                    }
                    self.pending = None;
                    if data_len == 0 {
                        wire_in.advance(pad_len);
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    plain_out.extend_from_slice(&wire_in[..data_len]);
                    wire_in.advance(data_len + pad_len);
                    progressed = true;
                }
                BodyReaderEngine::NoneChunkAuth(lc) => {
                    let (data_len, pad_len) = match self.pending {
                        Some(p) => p,
                        None => {
                            if wire_in.len() < 18 {
                                break;
                            }
                            let mut hdr = [0u8; 18];
                            wire_in.copy_to_slice(&mut hdr);
                            let (dl, pl, raw) =
                                lc.decode_length(&hdr).map_err(invalid_data_err)?;
                            if dl < 0 {
                                return Err(bad_length_err(raw, pl));
                            }
                            let pair = (dl as usize, pl);
                            self.pending = Some(pair);
                            pair
                        }
                    };
                    if wire_in.len() < data_len + pad_len {
                        break;
                    }
                    self.pending = None;
                    if data_len == 0 {
                        wire_in.advance(pad_len);
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    plain_out.extend_from_slice(&wire_in[..data_len]);
                    wire_in.advance(data_len + pad_len);
                    progressed = true;
                }
                BodyReaderEngine::LegacyChunk { cfb, len_codec } => {
                    let (data_len, pad_len) = match self.pending {
                        Some(p) => p,
                        None => {
                            if wire_in.len() < 2 {
                                break;
                            }
                            let mut hdr = [0u8; 2];
                            wire_in.copy_to_slice(&mut hdr);
                            cfb.xor_key_stream(&mut hdr);
                            let wire_len = u16::from_be_bytes(hdr);
                            let (dl, pl, unmasked) = len_codec.decode_length(wire_len);
                            if dl < 0 {
                                return Err(bad_length_err(unmasked, pl));
                            }
                            let pair = (dl as usize, pl);
                            self.pending = Some(pair);
                            pair
                        }
                    };
                    if wire_in.len() < data_len + pad_len {
                        break;
                    }
                    self.pending = None;
                    let total = data_len + pad_len;
                    let mut frame = wire_in.split_to(total);
                    cfb.xor_key_stream(&mut frame);
                    if data_len == 0 {
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    if data_len < 4 {
                        return Err(invalid_data_err("vmess: invalid chunk checksum"));
                    }
                    let expected = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
                    let payload = &frame[4..data_len];
                    if fnv1a_32(payload) != expected {
                        return Err(invalid_data_err("vmess: invalid chunk checksum"));
                    }
                    if payload.is_empty() {
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    plain_out.extend_from_slice(payload);
                    progressed = true;
                }
                BodyReaderEngine::AeadStream { len_codec, body } => {
                    let (data_len, pad_len) = match self.pending {
                        Some(p) => p,
                        None => {
                            if wire_in.len() < 2 {
                                break;
                            }
                            let wire_len = wire_in.get_u16();
                            let (dl, pl, unmasked) = len_codec.decode_length(wire_len);
                            if dl < 0 {
                                return Err(bad_length_err(unmasked, pl));
                            }
                            let pair = (dl as usize, pl);
                            self.pending = Some(pair);
                            pair
                        }
                    };
                    if wire_in.len() < data_len + pad_len {
                        break;
                    }
                    self.pending = None;
                    if data_len == 0 {
                        wire_in.advance(pad_len);
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    let mut ct = wire_in.split_to(data_len);
                    wire_in.advance(pad_len);
                    let plain_len = body.open_in_place(&mut ct).map_err(invalid_data_err)?;
                    if plain_len == 0 {
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    plain_out.extend_from_slice(&ct[..plain_len]);
                    progressed = true;
                }
                BodyReaderEngine::AeadAuth { len_codec, body } => {
                    let (data_len, pad_len) = match self.pending {
                        Some(p) => p,
                        None => {
                            if wire_in.len() < 18 {
                                break;
                            }
                            let mut hdr = [0u8; 18];
                            wire_in.copy_to_slice(&mut hdr);
                            let (dl, pl, raw) =
                                len_codec.decode_length(&hdr).map_err(invalid_data_err)?;
                            if dl < 0 {
                                return Err(bad_length_err(raw, pl));
                            }
                            let pair = (dl as usize, pl);
                            self.pending = Some(pair);
                            pair
                        }
                    };
                    if wire_in.len() < data_len + pad_len {
                        break;
                    }
                    self.pending = None;
                    if data_len == 0 {
                        wire_in.advance(pad_len);
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    let mut ct = wire_in.split_to(data_len);
                    wire_in.advance(pad_len);
                    let plain_len = body.open_in_place(&mut ct).map_err(invalid_data_err)?;
                    if plain_len == 0 {
                        self.eof_reached = true;
                        progressed = true;
                        break;
                    }
                    plain_out.extend_from_slice(&ct[..plain_len]);
                    progressed = true;
                }
            }
        }
        Ok(progressed)
    }

    pub fn has_incomplete_frame(&self, wire_in: &BytesMut) -> bool {
        self.pending.is_some() || !wire_in.is_empty()
    }
}

/// Buffered decoded reader helper for `AsyncRead` stream adapters.
#[derive(Default)]
pub struct DecodedReadBuffer {
    buf: BytesMut,
}

impl DecodedReadBuffer {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn drain_to(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.buf.len());
        dst[..n].copy_from_slice(&self.buf[..n]);
        self.buf.advance(n);
        n
    }
}

fn append_random_padding(out: &mut Vec<u8>, pad_len: usize) {
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        let _ = getrandom(&mut out[start..]);
    }
}

fn invalid_data_err(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn bad_length_err(length: u16, padding_len: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("bad length chunk: length={length}, padding={padding_len}"),
    )
}

async fn read_exact_or_clean_eof<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut [u8],
) -> io::Result<bool> {
    let mut read = 0usize;
    while read < buf.len() {
        let n = stream.read(&mut buf[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated vmess frame header",
            ));
        }
        read += n;
    }
    Ok(true)
}

async fn read_u16_or_eof<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Option<u16>> {
    let mut b = [0u8; 2];
    if !read_exact_or_clean_eof(stream, &mut b).await? {
        return Ok(None);
    }
    Ok(Some(u16::from_be_bytes(b)))
}

async fn read_18_or_eof<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Option<[u8; 18]>> {
    let mut b = [0u8; 18];
    if !read_exact_or_clean_eof(stream, &mut b).await? {
        return Ok(None);
    }
    Ok(Some(b))
}

async fn read_plain_and_skip_padding<R: AsyncRead + Unpin>(
    stream: &mut R,
    data_len: i32,
    padding_len: usize,
    raw_len: u16,
) -> io::Result<Option<Vec<u8>>> {
    if data_len < 0 {
        return Err(bad_length_err(raw_len, padding_len));
    }
    let data_len = data_len as usize;
    if data_len == 0 {
        skip_exact(stream, padding_len).await?;
        return Ok(None);
    }
    let mut payload = vec![0u8; data_len];
    stream.read_exact(&mut payload).await?;
    skip_exact(stream, padding_len).await?;
    Ok(Some(payload))
}

async fn read_aead_and_skip_padding<R: AsyncRead + Unpin>(
    stream: &mut R,
    body: &mut VmessAeadCipher,
    data_len: i32,
    padding_len: usize,
    raw_len: u16,
) -> io::Result<Option<Vec<u8>>> {
    if data_len < 0 {
        return Err(bad_length_err(raw_len, padding_len));
    }
    let data_len = data_len as usize;
    if data_len == 0 {
        skip_exact(stream, padding_len).await?;
        return Ok(None);
    }
    let mut buf = vec![0u8; data_len];
    stream.read_exact(&mut buf).await?;
    skip_exact(stream, padding_len).await?;
    let plain_len = body.open_in_place(&mut buf).map_err(invalid_data_err)?;
    buf.truncate(plain_len);
    if buf.is_empty() {
        return Ok(None);
    }
    Ok(Some(buf))
}

async fn skip_exact<R: AsyncRead + Unpin>(stream: &mut R, mut len: usize) -> io::Result<()> {
    let mut scratch = [0u8; 64];
    while len > 0 {
        let step = len.min(scratch.len());
        stream.read_exact(&mut scratch[..step]).await?;
        len -= step;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn all_security_and_option_modes_roundtrip() {
        let req_key = *b"1111111111111111";
        let req_nonce = *b"2222222222222222";
        let body_key = *b"3333333333333333";
        let body_nonce = *b"4444444444444444";

        let securities = [
            SECURITY_TYPE_NONE,
            SECURITY_TYPE_LEGACY,
            SECURITY_TYPE_AES_128_GCM,
            SECURITY_TYPE_CHACHA20_POLY1305,
        ];
        let options = [
            REQUEST_OPTION_CHUNK_STREAM,
            REQUEST_OPTION_CHUNK_STREAM | REQUEST_OPTION_CHUNK_MASKING,
            REQUEST_OPTION_CHUNK_STREAM
                | REQUEST_OPTION_CHUNK_MASKING
                | REQUEST_OPTION_GLOBAL_PADDING,
            REQUEST_OPTION_CHUNK_STREAM | REQUEST_OPTION_AUTHENTICATED_LENGTH,
            REQUEST_OPTION_CHUNK_STREAM
                | REQUEST_OPTION_AUTHENTICATED_LENGTH
                | REQUEST_OPTION_GLOBAL_PADDING,
        ];

        let msg1 = b"VMess-Rust-Test-Payload-".repeat(800); // > 15000 bytes to test multi-chunk splitting
        let msg2 = b"second-chunk".to_vec();

        for sec in securities {
            for opt in options {
                if sec == SECURITY_TYPE_LEGACY
                    && (opt & REQUEST_OPTION_AUTHENTICATED_LENGTH) != 0
                {
                    continue;
                }
                let mut writer =
                    BodyWriterEngine::new(None, &req_key, &req_nonce, &body_key, &body_nonce, sec, opt)
                        .unwrap();
                let mut wire = writer.encode_data(&msg1, true).unwrap();
                wire.extend_from_slice(&writer.encode_data(&msg2, true).unwrap());

                let mut reader =
                    BodyReaderEngine::new(None, &req_key, &req_nonce, &body_key, &body_nonce, sec, opt)
                        .unwrap();
                let mut cursor = &wire[..];
                let mut got = Vec::new();
                while let Some(chunk) = reader.read_chunk(&mut cursor).await.unwrap() {
                    got.extend_from_slice(&chunk);
                }
                let mut want = msg1.clone();
                want.extend_from_slice(&msg2);
                assert_eq!(got, want, "sec={sec} opt={opt}");
            }
        }
    }
}
