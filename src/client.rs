//! Async VMess client (`client.go` & `client_option.go` parity):
//! supports AEAD (`alter_id == 0`) & Legacy (`alter_id > 0`), eager & 0-RTT early streams,
//! `CommandUDP` packet connections, and `CommandMux` XUDP connections.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use getrandom::getrandom;
use sha2::{Digest, Sha256};
use sing::metadata::AddressSerializer;
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, PacketBuf, Socksaddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::chunk::{BodyReaderEngine, BodyWriterEngine, PollBodyDecoder};
use crate::crypto::{
    aes_128_gcm_open_aad, aes_128_gcm_seal_aad, fnv1a_32, legacy_alter_hmac_md5,
    legacy_timestamp_iv, md5_sum, vmess_alter_id, vmess_auth_id, vmess_key, VmessAesCfb,
    CIPHER_OVERHEAD,
};
use crate::kdf::{
    kdf, KDF_SALT_AEAD_RESP_HEADER_LEN_IV, KDF_SALT_AEAD_RESP_HEADER_LEN_KEY,
    KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY,
    KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV, KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV, KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
};
use crate::uuid_util::parse_user_uuid;
use crate::xudp::XudpPacketConn;
use crate::{
    auto_security_type, COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, PROTOCOL_VERSION,
    REQUEST_OPTION_AUTHENTICATED_LENGTH, REQUEST_OPTION_CHUNK_MASKING,
    REQUEST_OPTION_CHUNK_STREAM, REQUEST_OPTION_GLOBAL_PADDING, SECURITY_TYPE_AES_128_GCM,
    SECURITY_TYPE_CHACHA20_POLY1305, SECURITY_TYPE_LEGACY, SECURITY_TYPE_NONE,
};

static VMESS_ADDR: AddressSerializer = AddressSerializer::vless();

pub type UnixTimeFn = Arc<dyn Fn() -> i64 + Send + Sync>;

fn default_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Default)]
pub struct ClientOptions {
    pub global_padding: bool,
    pub authenticated_length: bool,
    pub time_fn: Option<UnixTimeFn>,
}

#[derive(Clone)]
pub struct Client {
    key: [u8; 16],
    security: u8,
    global_padding: bool,
    authenticated_length: bool,
    time_fn: UnixTimeFn,
    alter_id: usize,
    alter_key: [u8; 16],
}

impl Client {
    pub fn new(
        user_id: &str,
        security: &str,
        alter_id: usize,
        options: ClientOptions,
    ) -> io::Result<Self> {
        let user = parse_user_uuid(user_id);
        let raw_security = match security {
            "" | "auto" => auto_security_type(),
            "none" | "zero" => SECURITY_TYPE_NONE,
            "aes-128-cfb" => SECURITY_TYPE_LEGACY,
            "aes-128-gcm" => SECURITY_TYPE_AES_128_GCM,
            "chacha20-poly1305" => SECURITY_TYPE_CHACHA20_POLY1305,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("vmess: unsupported security type: {other}"),
                ));
            }
        };
        let alter_key = if alter_id > 0 {
            vmess_alter_id(&user)
        } else {
            [0u8; 16]
        };
        Ok(Self {
            key: vmess_key(&user),
            security: raw_security,
            global_padding: options.global_padding,
            authenticated_length: options.authenticated_length,
            time_fn: options.time_fn.unwrap_or_else(|| Arc::new(default_unix_time)),
            alter_id,
            alter_key,
        })
    }

    pub async fn dial_conn<S: AsyncStream>(
        &self,
        upstream: S,
        destination: Socksaddr,
    ) -> io::Result<VmessClientStream<S>> {
        let mut conn = self.dial_early_conn(upstream, destination)?;
        conn.send_handshake_now().await?;
        Ok(conn)
    }

    pub fn dial_early_conn<S: AsyncStream>(
        &self,
        upstream: S,
        destination: Socksaddr,
    ) -> io::Result<VmessClientStream<S>> {
        let params = self.new_handshake_params(COMMAND_TCP, destination)?;
        VmessClientStream::new(upstream, params)
    }

    pub async fn dial_packet_conn<S: AsyncStream>(
        &self,
        upstream: S,
        destination: Socksaddr,
    ) -> io::Result<VmessClientPacketConn<S>> {
        let conn = self.dial_early_packet_conn(upstream, destination)?;
        conn.ensure_handshake_sent().await?;
        Ok(conn)
    }

    pub fn dial_early_packet_conn<S: AsyncStream>(
        &self,
        upstream: S,
        destination: Socksaddr,
    ) -> io::Result<VmessClientPacketConn<S>> {
        let params = self.new_handshake_params(COMMAND_UDP, destination)?;
        VmessClientPacketConn::new(upstream, params)
    }

    pub async fn dial_xudp_packet_conn<S: AsyncStream>(
        &self,
        upstream: S,
        destination: Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let mut mux_stream =
            VmessClientStream::new(upstream, self.new_handshake_params(COMMAND_MUX, destination.clone())?)?;
        mux_stream.send_handshake_now().await?;
        Ok(Arc::new(XudpPacketConn::new(mux_stream, destination)))
    }

    pub fn dial_early_xudp_packet_conn<S: AsyncStream>(
        &self,
        upstream: S,
        destination: Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        let mux_stream =
            VmessClientStream::new(upstream, self.new_handshake_params(COMMAND_MUX, destination.clone())?)?;
        Ok(Arc::new(XudpPacketConn::new(mux_stream, destination)))
    }

    fn new_handshake_params(
        &self,
        command: u8,
        destination: Socksaddr,
    ) -> io::Result<ClientHandshakeParams> {
        let mut request_key = [0u8; 16];
        let mut request_nonce = [0u8; 16];
        let mut rand_bytes = [0u8; 2];
        let _ = getrandom(&mut request_key);
        let _ = getrandom(&mut request_nonce);
        let _ = getrandom(&mut rand_bytes);

        let mut option = 0u8;
        match self.security {
            SECURITY_TYPE_NONE => {
                if command == COMMAND_UDP {
                    option = REQUEST_OPTION_CHUNK_STREAM;
                }
            }
            SECURITY_TYPE_LEGACY => {
                option = REQUEST_OPTION_CHUNK_STREAM;
            }
            SECURITY_TYPE_AES_128_GCM | SECURITY_TYPE_CHACHA20_POLY1305 => {
                option = REQUEST_OPTION_CHUNK_STREAM | REQUEST_OPTION_CHUNK_MASKING;
                if self.global_padding {
                    option |= REQUEST_OPTION_GLOBAL_PADDING;
                }
                if self.authenticated_length {
                    option |= REQUEST_OPTION_AUTHENTICATED_LENGTH;
                }
            }
            _ => {}
        }

        let padding_len = (rand_bytes[1] & 0x0f) as usize;
        let response_header = rand_bytes[0];
        let unix_ts = (self.time_fn)();
        let request_header_wire = build_client_request_header(
            &self.key,
            self.alter_id > 0,
            &self.alter_key,
            unix_ts,
            &request_key,
            &request_nonce,
            response_header,
            self.security,
            option,
            command,
            &destination,
            padding_len,
        )?;

        Ok(ClientHandshakeParams {
            legacy: self.alter_id > 0,
            security: self.security,
            option,
            destination,
            request_key,
            request_nonce,
            response_header,
            request_header_wire,
        })
    }
}

struct ClientHandshakeParams {
    legacy: bool,
    security: u8,
    option: u8,
    destination: Socksaddr,
    request_key: [u8; 16],
    request_nonce: [u8; 16],
    response_header: u8,
    request_header_wire: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn build_client_request_header(
    cmd_key: &[u8; 16],
    legacy: bool,
    alter_key: &[u8; 16],
    unix_ts: i64,
    request_key: &[u8; 16],
    request_nonce: &[u8; 16],
    response_header: u8,
    security: u8,
    option: u8,
    command: u8,
    destination: &Socksaddr,
    padding_len: usize,
) -> io::Result<Vec<u8>> {
    let mut header = Vec::with_capacity(64 + padding_len);
    header.push(PROTOCOL_VERSION);
    header.extend_from_slice(request_nonce);
    header.extend_from_slice(request_key);
    header.push(response_header);
    header.push(option);
    header.push(((padding_len as u8) << 4) | (security & 0x0f));
    header.push(0); // reserved
    header.push(command);
    if command != COMMAND_MUX {
        VMESS_ADDR.write_addr_port(&mut header, destination)?;
    }
    if padding_len > 0 {
        let start = header.len();
        header.resize(start + padding_len, 0);
        let _ = getrandom(&mut header[start..]);
    }
    let checksum = fnv1a_32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    if legacy {
        let ts_u64 = unix_ts as u64;
        let id_mac = legacy_alter_hmac_md5(alter_key, ts_u64);
        let iv = legacy_timestamp_iv(ts_u64);
        let mut cfb = VmessAesCfb::new(cmd_key, &iv, false).map_err(io::Error::other)?;
        cfb.xor_key_stream(&mut header);
        let mut wire = Vec::with_capacity(16 + header.len());
        wire.extend_from_slice(&id_mac);
        wire.extend_from_slice(&header);
        Ok(wire)
    } else {
        let auth_id = vmess_auth_id(cmd_key, unix_ts, None);
        let mut conn_nonce = [0u8; 8];
        let _ = getrandom(&mut conn_nonce);

        let header_len_bytes = (header.len() as u16).to_be_bytes();
        let len_key = kdf(
            cmd_key,
            KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
            &[&auth_id, &conn_nonce],
        );
        let len_iv = kdf(
            cmd_key,
            KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
            &[&auth_id, &conn_nonce],
        );
        let sealed_len = aes_128_gcm_seal_aad(&len_key[..16], &len_iv[..12], &header_len_bytes, &auth_id)?;

        let hdr_key = kdf(
            cmd_key,
            KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY,
            &[&auth_id, &conn_nonce],
        );
        let hdr_iv = kdf(
            cmd_key,
            KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV,
            &[&auth_id, &conn_nonce],
        );
        let sealed_hdr = aes_128_gcm_seal_aad(&hdr_key[..16], &hdr_iv[..12], &header, &auth_id)?;

        let mut wire = Vec::with_capacity(16 + sealed_len.len() + 8 + sealed_hdr.len());
        wire.extend_from_slice(&auth_id);
        wire.extend_from_slice(&sealed_len);
        wire.extend_from_slice(&conn_nonce);
        wire.extend_from_slice(&sealed_hdr);
        Ok(wire)
    }
}

#[allow(clippy::large_enum_variant)]
enum ClientResponseState {
    LegacyWaitingHeader {
        cfb: VmessAesCfb,
        response_key: [u8; 16],
        response_iv: [u8; 16],
        expected_resp_hdr: u8,
        skip_cmd_len: Option<usize>,
    },
    AeadWaitingHeader {
        response_key: [u8; 16],
        response_nonce: [u8; 16],
        expected_resp_hdr: u8,
        decoded_header_len: Option<usize>,
    },
    Ready(PollBodyDecoder),
}

/// Async VMess client stream (`clientConn` parity).
pub struct VmessClientStream<S> {
    inner: S,
    request_key: [u8; 16],
    request_nonce: [u8; 16],
    security: u8,
    option: u8,
    handshake_pending: Option<Vec<u8>>,
    writer: BodyWriterEngine,
    write_out: BytesMut,
    resp_state: Option<ClientResponseState>,
    wire_in: BytesMut,
    plain_out: BytesMut,
}

impl<S> VmessClientStream<S> {
    fn new(inner: S, params: ClientHandshakeParams) -> io::Result<Self> {
        let writer = BodyWriterEngine::new(
            None,
            &params.request_key,
            &params.request_nonce,
            &params.request_key,
            &params.request_nonce,
            params.security,
            params.option,
        )?;
        let resp_state = if params.legacy {
            let response_key = md5_sum(&params.request_key);
            let response_iv = md5_sum(&params.request_nonce);
            let cfb = VmessAesCfb::new(&response_key, &response_iv, true)
                .map_err(io::Error::other)?;
            ClientResponseState::LegacyWaitingHeader {
                cfb,
                response_key,
                response_iv,
                expected_resp_hdr: params.response_header,
                skip_cmd_len: None,
            }
        } else {
            let rk_full: [u8; 32] = Sha256::digest(params.request_key).into();
            let rn_full: [u8; 32] = Sha256::digest(params.request_nonce).into();
            let mut response_key = [0u8; 16];
            let mut response_nonce = [0u8; 16];
            response_key.copy_from_slice(&rk_full[..16]);
            response_nonce.copy_from_slice(&rn_full[..16]);
            ClientResponseState::AeadWaitingHeader {
                response_key,
                response_nonce,
                expected_resp_hdr: params.response_header,
                decoded_header_len: None,
            }
        };

        Ok(Self {
            inner,
            request_key: params.request_key,
            request_nonce: params.request_nonce,
            security: params.security,
            option: params.option,
            handshake_pending: Some(params.request_header_wire),
            writer,
            write_out: BytesMut::new(),
            resp_state: Some(resp_state),
            wire_in: BytesMut::with_capacity(16384),
            plain_out: BytesMut::with_capacity(16384),
        })
    }
}

impl<S: AsyncWrite + Unpin> VmessClientStream<S> {
    pub async fn send_handshake_now(&mut self) -> io::Result<()> {
        if let Some(hdr) = self.handshake_pending.take() {
            self.inner.write_all(&hdr).await?;
            self.inner.flush().await?;
        }
        Ok(())
    }
}

impl<S> VmessClientStream<S> {
    fn try_advance_response_header(&mut self) -> io::Result<bool> {
        let Some(state) = self.resp_state.take() else {
            return Ok(false);
        };
        match state {
            ClientResponseState::Ready(dec) => {
                self.resp_state = Some(ClientResponseState::Ready(dec));
                Ok(false)
            }
            ClientResponseState::LegacyWaitingHeader {
                mut cfb,
                response_key,
                response_iv,
                expected_resp_hdr,
                mut skip_cmd_len,
            } => {
                if skip_cmd_len.is_none() {
                    if self.wire_in.len() < 4 {
                        self.resp_state = Some(ClientResponseState::LegacyWaitingHeader {
                            cfb,
                            response_key,
                            response_iv,
                            expected_resp_hdr,
                            skip_cmd_len: None,
                        });
                        return Ok(false);
                    }
                    let mut resp4 = [0u8; 4];
                    self.wire_in.copy_to_slice(&mut resp4);
                    cfb.xor_key_stream(&mut resp4);
                    if resp4[0] != expected_resp_hdr {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vmess: bad legacy response header",
                        ));
                    }
                    skip_cmd_len = Some(resp4[3] as usize);
                }
                let cmd_len = skip_cmd_len.unwrap();
                if self.wire_in.len() < cmd_len {
                    self.resp_state = Some(ClientResponseState::LegacyWaitingHeader {
                        cfb,
                        response_key,
                        response_iv,
                        expected_resp_hdr,
                        skip_cmd_len,
                    });
                    return Ok(false);
                }
                if cmd_len > 0 {
                    self.wire_in.advance(cmd_len);
                }
                let engine = BodyReaderEngine::new(
                    Some(cfb),
                    &self.request_key,
                    &self.request_nonce,
                    &response_key,
                    &response_iv,
                    self.security,
                    self.option,
                )?;
                self.resp_state = Some(ClientResponseState::Ready(PollBodyDecoder::new(engine)));
                Ok(true)
            }
            ClientResponseState::AeadWaitingHeader {
                response_key,
                response_nonce,
                expected_resp_hdr,
                mut decoded_header_len,
            } => {
                if decoded_header_len.is_none() {
                    if self.wire_in.len() < 2 + CIPHER_OVERHEAD {
                        self.resp_state = Some(ClientResponseState::AeadWaitingHeader {
                            response_key,
                            response_nonce,
                            expected_resp_hdr,
                            decoded_header_len: None,
                        });
                        return Ok(false);
                    }
                    let ct_len = self.wire_in.split_to(2 + CIPHER_OVERHEAD);
                    let len_key = kdf(&response_key, KDF_SALT_AEAD_RESP_HEADER_LEN_KEY, &[]);
                    let len_iv = kdf(&response_nonce, KDF_SALT_AEAD_RESP_HEADER_LEN_IV, &[]);
                    let plain_len =
                        aes_128_gcm_open_aad(&len_key[..16], &len_iv[..12], &ct_len, &[])?;
                    decoded_header_len =
                        Some(u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize);
                }
                let hdr_len = decoded_header_len.unwrap();
                if self.wire_in.len() < hdr_len + CIPHER_OVERHEAD {
                    self.resp_state = Some(ClientResponseState::AeadWaitingHeader {
                        response_key,
                        response_nonce,
                        expected_resp_hdr,
                        decoded_header_len,
                    });
                    return Ok(false);
                }
                let ct_hdr = self.wire_in.split_to(hdr_len + CIPHER_OVERHEAD);
                let hdr_key = kdf(&response_key, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY, &[]);
                let hdr_iv = kdf(&response_nonce, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV, &[]);
                let plain_hdr =
                    aes_128_gcm_open_aad(&hdr_key[..16], &hdr_iv[..12], &ct_hdr, &[])?;
                if plain_hdr.is_empty() || plain_hdr[0] != expected_resp_hdr {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "vmess: bad aead response header",
                    ));
                }
                let engine = BodyReaderEngine::new(
                    None,
                    &self.request_key,
                    &self.request_nonce,
                    &response_key,
                    &response_nonce,
                    self.security,
                    self.option,
                )?;
                self.resp_state = Some(ClientResponseState::Ready(PollBodyDecoder::new(engine)));
                Ok(true)
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessClientStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.plain_out.is_empty() {
                let n = buf.remaining().min(self.plain_out.len());
                buf.put_slice(&self.plain_out[..n]);
                self.plain_out.advance(n);
                return Poll::Ready(Ok(()));
            }
            if !matches!(self.resp_state, Some(ClientResponseState::Ready(_)))
                && self.try_advance_response_header()?
            {
                continue;
            }
            {
                let this = &mut *self;
                if let Some(ClientResponseState::Ready(decoder)) = &mut this.resp_state {
                    if decoder.is_eof() {
                        return Poll::Ready(Ok(()));
                    }
                    if decoder.decode_available(&mut this.wire_in, &mut this.plain_out)? {
                        continue;
                    }
                    if decoder.is_eof() {
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            let this = &mut *self;
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if let Some(ClientResponseState::Ready(dec)) = &this.resp_state {
                            if dec.has_incomplete_frame(&this.wire_in) {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated vmess response body",
                                )));
                            }
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "eof before vmess response header",
                        )));
                    }
                    this.wire_in.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess client write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let Some(hdr) = this.handshake_pending.take() {
            this.write_out.extend_from_slice(&hdr);
        }
        if !buf.is_empty() {
            let encoded = this.writer.encode_data(buf, true)?;
            this.write_out.extend_from_slice(&encoded);
        }
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess client write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if buf.is_empty() {
                        return Poll::Pending;
                    }
                    break;
                }
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(hdr) = this.handshake_pending.take() {
            this.write_out.extend_from_slice(&hdr);
        }
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess client write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncStream> AsyncStream for VmessClientStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct PacketReadSide<S> {
    rd: ReadHalf<S>,
    legacy: bool,
    request_key: [u8; 16],
    request_nonce: [u8; 16],
    expected_resp_hdr: u8,
    security: u8,
    option: u8,
    engine: Option<BodyReaderEngine>,
}

struct PacketWriteSide<S> {
    wr: WriteHalf<S>,
    handshake_pending: Option<Vec<u8>>,
    engine: BodyWriterEngine,
}

/// Async VMess `CommandUDP` packet connection (`clientPacketConn` parity: 1 VMess chunk = 1 UDP packet).
pub struct VmessClientPacketConn<S> {
    read_side: AsyncMutex<PacketReadSide<S>>,
    write_side: AsyncMutex<PacketWriteSide<S>>,
    local: Socksaddr,
    destination: Socksaddr,
}

impl<S: AsyncStream> VmessClientPacketConn<S> {
    fn new(upstream: S, params: ClientHandshakeParams) -> io::Result<Self> {
        let local = upstream.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (rd, wr) = tokio::io::split(upstream);
        let writer = BodyWriterEngine::new(
            None,
            &params.request_key,
            &params.request_nonce,
            &params.request_key,
            &params.request_nonce,
            params.security,
            params.option,
        )?;
        Ok(Self {
            read_side: AsyncMutex::new(PacketReadSide {
                rd,
                legacy: params.legacy,
                request_key: params.request_key,
                request_nonce: params.request_nonce,
                expected_resp_hdr: params.response_header,
                security: params.security,
                option: params.option,
                engine: None,
            }),
            write_side: AsyncMutex::new(PacketWriteSide {
                wr,
                handshake_pending: Some(params.request_header_wire),
                engine: writer,
            }),
            local,
            destination: params.destination,
        })
    }

    pub async fn ensure_handshake_sent(&self) -> io::Result<()> {
        let mut ws = self.write_side.lock().await;
        if let Some(hdr) = ws.handshake_pending.take() {
            ws.wr.write_all(&hdr).await?;
            ws.wr.flush().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl<S: AsyncStream> AsyncPacketConn for VmessClientPacketConn<S> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rs = self.read_side.lock().await;
        if rs.engine.is_none() {
            let engine = read_packet_response_header(&mut rs).await?;
            rs.engine = Some(engine);
        }
        let rs_ref = &mut *rs;
        let engine = rs_ref.engine.as_mut().unwrap();
        let Some(pkt) = engine.read_chunk(&mut rs_ref.rd).await? else {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "vmess udp eof"));
        };
        if buf.free_len() < pkt.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet buffer"));
        }
        buf.extend(pkt.len()).copy_from_slice(&pkt);
        Ok(self.destination.clone())
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        let mut ws = self.write_side.lock().await;
        let mut out = Vec::with_capacity(packet.len() + 160);
        if let Some(hdr) = ws.handshake_pending.take() {
            out.extend_from_slice(&hdr);
        }
        ws.engine.encode_single_chunk_into(packet.as_slice(), &mut out)?;
        ws.wr.write_all(&out).await?;
        ws.wr.flush().await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    async fn close(&self) -> io::Result<()> {
        let mut ws = self.write_side.lock().await;
        ws.wr.shutdown().await
    }
}

async fn read_packet_response_header<S: AsyncStream>(
    rs: &mut PacketReadSide<S>,
) -> io::Result<BodyReaderEngine> {
    if rs.legacy {
        let response_key = md5_sum(&rs.request_key);
        let response_iv = md5_sum(&rs.request_nonce);
        let mut cfb = VmessAesCfb::new(&response_key, &response_iv, true).map_err(io::Error::other)?;
        let mut resp4 = [0u8; 4];
        rs.rd.read_exact(&mut resp4).await?;
        cfb.xor_key_stream(&mut resp4);
        if resp4[0] != rs.expected_resp_hdr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vmess: bad legacy response header",
            ));
        }
        let cmd_len = resp4[3] as usize;
        if cmd_len > 0 {
            let mut skip = vec![0u8; cmd_len];
            rs.rd.read_exact(&mut skip).await?;
        }
        BodyReaderEngine::new(
            Some(cfb),
            &rs.request_key,
            &rs.request_nonce,
            &response_key,
            &response_iv,
            rs.security,
            rs.option,
        )
    } else {
        let rk_full: [u8; 32] = Sha256::digest(rs.request_key).into();
        let rn_full: [u8; 32] = Sha256::digest(rs.request_nonce).into();
        let mut response_key = [0u8; 16];
        let mut response_nonce = [0u8; 16];
        response_key.copy_from_slice(&rk_full[..16]);
        response_nonce.copy_from_slice(&rn_full[..16]);

        let mut ct_len = [0u8; 2 + CIPHER_OVERHEAD];
        rs.rd.read_exact(&mut ct_len).await?;
        let len_key = kdf(&response_key, KDF_SALT_AEAD_RESP_HEADER_LEN_KEY, &[]);
        let len_iv = kdf(&response_nonce, KDF_SALT_AEAD_RESP_HEADER_LEN_IV, &[]);
        let plain_len = aes_128_gcm_open_aad(&len_key[..16], &len_iv[..12], &ct_len, &[])?;
        let hdr_len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;

        let mut ct_hdr = vec![0u8; hdr_len + CIPHER_OVERHEAD];
        rs.rd.read_exact(&mut ct_hdr).await?;
        let hdr_key = kdf(&response_key, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY, &[]);
        let hdr_iv = kdf(&response_nonce, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV, &[]);
        let plain_hdr = aes_128_gcm_open_aad(&hdr_key[..16], &hdr_iv[..12], &ct_hdr, &[])?;
        if plain_hdr.is_empty() || plain_hdr[0] != rs.expected_resp_hdr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "vmess: bad aead response header",
            ));
        }
        BodyReaderEngine::new(
            None,
            &rs.request_key,
            &rs.request_nonce,
            &response_key,
            &response_nonce,
            rs.security,
            rs.option,
        )
    }
}
