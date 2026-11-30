//! Async VMess server (`service.go` & `service_option.go` parity):
//! supports multi-user AEAD `AuthID` + `sing::ReplayFilter` anti-replay, Legacy `alter_id`
//! rolling HMAC-MD5 lookup, header-protection single-read guard, lazy response headers,
//! and `CommandTCP` / `CommandUDP` / `CommandMux` (Cool v1 Mux & XUDP).

use std::collections::HashMap;
use std::hash::Hash;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use sing::metadata::AddressSerializer;
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, PacketBuf, ReplayFilter,
    Socksaddr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::chunk::{BodyReaderEngine, BodyWriterEngine, PollBodyDecoder};
use crate::client::UnixTimeFn;
use crate::crypto::{
    aes_128_gcm_open_aad, aes_128_gcm_seal_aad, auth_id_block_cipher, fnv1a_32,
    legacy_alter_hmac_md5, legacy_timestamp_iv, md5_sum, try_decrypt_auth_id, vmess_alter_id,
    vmess_key, VmessAesCfb, CIPHER_OVERHEAD,
};
use crate::kdf::{
    kdf, KDF_SALT_AEAD_RESP_HEADER_LEN_IV, KDF_SALT_AEAD_RESP_HEADER_LEN_KEY,
    KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY,
    KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV, KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV, KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
};
use crate::mux::handle_mux_connection;
use crate::uuid_util::parse_user_uuid;
use crate::{
    VmessHandler, CACHE_DURATION_SECONDS, COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, PROTOCOL_VERSION,
    SECURITY_TYPE_AES_128_GCM, SECURITY_TYPE_CHACHA20_POLY1305, SECURITY_TYPE_LEGACY,
    SECURITY_TYPE_NONE, SECURITY_TYPE_ZERO,
};

static VMESS_ADDR: AddressSerializer = AddressSerializer::vless();

fn default_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Default)]
pub struct ServiceOptions {
    pub disable_header_protection: bool,
    pub time_fn: Option<UnixTimeFn>,
}

struct UserRecord<U> {
    user: U,
    cmd_key: [u8; 16],
    id_cipher: Aes128,
    alter_ids: Vec<[u8; 16]>,
}

#[derive(Clone)]
struct LegacyEntry<U> {
    user: U,
    cmd_key: [u8; 16],
    timestamp: u64,
}

struct LegacyCache<U> {
    generated_at: i64,
    map: HashMap<[u8; 16], LegacyEntry<U>>,
}

pub struct Service<U> {
    users: RwLock<Vec<UserRecord<U>>>,
    has_legacy_users: RwLock<bool>,
    legacy_cache: RwLock<LegacyCache<U>>,
    replay_filter: ReplayFilter,
    handler: Arc<dyn VmessHandler<U>>,
    time_fn: UnixTimeFn,
    disable_header_protection: bool,
}

impl<U> Service<U>
where
    U: Clone + Eq + Hash + Send + Sync + 'static,
{
    pub fn new(handler: Arc<dyn VmessHandler<U>>, options: ServiceOptions) -> Self {
        Self {
            users: RwLock::new(Vec::new()),
            has_legacy_users: RwLock::new(false),
            legacy_cache: RwLock::new(LegacyCache {
                generated_at: 0,
                map: HashMap::new(),
            }),
            replay_filter: ReplayFilter::new(Duration::from_secs(CACHE_DURATION_SECONDS as u64)),
            handler,
            time_fn: options.time_fn.unwrap_or_else(|| Arc::new(default_unix_time)),
            disable_header_protection: options.disable_header_protection,
        }
    }

    pub fn update_users(
        &self,
        users: &[U],
        user_ids: &[String],
        alter_ids: &[usize],
    ) -> io::Result<()> {
        if users.len() != user_ids.len() || users.len() != alter_ids.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vmess: mismatched user slice lengths",
            ));
        }
        let mut records = Vec::with_capacity(users.len());
        let mut any_legacy = false;
        for i in 0..users.len() {
            let uuid = parse_user_uuid(&user_ids[i]);
            let cmd_key = vmess_key(&uuid);
            let id_cipher = auth_id_block_cipher(&cmd_key);
            let count = alter_ids[i];
            let mut alters = Vec::with_capacity(count);
            if count > 0 {
                any_legacy = true;
                let mut cur = uuid;
                for _ in 0..count {
                    cur = vmess_alter_id(&cur);
                    alters.push(cur);
                }
            }
            records.push(UserRecord {
                user: users[i].clone(),
                cmd_key,
                id_cipher,
                alter_ids: alters,
            });
        }
        *self.users.write() = records;
        *self.has_legacy_users.write() = any_legacy;
        if any_legacy {
            self.refresh_legacy_cache((self.time_fn)(), true);
        } else {
            let mut cache = self.legacy_cache.write();
            cache.generated_at = 0;
            cache.map.clear();
        }
        Ok(())
    }

    fn refresh_legacy_cache(&self, now_sec: i64, force: bool) {
        if !force {
            let generated_at = self.legacy_cache.read().generated_at;
            if (now_sec - generated_at).abs() < 10 {
                return;
            }
        }
        let users = self.users.read();
        let begin_sec = now_sec - CACHE_DURATION_SECONDS;
        let end_sec = now_sec + CACHE_DURATION_SECONDS;
        let mut map = HashMap::new();
        for rec in users.iter() {
            for alter_id in &rec.alter_ids {
                for ts in begin_sec..=end_sec {
                    let ts_u64 = ts as u64;
                    let hash_val = legacy_alter_hmac_md5(alter_id, ts_u64);
                    map.insert(
                        hash_val,
                        LegacyEntry {
                            user: rec.user.clone(),
                            cmd_key: rec.cmd_key,
                            timestamp: ts_u64,
                        },
                    );
                }
            }
        }
        drop(users);
        *self.legacy_cache.write() = LegacyCache {
            generated_at: now_sec,
            map,
        };
    }

    pub async fn new_connection<S: AsyncStream>(
        &self,
        cancel: CancelToken,
        mut conn: S,
        source: Socksaddr,
    ) -> io::Result<()> {
        const HEADER_LEN_BUF_LEN: usize = 2 + CIPHER_OVERHEAD;
        // Note: `CommandMux` omits destination address so header can be `38 + 4 = 42` bytes (`1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 4`).
        const AEAD_MIN_HEADER_LEN: usize = 16 + HEADER_LEN_BUF_LEN + 8 + CIPHER_OVERHEAD + 42;
        let has_legacy = *self.has_legacy_users.read();
        let min_header_len = if has_legacy { 16 + 38 } else { AEAD_MIN_HEADER_LEN };

        let mut req_buf = BytesMut::with_capacity(4096);
        if !self.disable_header_protection {
            let mut tmp = [0u8; 4096];
            let n = conn.read(&mut tmp).await?;
            if n < min_header_len {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad header"));
            }
            req_buf.extend_from_slice(&tmp[..n]);
        } else {
            while req_buf.len() < min_header_len {
                let mut tmp = [0u8; 4096];
                let n = conn.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "bad header"));
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
        }

        let mut auth_id = [0u8; 16];
        auth_id.copy_from_slice(&req_buf[..16]);
        let now_sec = (self.time_fn)();

        let mut matched_aead: Option<(U, [u8; 16])> = None;
        {
            let users = self.users.read();
            for rec in users.iter() {
                if let Some((ts, decoded)) = try_decrypt_auth_id(&rec.id_cipher, &auth_id) {
                    if (ts.abs() - now_sec).abs() > CACHE_DURATION_SECONDS {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad timestamp"));
                    }
                    if !self.replay_filter.check(&decoded) {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "replayed request"));
                    }
                    matched_aead = Some((rec.user.clone(), rec.cmd_key));
                    break;
                }
            }
        }

        let mut legacy_match: Option<LegacyEntry<U>> = None;
        if matched_aead.is_none() && has_legacy {
            self.refresh_legacy_cache(now_sec, false);
            legacy_match = self.legacy_cache.read().map.get(&auth_id).cloned();
        }

        let (user, cmd_key, legacy_protocol, header_plain) = if let Some((u, ck)) = matched_aead {
            if req_buf.len() < AEAD_MIN_HEADER_LEN {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad header"));
            }
            let nonce_idx = 16 + HEADER_LEN_BUF_LEN;
            let mut conn_nonce = [0u8; 8];
            conn_nonce.copy_from_slice(&req_buf[nonce_idx..nonce_idx + 8]);

            let len_key = kdf(
                &ck,
                KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
                &[&auth_id, &conn_nonce],
            );
            let len_iv = kdf(
                &ck,
                KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
                &[&auth_id, &conn_nonce],
            );
            let len_plain = aes_128_gcm_open_aad(
                &len_key[..16],
                &len_iv[..12],
                &req_buf[16..nonce_idx],
                &auth_id,
            )?;
            let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            let header_idx = nonce_idx + 8;
            let total_needed = header_idx + header_len + CIPHER_OVERHEAD;
            while req_buf.len() < total_needed {
                let mut tmp = [0u8; 4096];
                let n = conn.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short header"));
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }

            let hdr_key = kdf(
                &ck,
                KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY,
                &[&auth_id, &conn_nonce],
            );
            let hdr_iv = kdf(
                &ck,
                KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV,
                &[&auth_id, &conn_nonce],
            );
            let hdr_plain = aes_128_gcm_open_aad(
                &hdr_key[..16],
                &hdr_iv[..12],
                &req_buf[header_idx..total_needed],
                &auth_id,
            )?;
            req_buf.advance(total_needed);
            (u, ck, false, hdr_plain)
        } else if let Some(entry) = legacy_match {
            req_buf.advance(16);
            let iv = legacy_timestamp_iv(entry.timestamp);
            let mut cfb = VmessAesCfb::new(&entry.cmd_key, &iv, true).map_err(io::Error::other)?;
            let mut hdr = Vec::with_capacity(64);
            read_legacy_header_bytes(&mut conn, &mut req_buf, &mut cfb, &mut hdr).await?;
            (entry.user, entry.cmd_key, true, hdr)
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request"));
        };
        let _ = cmd_key;

        if header_plain.len() < 42 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad header"));
        }
        if header_plain[0] != PROTOCOL_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad version: {}", header_plain[0]),
            ));
        }

        // Verify FNV1a-32 checksum over the request header!
        let f_pos = header_plain.len() - 4;
        let want_fnv = u32::from_be_bytes([
            header_plain[f_pos],
            header_plain[f_pos + 1],
            header_plain[f_pos + 2],
            header_plain[f_pos + 3],
        ]);
        if fnv1a_32(&header_plain[..f_pos]) != want_fnv {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad header checksum",
            ));
        }

        let mut request_nonce = [0u8; 16];
        let mut request_key = [0u8; 16];
        request_nonce.copy_from_slice(&header_plain[1..17]);
        request_key.copy_from_slice(&header_plain[17..33]);
        let response_header = header_plain[33];
        let option = header_plain[34];
        let padding_len = (header_plain[35] >> 4) as usize;
        let security = header_plain[35] & 0x0f;
        match security {
            SECURITY_TYPE_NONE
            | SECURITY_TYPE_ZERO
            | SECURITY_TYPE_LEGACY
            | SECURITY_TYPE_AES_128_GCM
            | SECURITY_TYPE_CHACHA20_POLY1305 => {}
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown security type: {other}"),
                ));
            }
        }
        let command = header_plain[37];
        match command {
            COMMAND_TCP | COMMAND_UDP | COMMAND_MUX => {}
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown command: {other}"),
                ));
            }
        }
        if command == COMMAND_UDP && option == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad packet connection",
            ));
        }

        let mut tail_cur = Cursor::new(&header_plain[38..f_pos]);
        let destination = if command != COMMAND_MUX {
            VMESS_ADDR.read_addr_port(&mut tail_cur)?
        } else {
            Socksaddr::empty()
        };
        let consumed = tail_cur.position() as usize;
        if 38 + consumed + padding_len != f_pos {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad padding"));
        }

        let server_params = ServerSessionParams {
            legacy: legacy_protocol,
            request_key,
            request_nonce,
            response_header,
            security,
            option,
            initial_wire_in: req_buf,
        };

        match command {
            COMMAND_TCP => {
                let stream: BoxStream = Box::new(VmessServerStream::new(conn, server_params)?);
                self.handler
                    .new_connection(user, cancel, stream, source, destination)
                    .await
            }
            COMMAND_UDP => {
                let pkt_conn: ArcPacketConn =
                    Arc::new(VmessServerPacketConn::new(conn, server_params, destination.clone())?);
                self.handler
                    .new_packet_connection(user, cancel, pkt_conn, source, destination)
                    .await
            }
            COMMAND_MUX => {
                let stream = VmessServerStream::new(conn, server_params)?;
                handle_mux_connection(
                    user,
                    cancel,
                    stream,
                    source,
                    Arc::clone(&self.handler),
                )
                .await
            }
            _ => unreachable!(),
        }
    }
}

async fn read_legacy_header_bytes<S: AsyncRead + Unpin>(
    conn: &mut S,
    req_buf: &mut BytesMut,
    cfb: &mut VmessAesCfb,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    async fn pull_decrypted<S: AsyncRead + Unpin>(
        conn: &mut S,
        req_buf: &mut BytesMut,
        cfb: &mut VmessAesCfb,
        out: &mut Vec<u8>,
        count: usize,
    ) -> io::Result<()> {
        while req_buf.len() < count {
            let mut tmp = [0u8; 2048];
            let n = conn.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "bad header"));
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        let mut chunk = req_buf.split_to(count);
        cfb.xor_key_stream(&mut chunk);
        out.extend_from_slice(&chunk);
        Ok(())
    }

    pull_decrypted(conn, req_buf, cfb, out, 38).await?;
    let padding_len = (out[35] >> 4) as usize;
    let command = out[37];
    if command != COMMAND_MUX {
        pull_decrypted(conn, req_buf, cfb, out, 3).await?; // port(2B) + af(1B)
        let af = out[40];
        match af {
            0x01 => pull_decrypted(conn, req_buf, cfb, out, 4).await?,
            0x03 => pull_decrypted(conn, req_buf, cfb, out, 16).await?,
            0x02 => {
                pull_decrypted(conn, req_buf, cfb, out, 1).await?;
                let fqdn_len = *out.last().unwrap() as usize;
                pull_decrypted(conn, req_buf, cfb, out, fqdn_len).await?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bad legacy address family",
                ));
            }
        }
    }
    if padding_len > 0 {
        pull_decrypted(conn, req_buf, cfb, out, padding_len).await?;
    }
    pull_decrypted(conn, req_buf, cfb, out, 4).await?; // fnv1a-32
    Ok(())
}

struct ServerSessionParams {
    legacy: bool,
    request_key: [u8; 16],
    request_nonce: [u8; 16],
    response_header: u8,
    security: u8,
    option: u8,
    initial_wire_in: BytesMut,
}

fn build_server_response_and_writer(
    params: &ServerSessionParams,
) -> io::Result<(Vec<u8>, BodyWriterEngine)> {
    if params.legacy {
        let response_key = md5_sum(&params.request_key);
        let response_nonce = md5_sum(&params.request_nonce);
        let mut cfb =
            VmessAesCfb::new(&response_key, &response_nonce, false).map_err(io::Error::other)?;
        let mut hdr = vec![params.response_header, params.option, 0, 0];
        cfb.xor_key_stream(&mut hdr);
        let writer = BodyWriterEngine::new(
            Some(cfb),
            &params.request_key,
            &params.request_nonce,
            &response_key,
            &response_nonce,
            params.security,
            params.option,
        )?;
        Ok((hdr, writer))
    } else {
        let rk_full: [u8; 32] = Sha256::digest(params.request_key).into();
        let rn_full: [u8; 32] = Sha256::digest(params.request_nonce).into();
        let mut response_key = [0u8; 16];
        let mut response_nonce = [0u8; 16];
        response_key.copy_from_slice(&rk_full[..16]);
        response_nonce.copy_from_slice(&rn_full[..16]);

        let len_key = kdf(&response_key, KDF_SALT_AEAD_RESP_HEADER_LEN_KEY, &[]);
        let len_iv = kdf(&response_nonce, KDF_SALT_AEAD_RESP_HEADER_LEN_IV, &[]);
        let sealed_len =
            aes_128_gcm_seal_aad(&len_key[..16], &len_iv[..12], &4u16.to_be_bytes(), &[])?;

        let hdr_key = kdf(&response_key, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY, &[]);
        let hdr_iv = kdf(&response_nonce, KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV, &[]);
        let sealed_hdr = aes_128_gcm_seal_aad(
            &hdr_key[..16],
            &hdr_iv[..12],
            &[params.response_header, params.option, 0, 0],
            &[],
        )?;

        let mut wire = Vec::with_capacity(sealed_len.len() + sealed_hdr.len());
        wire.extend_from_slice(&sealed_len);
        wire.extend_from_slice(&sealed_hdr);
        let writer = BodyWriterEngine::new(
            None,
            &params.request_key,
            &params.request_nonce,
            &response_key,
            &response_nonce,
            params.security,
            params.option,
        )?;
        Ok((wire, writer))
    }
}

/// Async VMess server stream (`serverConn` parity).
pub struct VmessServerStream<S> {
    inner: S,
    decoder: PollBodyDecoder,
    wire_in: BytesMut,
    plain_out: BytesMut,
    response_pending: Option<Vec<u8>>,
    writer: BodyWriterEngine,
    write_out: BytesMut,
}

impl<S> VmessServerStream<S> {
    fn new(inner: S, mut params: ServerSessionParams) -> io::Result<Self> {
        let reader_engine = BodyReaderEngine::new(
            None,
            &params.request_key,
            &params.request_nonce,
            &params.request_key,
            &params.request_nonce,
            params.security,
            params.option,
        )?;
        let (resp_hdr, writer) = build_server_response_and_writer(&params)?;
        let initial_wire = std::mem::take(&mut params.initial_wire_in);
        Ok(Self {
            inner,
            decoder: PollBodyDecoder::new(reader_engine),
            wire_in: initial_wire,
            plain_out: BytesMut::with_capacity(16384),
            response_pending: Some(resp_hdr),
            writer,
            write_out: BytesMut::new(),
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessServerStream<S> {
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
            if this.decoder.is_eof() {
                return Poll::Ready(Ok(()));
            }
            if this
                .decoder
                .decode_available(&mut this.wire_in, &mut this.plain_out)?
            {
                continue;
            }
            if this.decoder.is_eof() {
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if this.decoder.has_incomplete_frame(&this.wire_in) {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated vmess request body",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.wire_in.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessServerStream<S> {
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
                        "vmess server write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let Some(resp) = this.response_pending.take() {
            this.write_out.extend_from_slice(&resp);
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
                        "vmess server write zero",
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
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess server write zero",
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

impl<S: AsyncStream> AsyncStream for VmessServerStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct ServerPacketReadSide<S> {
    rd: CachedReadHalf<S>,
    engine: BodyReaderEngine,
}

struct CachedReadHalf<S> {
    prefetched: BytesMut,
    rd: ReadHalf<S>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CachedReadHalf<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefetched.is_empty() {
            let n = buf.remaining().min(self.prefetched.len());
            buf.put_slice(&self.prefetched[..n]);
            self.prefetched.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.rd).poll_read(cx, buf)
    }
}

struct ServerPacketWriteSide<S> {
    wr: WriteHalf<S>,
    response_pending: Option<Vec<u8>>,
    engine: BodyWriterEngine,
}

struct VmessServerPacketConn<S> {
    read_side: AsyncMutex<ServerPacketReadSide<S>>,
    write_side: AsyncMutex<ServerPacketWriteSide<S>>,
    local: Socksaddr,
    destination: Socksaddr,
}

impl<S: AsyncStream> VmessServerPacketConn<S> {
    fn new(conn: S, mut params: ServerSessionParams, destination: Socksaddr) -> io::Result<Self> {
        let local = conn.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (rd, wr) = tokio::io::split(conn);
        let reader_engine = BodyReaderEngine::new(
            None,
            &params.request_key,
            &params.request_nonce,
            &params.request_key,
            &params.request_nonce,
            params.security,
            params.option,
        )?;
        let (resp_hdr, writer) = build_server_response_and_writer(&params)?;
        let prefetched = std::mem::take(&mut params.initial_wire_in);
        Ok(Self {
            read_side: AsyncMutex::new(ServerPacketReadSide {
                rd: CachedReadHalf { prefetched, rd },
                engine: reader_engine,
            }),
            write_side: AsyncMutex::new(ServerPacketWriteSide {
                wr,
                response_pending: Some(resp_hdr),
                engine: writer,
            }),
            local,
            destination,
        })
    }
}

#[async_trait]
impl<S: AsyncStream> AsyncPacketConn for VmessServerPacketConn<S> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rs = self.read_side.lock().await;
        let rs_ref = &mut *rs;
        let Some(pkt) = rs_ref.engine.read_chunk(&mut rs_ref.rd).await? else {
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
        if let Some(resp) = ws.response_pending.take() {
            out.extend_from_slice(&resp);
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
