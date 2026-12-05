//! Cool v1 Mux / XUDP server session demultiplexer (`mux.go` parity) and single-stream
//! `MuxConnWrapper` (`mux_wrapper.go` parity).

use std::collections::HashMap;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use parking_lot::Mutex as SyncMutex;
use sing::metadata::AddressSerializer;
use sing::{
    ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, CancelToken, PacketBuf, Socksaddr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use crate::xudp::{
    NETWORK_TCP, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, STATUS_END, STATUS_KEEP,
    STATUS_KEEP_ALIVE, STATUS_NEW,
};
use crate::VmessHandler;

static VMESS_ADDR: AddressSerializer = AddressSerializer::vless();

enum InboundMuxItem {
    Tcp(Vec<u8>),
    Udp(Vec<u8>, Socksaddr),
    RemoteError(String),
}

struct ServerMuxSession<S> {
    writer: AsyncMutex<WriteHalf<S>>,
    streams: SyncMutex<HashMap<u16, StreamEntry>>,
}

struct StreamEntry {
    network: u8,
    destination: Socksaddr,
    tx: mpsc::UnboundedSender<InboundMuxItem>,
}

impl<S: AsyncStream> ServerMuxSession<S> {
    async fn write_raw(&self, frame: &[u8]) -> io::Result<()> {
        let mut wr = self.writer.lock().await;
        wr.write_all(frame).await?;
        wr.flush().await
    }

    fn local_close(&self, session_id: u16, err_msg: Option<String>) -> bool {
        let removed = self.streams.lock().remove(&session_id);
        if let Some(entry) = removed {
            if let Some(msg) = err_msg {
                let _ = entry.tx.send(InboundMuxItem::RemoteError(msg));
            }
            true
        } else {
            false
        }
    }

    async fn sync_close(&self, session_id: u16, has_error: bool) -> io::Result<()> {
        let mut frame = [0u8; 6];
        frame[0..2].copy_from_slice(&4u16.to_be_bytes());
        frame[2..4].copy_from_slice(&session_id.to_be_bytes());
        frame[4] = STATUS_END;
        frame[5] = if has_error { OPTION_ERROR } else { 0 };
        self.write_raw(&frame).await
    }

    async fn close_stream(&self, session_id: u16) -> io::Result<()> {
        if self.local_close(session_id, None) {
            self.sync_close(session_id, false).await?;
        }
        Ok(())
    }

    fn cleanup_all(&self, msg: &str) {
        let drained: Vec<(u16, StreamEntry)> = self.streams.lock().drain().collect();
        for (_, entry) in drained {
            let _ = entry.tx.send(InboundMuxItem::RemoteError(msg.to_string()));
        }
    }
}

/// Runs the server-side Cool v1 Mux / XUDP receive loop over `conn`, dispatching multiplexed
/// TCP streams and UDP packet flows to `handler` (`HandleMuxConnection` parity).
pub async fn handle_mux_connection<U, S, H>(
    user: U,
    cancel: CancelToken,
    conn: S,
    source: Socksaddr,
    handler: Arc<H>,
) -> io::Result<()>
where
    U: Clone + Send + Sync + 'static,
    S: AsyncStream,
    H: VmessHandler<U> + ?Sized + 'static,
{
    let local_addr = conn.local_addr().unwrap_or_else(|_| Socksaddr::empty());
    let (mut rd, wr) = tokio::io::split(conn);
    let session = Arc::new(ServerMuxSession {
        writer: AsyncMutex::new(wr),
        streams: SyncMutex::new(HashMap::new()),
    });

    let child_cancel = cancel.child();
    let res: io::Result<()> = async {
        loop {
            let mut prefix = [0u8; 6];
            tokio::select! {
                _ = child_cancel.cancelled() => {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "mux cancelled"));
                }
                r = rd.read_exact(&mut prefix) => {
                    if let Err(e) = r {
                        if e.kind() == io::ErrorKind::UnexpectedEof {
                            return Ok(());
                        }
                        return Err(e);
                    }
                }
            }

            let length = u16::from_be_bytes([prefix[0], prefix[1]]);
            let session_id = u16::from_be_bytes([prefix[2], prefix[3]]);
            let status = prefix[4];
            let option = prefix[5];

            let mut network = 0u8;
            let mut destination = Socksaddr::empty();
            if length > 4 {
                let extra_len = (length - 4) as usize;
                let mut extra = vec![0u8; extra_len];
                rd.read_exact(&mut extra).await?;
                let mut cur = Cursor::new(extra.as_slice());
                let mut net_b = [0u8; 1];
                std::io::Read::read_exact(&mut cur, &mut net_b)?;
                network = net_b[0];
                destination = VMESS_ADDR.read_addr_port(&mut cur)?;
            }

            let mut active_tx: Option<(u8, Socksaddr, mpsc::UnboundedSender<InboundMuxItem>)> =
                None;
            match status {
                STATUS_NEW => {
                    if network != NETWORK_TCP && network != NETWORK_UDP {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("bad mux network: {network}"),
                        ));
                    }
                    let (tx, rx) = mpsc::unbounded_channel();
                    session.streams.lock().insert(
                        session_id,
                        StreamEntry {
                            network,
                            destination: destination.clone(),
                            tx: tx.clone(),
                        },
                    );
                    active_tx = Some((network, destination.clone(), tx));

                    let sess_clone = Arc::clone(&session);
                    let handler_clone = Arc::clone(&handler);
                    let user_clone = user.clone();
                    let stream_cancel = child_cancel.child();
                    let src_clone = source.clone();
                    let dst_clone = destination.clone();
                    let local_clone = local_addr.clone();
                    tokio::spawn(async move {
                        if network == NETWORK_TCP {
                            let mux_stream: BoxStream = Box::new(ServerMuxStream {
                                session_id,
                                rx,
                                read_buf: BytesMut::new(),
                                write_pending: BytesMut::new(),
                                session: sess_clone,
                                local: local_clone,
                                remote: src_clone.clone(),
                            });
                            let _ = handler_clone
                                .new_connection(
                                    user_clone,
                                    stream_cancel,
                                    mux_stream,
                                    src_clone,
                                    dst_clone,
                                )
                                .await;
                        } else {
                            let pkt_conn: ArcPacketConn = Arc::new(ServerMuxPacketConn {
                                session_id,
                                rx: AsyncMutex::new(rx),
                                session: sess_clone,
                                local: local_clone,
                            });
                            let _ = handler_clone
                                .new_packet_connection(
                                    user_clone,
                                    stream_cancel,
                                    pkt_conn,
                                    src_clone,
                                    dst_clone,
                                )
                                .await;
                        }
                    });
                }
                STATUS_KEEP => {
                    let found = session
                        .streams
                        .lock()
                        .get(&session_id)
                        .map(|e| (e.network, e.destination.clone(), e.tx.clone()));
                    match found {
                        Some(tuple) => active_tx = Some(tuple),
                        None => {
                            let sess = Arc::clone(&session);
                            tokio::spawn(async move {
                                let _ = sess.sync_close(session_id, true).await;
                            });
                        }
                    }
                }
                STATUS_END => {
                    let err_msg = ((option & OPTION_ERROR) != 0)
                        .then(|| "remote closed with error".to_string());
                    session.local_close(session_id, err_msg);
                }
                STATUS_KEEP_ALIVE => {}
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("bad mux session status: {other}"),
                    ));
                }
            }

            if (option & OPTION_DATA) == 0 {
                continue;
            }

            let data_len = rd.read_u16().await? as usize;
            if data_len == 0 {
                continue;
            }
            let Some((stream_net, default_dst, tx)) = active_tx else {
                let mut discard = vec![0u8; data_len];
                rd.read_exact(&mut discard).await?;
                continue;
            };
            let mut payload = vec![0u8; data_len];
            rd.read_exact(&mut payload).await?;
            let eff_dst = if destination.is_valid() {
                destination
            } else {
                default_dst
            };
            let send_ok = if stream_net == NETWORK_TCP {
                tx.send(InboundMuxItem::Tcp(payload)).is_ok()
            } else {
                tx.send(InboundMuxItem::Udp(payload, eff_dst)).is_ok()
            };
            if !send_ok && session.local_close(session_id, None) {
                let sess = Arc::clone(&session);
                tokio::spawn(async move {
                    let _ = sess.sync_close(session_id, true).await;
                });
            }
        }
    }
    .await;

    child_cancel.cancel();
    session.cleanup_all("mux connection closed");
    res
}

struct ServerMuxStream<S> {
    session_id: u16,
    rx: mpsc::UnboundedReceiver<InboundMuxItem>,
    read_buf: BytesMut,
    write_pending: BytesMut,
    session: Arc<ServerMuxSession<S>>,
    local: Socksaddr,
    remote: Socksaddr,
}

impl<S: AsyncStream> AsyncRead for ServerMuxStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(InboundMuxItem::Tcp(data))) => {
                    self.read_buf.extend_from_slice(&data);
                }
                Poll::Ready(Some(InboundMuxItem::Udp(_, _))) => {}
                Poll::Ready(Some(InboundMuxItem::RemoteError(msg))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, msg)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncStream> AsyncWrite for ServerMuxStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(u16::MAX as usize);
        if this.write_pending.is_empty() {
            this.write_pending.reserve(8 + chunk_len);
            this.write_pending.extend_from_slice(&4u16.to_be_bytes());
            this.write_pending
                .extend_from_slice(&this.session_id.to_be_bytes());
            this.write_pending.extend_from_slice(&[STATUS_KEEP, OPTION_DATA]);
            this.write_pending
                .extend_from_slice(&(chunk_len as u16).to_be_bytes());
            this.write_pending.extend_from_slice(&buf[..chunk_len]);
        }
        match flush_session_pending(&this.session, cx, &mut this.write_pending) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        flush_session_pending(&this.session, cx, &mut this.write_pending)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.session.local_close(this.session_id, None) {
            this.write_pending.extend_from_slice(&4u16.to_be_bytes());
            this.write_pending
                .extend_from_slice(&this.session_id.to_be_bytes());
            this.write_pending.extend_from_slice(&[STATUS_END, 0]);
        }
        flush_session_pending(&this.session, cx, &mut this.write_pending)
    }
}

fn flush_session_pending<S: AsyncStream>(
    session: &ServerMuxSession<S>,
    cx: &mut Context<'_>,
    pending: &mut BytesMut,
) -> Poll<io::Result<()>> {
    if pending.is_empty() {
        return Poll::Ready(Ok(()));
    }
    let mut lock_fut = Box::pin(session.writer.lock());
    let Poll::Ready(mut guard) = lock_fut.as_mut().poll(cx) else {
        return Poll::Pending;
    };
    while !pending.is_empty() {
        match Pin::new(&mut *guard).poll_write(cx, pending) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "mux write zero",
                )));
            }
            Poll::Ready(Ok(n)) => pending.advance(n),
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Pin::new(&mut *guard).poll_flush(cx)
}

impl<S: AsyncStream> AsyncStream for ServerMuxStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote.clone())
    }
}

struct ServerMuxPacketConn<S> {
    session_id: u16,
    rx: AsyncMutex<mpsc::UnboundedReceiver<InboundMuxItem>>,
    session: Arc<ServerMuxSession<S>>,
    local: Socksaddr,
}

#[async_trait]
impl<S: AsyncStream> AsyncPacketConn for ServerMuxPacketConn<S> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rx = self.rx.lock().await;
        loop {
            match rx.recv().await {
                Some(InboundMuxItem::Udp(data, dst)) => {
                    if buf.free_len() < data.len() {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short buffer"));
                    }
                    buf.extend(data.len()).copy_from_slice(&data);
                    return Ok(dst);
                }
                Some(InboundMuxItem::Tcp(_)) => {}
                Some(InboundMuxItem::RemoteError(msg)) => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, msg));
                }
                None => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "mux stream eof"));
                }
            }
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let addr_len = VMESS_ADDR.addr_port_len(destination);
        let mut frame = Vec::with_capacity(9 + addr_len + packet.len());
        frame.extend_from_slice(&((5 + addr_len) as u16).to_be_bytes());
        frame.extend_from_slice(&self.session_id.to_be_bytes());
        frame.push(STATUS_KEEP);
        frame.push(OPTION_DATA);
        frame.push(NETWORK_UDP);
        VMESS_ADDR.write_addr_port(&mut frame, destination)?;
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(packet.as_slice());
        self.session.write_raw(&frame).await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    async fn close(&self) -> io::Result<()> {
        self.session.close_stream(self.session_id).await
    }
}

/// Client single-stream Cool v1 Mux wrapper (`mux_wrapper.go:MuxConnWrapper` parity).
pub struct MuxConnWrapper<S> {
    inner: S,
    destination: Socksaddr,
    request_written: bool,
    wire_in: BytesMut,
    plain_out: BytesMut,
    pending_skip_plus_data_hdr: Option<(usize, u8)>, // (skip_extra_bytes, option)
    remaining_payload: usize,
    eof: bool,
    write_out: BytesMut,
}

impl<S> MuxConnWrapper<S> {
    pub fn new(inner: S, destination: Socksaddr) -> Self {
        Self {
            inner,
            destination,
            request_written: false,
            wire_in: BytesMut::with_capacity(4096),
            plain_out: BytesMut::with_capacity(4096),
            pending_skip_plus_data_hdr: None,
            remaining_payload: 0,
            eof: false,
            write_out: BytesMut::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MuxConnWrapper<S> {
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
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.remaining_payload > 0 && !this.wire_in.is_empty() {
                let take = this.remaining_payload.min(this.wire_in.len());
                this.plain_out.extend_from_slice(&this.wire_in[..take]);
                this.wire_in.advance(take);
                this.remaining_payload -= take;
                continue;
            }
            if this.remaining_payload == 0 {
                if let Some((skip, opt)) = this.pending_skip_plus_data_hdr {
                    let need = skip + if (opt & OPTION_DATA) != 0 { 2 } else { 0 };
                    if this.wire_in.len() >= need {
                        this.wire_in.advance(skip);
                        this.pending_skip_plus_data_hdr = None;
                        if (opt & OPTION_ERROR) != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "remote closed",
                            )));
                        }
                        if (opt & OPTION_DATA) != 0 {
                            this.remaining_payload = this.wire_in.get_u16() as usize;
                        }
                        continue;
                    }
                } else if this.wire_in.len() >= 6 {
                    let length = this.wire_in.get_u16() as usize;
                    let _sid = this.wire_in.get_u16();
                    let status = this.wire_in.get_u8();
                    let opt = this.wire_in.get_u8();
                    match status {
                        STATUS_NEW => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected mux frame new",
                            )));
                        }
                        STATUS_KEEP | STATUS_KEEP_ALIVE => {
                            let skip = length.saturating_sub(4);
                            this.pending_skip_plus_data_hdr = Some((skip, opt));
                            continue;
                        }
                        STATUS_END => {
                            if (opt & OPTION_ERROR) != 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "remote closed",
                                )));
                            }
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected mux frame: {other}"),
                            )));
                        }
                    }
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if this.remaining_payload > 0 || !this.wire_in.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated mux frame",
                            )));
                        }
                        this.eof = true;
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

impl<S: AsyncWrite + Unpin> AsyncWrite for MuxConnWrapper<S> {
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
                        "mux write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(u16::MAX as usize);
        if !this.request_written {
            let addr_len = VMESS_ADDR.addr_port_len(&this.destination);
            this.write_out.reserve(9 + addr_len + n);
            this.write_out
                .extend_from_slice(&((5 + addr_len) as u16).to_be_bytes());
            this.write_out
                .extend_from_slice(&[0, 0, STATUS_NEW, OPTION_DATA, NETWORK_TCP]);
            let mut addr_vec = Vec::with_capacity(addr_len);
            VMESS_ADDR.write_addr_port(&mut addr_vec, &this.destination)?;
            this.write_out.extend_from_slice(&addr_vec);
            this.write_out.extend_from_slice(&(n as u16).to_be_bytes());
            this.write_out.extend_from_slice(&buf[..n]);
            this.request_written = true;
        } else {
            this.write_out.reserve(8 + n);
            this.write_out.extend_from_slice(&4u16.to_be_bytes());
            this.write_out
                .extend_from_slice(&[0, 0, STATUS_KEEP, OPTION_DATA]);
            this.write_out.extend_from_slice(&(n as u16).to_be_bytes());
            this.write_out.extend_from_slice(&buf[..n]);
        }
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "mux write zero",
                    )));
                }
                Poll::Ready(Ok(written)) => this.write_out.advance(written),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "mux write zero",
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

impl<S: AsyncStream> AsyncStream for MuxConnWrapper<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xudp::XudpPacketConn;

    #[tokio::test]
    async fn mux_conn_wrapper_short_buffer_reads_and_xudp_bad_status() {
        // 1) `ca746eb`: reading into a 1-byte buffer smaller than the 6-byte mux header
        // must succeed and yield the exact payload byte-by-byte without losing frame sync.
        let (mut server_raw, client_raw) = tokio::io::duplex(4096);
        let mut wrapper = MuxConnWrapper::new(client_raw, Socksaddr::parse("example.com:443"));

        tokio::spawn(async move {
            // Send a KeepAlive frame with 2 extra bytes (`length = 6`), then a Keep data frame (`"hello"`), then End.
            let mut frames = Vec::new();
            frames.extend_from_slice(&6u16.to_be_bytes());
            frames.extend_from_slice(&[0, 1, STATUS_KEEP_ALIVE, 0, 0xaa, 0xbb]);

            frames.extend_from_slice(&4u16.to_be_bytes());
            frames.extend_from_slice(&[0, 1, STATUS_KEEP, OPTION_DATA]);
            frames.extend_from_slice(&5u16.to_be_bytes());
            frames.extend_from_slice(b"hello");

            frames.extend_from_slice(&4u16.to_be_bytes());
            frames.extend_from_slice(&[0, 1, STATUS_END, 0]);
            server_raw.write_all(&frames).await.unwrap();
        });

        let mut collected = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = wrapper.read(&mut one).await.unwrap();
            if n == 0 {
                break;
            }
            collected.push(one[0]);
        }
        assert_eq!(collected, b"hello");

        // 2) `4acc92a`: unexpected XUDP frame status reports `header[4]` (`0x7f`), not `header[2]`.
        let (mut bad_srv, bad_cli) = tokio::io::duplex(256);
        let xudp = XudpPacketConn::new(bad_cli, Socksaddr::parse("1.1.1.1:53"));
        bad_srv
            .write_all(&[0, 4, 0x12, 0x34, 0x7f, 0x00])
            .await
            .unwrap();
        let mut pkt = PacketBuf::new_packet();
        let err = xudp.read_packet(&mut pkt).await.unwrap_err();
        assert!(
            err.to_string().contains("127"),
            "expected status 127 in error, got: {err}"
        );
    }
}
