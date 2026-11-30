//! Async VLESS server (`vless/service.go` parity): supports multi-user UUID & flow validation,
//! `xtls-rprx-vision` (`VisionStream` + `VisionBypassHandle`), `CommandTCP`, `CommandUDP`,
//! and `CommandMux` (Cool v1 Mux / XUDP).

use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use parking_lot::RwLock;
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, CancelToken, PacketBuf, Socksaddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::mux::handle_mux_connection;
use crate::uuid_util::{format_uuid, parse_user_uuid};
use crate::vless::protocol::{read_request, FlowVisionCheck, FLOW_VISION, VERSION};
use crate::vless::vision::{VisionBypassHandle, VisionStream};
use crate::{VmessHandler, COMMAND_MUX, COMMAND_TCP, COMMAND_UDP};

struct VlessUserEntry<U> {
    user: U,
    flow: String,
}

pub struct Service<U> {
    users: RwLock<HashMap<[u8; 16], VlessUserEntry<U>>>,
    handler: Arc<dyn VmessHandler<U>>,
}

impl<U> Service<U>
where
    U: Clone + Eq + Hash + Send + Sync + 'static,
{
    pub fn new(handler: Arc<dyn VmessHandler<U>>) -> Self {
        Self {
            users: RwLock::new(HashMap::new()),
            handler,
        }
    }

    pub fn update_users(
        &self,
        users: &[U],
        user_uuids: &[String],
        user_flows: &[String],
    ) -> io::Result<()> {
        if users.len() != user_uuids.len() || users.len() != user_flows.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vless: mismatched user slice lengths",
            ));
        }
        let mut map = HashMap::with_capacity(users.len());
        for i in 0..users.len() {
            FlowVisionCheck::validate(&user_flows[i])?;
            let uuid = parse_user_uuid(&user_uuids[i]);
            map.insert(
                uuid,
                VlessUserEntry {
                    user: users[i].clone(),
                    flow: user_flows[i].clone(),
                },
            );
        }
        *self.users.write() = map;
        Ok(())
    }

    pub async fn new_connection<S: AsyncStream>(
        &self,
        cancel: CancelToken,
        mut conn: S,
        source: Socksaddr,
        vision_bypass: Option<VisionBypassHandle>,
    ) -> io::Result<()> {
        let req = read_request(&mut conn).await?;
        let (user, user_flow) = {
            let guard = self.users.read();
            let Some(entry) = guard.get(&req.uuid) else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("unknown UUID: {}", format_uuid(&req.uuid)),
                ));
            };
            (entry.user.clone(), entry.flow.clone())
        };

        if req.flow == FLOW_VISION && req.command == COMMAND_UDP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xtls-rprx-vision flow does not support raw CommandUDP (use XUDP)",
            ));
        }
        // Note: XUDP (`COMMAND_MUX`) may arrive with either `FLOW_VISION` or empty flow depending on client;
        // enforce exact flow match on `COMMAND_TCP` and `COMMAND_MUX` when `req.command != COMMAND_UDP`
        // matching `vless/service.go` lines 70-74!
        if req.command != COMMAND_UDP && req.flow != user_flow {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "flow mismatch: expected {}, but got {}",
                    flow_display_name(&user_flow),
                    flow_display_name(&req.flow)
                ),
            ));
        }

        if req.command == COMMAND_UDP {
            let pkt_conn: ArcPacketConn =
                Arc::new(VlessServerPacketConn::new(conn, req.destination.clone()));
            return self
                .handler
                .new_packet_connection(user, cancel, pkt_conn, source, req.destination)
                .await;
        }

        let response_stream = VlessServerStream::new(conn);
        match user_flow.as_str() {
            FLOW_VISION => {
                let vision_stream = VisionStream::new(response_stream, req.uuid, vision_bypass);
                match req.command {
                    COMMAND_TCP => {
                        self.handler
                            .new_connection(
                                user,
                                cancel,
                                Box::new(vision_stream),
                                source,
                                req.destination,
                            )
                            .await
                    }
                    COMMAND_MUX => {
                        handle_mux_connection(
                            user,
                            cancel,
                            vision_stream,
                            source,
                            Arc::clone(&self.handler),
                        )
                        .await
                    }
                    other => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown vless command: {other}"),
                    )),
                }
            }
            "" => match req.command {
                COMMAND_TCP => {
                    self.handler
                        .new_connection(
                            user,
                            cancel,
                            Box::new(response_stream),
                            source,
                            req.destination,
                        )
                        .await
                }
                COMMAND_MUX => {
                    handle_mux_connection(
                        user,
                        cancel,
                        response_stream,
                        source,
                        Arc::clone(&self.handler),
                    )
                    .await
                }
                other => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown vless command: {other}"),
                )),
            },
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown flow: {other}"),
            )),
        }
    }
}

fn flow_display_name(value: &str) -> &str {
    if value.is_empty() {
        "none"
    } else {
        value
    }
}

/// Async VLESS server stream lazily prepending `[VERSION, 0]` on first write (`vless/service.go:serverConn`).
pub struct VlessServerStream<S> {
    inner: S,
    response_written: bool,
    write_out: BytesMut,
}

impl<S> VlessServerStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            response_written: false,
            write_out: BytesMut::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessServerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessServerStream<S> {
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
                        "vless server write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !this.response_written {
            this.response_written = true;
            this.write_out.reserve(2 + buf.len());
            this.write_out.extend_from_slice(&[VERSION, 0]);
            this.write_out.extend_from_slice(buf);
            while !this.write_out.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "vless server write zero",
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
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless server write zero",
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

impl<S: AsyncStream> AsyncStream for VlessServerStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct VlessServerPktWrite<S> {
    wr: WriteHalf<S>,
    response_written: bool,
}

struct VlessServerPacketConn<S> {
    rd: AsyncMutex<ReadHalf<S>>,
    wr: AsyncMutex<VlessServerPktWrite<S>>,
    local: Socksaddr,
    destination: Socksaddr,
}

impl<S: AsyncStream> VlessServerPacketConn<S> {
    fn new(conn: S, destination: Socksaddr) -> Self {
        let local = conn.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (rd, wr) = tokio::io::split(conn);
        Self {
            rd: AsyncMutex::new(rd),
            wr: AsyncMutex::new(VlessServerPktWrite {
                wr,
                response_written: false,
            }),
            local,
            destination,
        }
    }
}

#[async_trait]
impl<S: AsyncStream> AsyncPacketConn for VlessServerPacketConn<S> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rd = self.rd.lock().await;
        let pkt_len = rd.read_u16().await? as usize;
        if buf.free_len() < pkt_len {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet buffer"));
        }
        let slice = buf.extend(pkt_len);
        rd.read_exact(slice).await?;
        Ok(self.destination.clone())
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        let mut ws = self.wr.lock().await;
        let mut frame = Vec::with_capacity(4 + packet.len());
        if !ws.response_written {
            frame.extend_from_slice(&[VERSION, 0]);
            ws.response_written = true;
        }
        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(packet.as_slice());
        ws.wr.write_all(&frame).await?;
        ws.wr.flush().await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn front_headroom(&self) -> usize {
        2
    }

    async fn close(&self) -> io::Result<()> {
        let mut ws = self.wr.lock().await;
        ws.wr.shutdown().await
    }
}
