//! Async VLESS client (`vless/client.go` parity): supports standard VLESS v0,
//! safe `xtls-rprx-vision` (`VisionStream` + `VisionBypassHandle`), `CommandUDP` length-prefixed
//! packet connections, and XUDP packet connections.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use sing::{ArcPacketConn, AsyncPacketConn, AsyncStream, BoxStream, PacketBuf, Socksaddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::uuid_util::parse_user_uuid;
use crate::vless::protocol::{
    encode_packet_request, encode_request, FlowVisionCheck, Request, FLOW_VISION, VERSION,
};
use crate::vless::vision::{VisionBypassHandle, VisionStream};
use crate::xudp::XudpPacketConn;
use crate::{COMMAND_MUX, COMMAND_TCP, COMMAND_UDP};

#[derive(Clone)]
pub struct Client {
    uuid: [u8; 16],
    flow: String,
}

impl Client {
    pub fn new(user_id: &str, flow: &str) -> io::Result<Self> {
        FlowVisionCheck::validate(flow)?;
        Ok(Self {
            uuid: parse_user_uuid(user_id),
            flow: flow.to_string(),
        })
    }

    pub fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    pub fn flow(&self) -> &str {
        &self.flow
    }

    pub async fn dial_conn<S: AsyncStream>(
        &self,
        conn: S,
        destination: Socksaddr,
        vision_bypass: Option<VisionBypassHandle>,
    ) -> io::Result<BoxStream> {
        let mut vless_conn = VlessClientStream::new(
            conn,
            Request {
                uuid: self.uuid,
                command: COMMAND_TCP,
                destination,
                flow: self.flow.clone(),
            },
        )?;
        vless_conn.flush_request_header().await?;
        if self.flow == FLOW_VISION {
            Ok(Box::new(VisionStream::new(
                vless_conn,
                self.uuid,
                vision_bypass,
            )))
        } else {
            Ok(Box::new(vless_conn))
        }
    }

    pub fn dial_early_conn<S: AsyncStream>(
        &self,
        conn: S,
        destination: Socksaddr,
        vision_bypass: Option<VisionBypassHandle>,
    ) -> io::Result<BoxStream> {
        let vless_conn = VlessClientStream::new(
            conn,
            Request {
                uuid: self.uuid,
                command: COMMAND_TCP,
                destination,
                flow: self.flow.clone(),
            },
        )?;
        if self.flow == FLOW_VISION {
            Ok(Box::new(VisionStream::new(
                vless_conn,
                self.uuid,
                vision_bypass,
            )))
        } else {
            Ok(Box::new(vless_conn))
        }
    }

    pub async fn dial_packet_conn<S: AsyncStream>(
        &self,
        conn: S,
        destination: Socksaddr,
    ) -> io::Result<VlessClientPacketConn<S>> {
        let pkt = self.dial_early_packet_conn(conn, destination);
        pkt.send_empty_request().await?;
        Ok(pkt)
    }

    pub fn dial_early_packet_conn<S: AsyncStream>(
        &self,
        conn: S,
        destination: Socksaddr,
    ) -> VlessClientPacketConn<S> {
        VlessClientPacketConn::new(conn, self.uuid, destination, self.flow.clone())
    }

    pub async fn dial_xudp_packet_conn<S: AsyncStream>(
        &self,
        conn: S,
        destination: Socksaddr,
        vision_bypass: Option<VisionBypassHandle>,
    ) -> io::Result<ArcPacketConn> {
        let mut vless_conn = VlessClientStream::new(
            conn,
            Request {
                uuid: self.uuid,
                command: COMMAND_MUX,
                destination: destination.clone(),
                flow: self.flow.clone(),
            },
        )?;
        vless_conn.flush_request_header().await?;
        let stream: BoxStream = if self.flow == FLOW_VISION {
            Box::new(VisionStream::new(vless_conn, self.uuid, vision_bypass))
        } else {
            Box::new(vless_conn)
        };
        Ok(Arc::new(XudpPacketConn::new(stream, destination)))
    }

    pub fn dial_early_xudp_packet_conn<S: AsyncStream>(
        &self,
        conn: S,
        destination: Socksaddr,
        vision_bypass: Option<VisionBypassHandle>,
    ) -> io::Result<ArcPacketConn> {
        let vless_conn = VlessClientStream::new(
            conn,
            Request {
                uuid: self.uuid,
                command: COMMAND_MUX,
                destination: destination.clone(),
                flow: self.flow.clone(),
            },
        )?;
        let stream: BoxStream = if self.flow == FLOW_VISION {
            Box::new(VisionStream::new(vless_conn, self.uuid, vision_bypass))
        } else {
            Box::new(vless_conn)
        };
        Ok(Arc::new(XudpPacketConn::new(stream, destination)))
    }
}

/// Async VLESS v0 client stream (`vless.Conn` parity).
pub struct VlessClientStream<S> {
    inner: S,
    request_pending: Option<Vec<u8>>,
    write_out: BytesMut,
    response_read: bool,
    resp_hdr_in: BytesMut,
    resp_addons_remaining: Option<usize>,
    plain_out: BytesMut,
}

impl<S> VlessClientStream<S> {
    pub fn new(inner: S, request: Request) -> io::Result<Self> {
        let mut req_wire = Vec::with_capacity(64);
        encode_request(&request, &mut req_wire)?;
        Ok(Self {
            inner,
            request_pending: Some(req_wire),
            write_out: BytesMut::new(),
            response_read: false,
            resp_hdr_in: BytesMut::new(),
            resp_addons_remaining: None,
            plain_out: BytesMut::new(),
        })
    }
}

impl<S: AsyncWrite + Unpin> VlessClientStream<S> {
    pub async fn flush_request_header(&mut self) -> io::Result<()> {
        if let Some(hdr) = self.request_pending.take() {
            self.inner.write_all(&hdr).await?;
            self.inner.flush().await?;
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessClientStream<S> {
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
            if this.response_read {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            if this.resp_addons_remaining.is_none() && this.resp_hdr_in.len() >= 2 {
                let ver = this.resp_hdr_in.get_u8();
                if ver != VERSION {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown vless response version: {ver}"),
                    )));
                }
                let addons_len = this.resp_hdr_in.get_u8() as usize;
                this.resp_addons_remaining = Some(addons_len);
            }
            if let Some(addons_len) = this.resp_addons_remaining
                && this.resp_hdr_in.len() >= addons_len
            {
                this.resp_hdr_in.advance(addons_len);
                this.response_read = true;
                if !this.resp_hdr_in.is_empty() {
                    this.plain_out.extend_from_slice(&this.resp_hdr_in);
                    this.resp_hdr_in.clear();
                }
                continue;
            }

            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "eof before vless response header",
                        )));
                    }
                    this.resp_hdr_in.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessClientStream<S> {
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
                        "vless write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let Some(hdr) = this.request_pending.take() {
            this.write_out.extend_from_slice(&hdr);
            this.write_out.extend_from_slice(buf);
            while !this.write_out.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "vless write zero",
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
        if let Some(hdr) = this.request_pending.take() {
            this.write_out.extend_from_slice(&hdr);
        }
        while !this.write_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless write zero",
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

impl<S: AsyncStream> AsyncStream for VlessClientStream<S> {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}

struct VlessPktRead<S> {
    rd: ReadHalf<S>,
    response_read: bool,
}

struct VlessPktWrite<S> {
    wr: WriteHalf<S>,
    request_written: bool,
    uuid: [u8; 16],
    flow: String,
    destination: Socksaddr,
}

/// Async VLESS `CommandUDP` packet connection (`vless.PacketConn` parity).
pub struct VlessClientPacketConn<S> {
    read_side: AsyncMutex<VlessPktRead<S>>,
    write_side: AsyncMutex<VlessPktWrite<S>>,
    local: Socksaddr,
    destination: Socksaddr,
}

impl<S: AsyncStream> VlessClientPacketConn<S> {
    pub fn new(conn: S, uuid: [u8; 16], destination: Socksaddr, flow: String) -> Self {
        let local = conn.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (rd, wr) = tokio::io::split(conn);
        Self {
            read_side: AsyncMutex::new(VlessPktRead {
                rd,
                response_read: false,
            }),
            write_side: AsyncMutex::new(VlessPktWrite {
                wr,
                request_written: false,
                uuid,
                flow,
                destination: destination.clone(),
            }),
            local,
            destination,
        }
    }

    pub async fn send_empty_request(&self) -> io::Result<()> {
        let mut ws = self.write_side.lock().await;
        if !ws.request_written {
            let wire = encode_packet_request(
                &Request {
                    uuid: ws.uuid,
                    command: COMMAND_UDP,
                    destination: ws.destination.clone(),
                    flow: ws.flow.clone(),
                },
                &[],
            )?;
            ws.wr.write_all(&wire).await?;
            ws.wr.flush().await?;
            ws.request_written = true;
        }
        Ok(())
    }
}

#[async_trait]
impl<S: AsyncStream> AsyncPacketConn for VlessClientPacketConn<S> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rs = self.read_side.lock().await;
        if !rs.response_read {
            crate::vless::protocol::read_response(&mut rs.rd).await?;
            rs.response_read = true;
        }
        let pkt_len = rs.rd.read_u16().await? as usize;
        if buf.free_len() < pkt_len {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet buffer"));
        }
        let slice = buf.extend(pkt_len);
        rs.rd.read_exact(slice).await?;
        Ok(self.destination.clone())
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        let mut ws = self.write_side.lock().await;
        if !ws.request_written {
            let wire = encode_packet_request(
                &Request {
                    uuid: ws.uuid,
                    command: COMMAND_UDP,
                    destination: ws.destination.clone(),
                    flow: ws.flow.clone(),
                },
                packet.as_slice(),
            )?;
            ws.wr.write_all(&wire).await?;
            ws.wr.flush().await?;
            ws.request_written = true;
            return Ok(());
        }
        let mut frame = Vec::with_capacity(2 + packet.len());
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
        let mut ws = self.write_side.lock().await;
        ws.wr.shutdown().await
    }
}
