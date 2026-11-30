//! XUDP framing codec (migrated from `hiddify-vmess`) and async `XudpPacketConn`
//! implementing [`sing::AsyncPacketConn`] over any [`sing::AsyncStream`].

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use sing::{AsyncPacketConn, AsyncStream, PacketBuf, SocksHost, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

pub const STATUS_NEW: u8 = 1;
pub const STATUS_KEEP: u8 = 2;
pub const STATUS_END: u8 = 3;
pub const STATUS_KEEP_ALIVE: u8 = 4;
pub const OPTION_DATA: u8 = 1;
pub const OPTION_ERROR: u8 = 2;
pub const NETWORK_TCP: u8 = 1;
pub const NETWORK_UDP: u8 = 2;

pub const ADDR_IPV4: u8 = 1;
pub const ADDR_FQDN: u8 = 2;
pub const ADDR_IPV6: u8 = 3;

/// Encodes an XUDP outbound frame header (frame len + 5B header + VMess addr + payload len).
pub fn encode_xudp_header(
    is_new: bool,
    addr_type: u8,
    addr_bytes: &[u8],
    port: u16,
    data_len: u16,
) -> Result<Vec<u8>, &'static str> {
    let addr_wire_len = match addr_type {
        ADDR_IPV4 => {
            if addr_bytes.len() != 4 {
                return Err("invalid ipv4 length");
            }
            2 + 1 + 4
        }
        ADDR_IPV6 => {
            if addr_bytes.len() != 16 {
                return Err("invalid ipv6 length");
            }
            2 + 1 + 16
        }
        ADDR_FQDN => {
            if addr_bytes.len() > 255 {
                return Err("fqdn too long");
            }
            2 + 1 + 1 + addr_bytes.len()
        }
        _ => return Err("unknown address type"),
    };
    let frame_len = (5 + addr_wire_len) as u16;
    let mut out = Vec::with_capacity(2 + 5 + addr_wire_len + 2);
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.push(0);
    out.push(0);
    out.push(if is_new { STATUS_NEW } else { STATUS_KEEP });
    out.push(OPTION_DATA);
    out.push(NETWORK_UDP);
    out.extend_from_slice(&port.to_be_bytes());
    out.push(addr_type);
    if addr_type == ADDR_FQDN {
        out.push(addr_bytes.len() as u8);
    }
    out.extend_from_slice(addr_bytes);
    out.extend_from_slice(&data_len.to_be_bytes());
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XudpParsedAddr {
    pub addr_type: u8,
    pub addr_bytes: Vec<u8>,
    pub port: u16,
    pub payload_len: u16,
}

impl XudpParsedAddr {
    pub fn to_socksaddr(&self) -> io::Result<Socksaddr> {
        match self.addr_type {
            ADDR_IPV4 => {
                let b: [u8; 4] = self.addr_bytes.as_slice().try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid ipv4 bytes")
                })?;
                Ok(Socksaddr::from_ipv4(Ipv4Addr::from(b), self.port))
            }
            ADDR_IPV6 => {
                let b: [u8; 16] = self.addr_bytes.as_slice().try_into().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid ipv6 bytes")
                })?;
                let v6 = Ipv6Addr::from(b);
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Ok(Socksaddr::from_ipv4(v4, self.port))
                } else {
                    Ok(Socksaddr::from_ipv6(v6, self.port))
                }
            }
            ADDR_FQDN => {
                let host = String::from_utf8(self.addr_bytes.clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                Ok(Socksaddr::from_host_port(host, self.port))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown xudp address type",
            )),
        }
    }
}

/// Parses the remainder of a `StatusKeep` frame when `frame_len != 4`:
/// `buf` is the `frame_len - 2` bytes following the initial 6-byte prefix:
/// `[network(1B), port(2B BE), addr_type(1B), addr..., payload_len(2B BE)]`.
pub fn parse_xudp_keep_tail(buf: &[u8]) -> Result<XudpParsedAddr, &'static str> {
    if buf.len() < 1 + 2 + 1 + 2 {
        return Err("short xudp keep frame");
    }
    let mut off = 1; // skip network byte
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    off += 2;
    let addr_type = buf[off];
    off += 1;
    let addr_bytes = match addr_type {
        ADDR_IPV4 => {
            if off + 4 > buf.len() {
                return Err("short ipv4 address");
            }
            let v = buf[off..off + 4].to_vec();
            off += 4;
            v
        }
        ADDR_IPV6 => {
            if off + 16 > buf.len() {
                return Err("short ipv6 address");
            }
            let v = buf[off..off + 16].to_vec();
            off += 16;
            v
        }
        ADDR_FQDN => {
            if off >= buf.len() {
                return Err("short fqdn length");
            }
            let flen = buf[off] as usize;
            off += 1;
            if off + flen > buf.len() {
                return Err("short fqdn bytes");
            }
            let v = buf[off..off + flen].to_vec();
            off += flen;
            v
        }
        _ => return Err("unknown address type"),
    };
    if off + 2 > buf.len() {
        return Err("missing xudp payload length");
    }
    let payload_len = u16::from_be_bytes([buf[off], buf[off + 1]]);
    Ok(XudpParsedAddr {
        addr_type,
        addr_bytes,
        port,
        payload_len,
    })
}

pub fn encode_xudp_socksaddr_header(
    is_new: bool,
    destination: &Socksaddr,
    data_len: usize,
) -> io::Result<Vec<u8>> {
    if data_len > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "xudp datagram exceeds 65535 bytes",
        ));
    }
    let hdr = match &destination.host {
        SocksHost::Ipv4(v4) => {
            encode_xudp_header(is_new, ADDR_IPV4, &v4.octets(), destination.port, data_len as u16)
        }
        SocksHost::Ipv6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                encode_xudp_header(
                    is_new,
                    ADDR_IPV4,
                    &v4.octets(),
                    destination.port,
                    data_len as u16,
                )
            } else {
                encode_xudp_header(
                    is_new,
                    ADDR_IPV6,
                    &v6.octets(),
                    destination.port,
                    data_len as u16,
                )
            }
        }
        SocksHost::Fqdn(fqdn) => encode_xudp_header(
            is_new,
            ADDR_FQDN,
            fqdn.as_bytes(),
            destination.port,
            data_len as u16,
        ),
        SocksHost::Empty => Err("empty destination address"),
    };
    hdr.map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))
}

/// Async XUDP packet connection (`xudp.go:XUDPConn` parity).
pub struct XudpPacketConn<S> {
    reader: Mutex<ReadHalf<S>>,
    writer: Mutex<WriteHalf<S>>,
    local: Socksaddr,
    destination: Socksaddr,
    request_written: AtomicBool,
}

impl<S: AsyncStream> XudpPacketConn<S> {
    pub fn new(stream: S, destination: Socksaddr) -> Self {
        let local = stream.local_addr().unwrap_or_else(|_| Socksaddr::empty());
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
            local,
            destination,
            request_written: AtomicBool::new(false),
        }
    }

    pub fn set_request_written(&self, written: bool) {
        self.request_written.store(written, Ordering::Release);
    }
}

#[async_trait]
impl<S: AsyncStream> AsyncPacketConn for XudpPacketConn<S> {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut rd = self.reader.lock().await;
        loop {
            let mut prefix = [0u8; 6];
            rd.read_exact(&mut prefix).await?;
            let length = u16::from_be_bytes([prefix[0], prefix[1]]);
            if length < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid xudp frame length: {length}"),
                ));
            }
            let status = prefix[4];
            let option = prefix[5];
            let mut payload_len = 0u16;
            let mut have_payload_len = false;
            let destination = match status {
                STATUS_NEW => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected xudp frame new on client",
                    ));
                }
                STATUS_KEEP => {
                    if length != 4 {
                        let tail_len = (length as usize) - 2;
                        let mut tail = vec![0u8; tail_len];
                        rd.read_exact(&mut tail).await?;
                        let parsed = parse_xudp_keep_tail(&tail).map_err(|msg| {
                            io::Error::new(io::ErrorKind::InvalidData, msg)
                        })?;
                        payload_len = parsed.payload_len;
                        have_payload_len = true;
                        parsed.to_socksaddr()?
                    } else {
                        let mut plen = [0u8; 2];
                        rd.read_exact(&mut plen).await?;
                        payload_len = u16::from_be_bytes(plen);
                        have_payload_len = true;
                        self.destination.clone()
                    }
                }
                STATUS_END => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "xudp status end"));
                }
                STATUS_KEEP_ALIVE => {
                    if length > 4 {
                        let mut skip = vec![0u8; (length - 4) as usize];
                        rd.read_exact(&mut skip).await?;
                    }
                    self.destination.clone()
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected xudp frame status: {other}"),
                    ));
                }
            };

            if (option & OPTION_ERROR) != 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "remote closed"));
            }
            if (option & OPTION_DATA) == 0 {
                continue;
            }
            if !have_payload_len {
                payload_len = rd.read_u16().await?;
            }
            let plen = payload_len as usize;
            if buf.free_len() < plen {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet buffer"));
            }
            let dst_slice = buf.extend(plen);
            rd.read_exact(dst_slice).await?;
            return Ok(destination);
        }
    }

    async fn write_packet(&self, packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let mut wr = self.writer.lock().await;
        let is_new = !self.request_written.swap(true, Ordering::AcqRel);
        let hdr = encode_xudp_socksaddr_header(is_new, destination, packet.len())?;
        let mut wire = Vec::with_capacity(hdr.len() + packet.len());
        wire.extend_from_slice(&hdr);
        wire.extend_from_slice(packet.as_slice());
        wr.write_all(&wire).await?;
        wr.flush().await
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local.clone())
    }

    fn front_headroom(&self) -> usize {
        9 + 260
    }

    async fn close(&self) -> io::Result<()> {
        let mut wr = self.writer.lock().await;
        wr.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn xudp_packet_conn_roundtrip() {
        let (c1, c2) = tokio::io::duplex(65536);
        let dst1 = Socksaddr::from_ipv4(Ipv4Addr::new(1, 2, 3, 4), 53);
        let dst2 = Socksaddr::from_host_port("dns.google", 443);
        let x1 = XudpPacketConn::new(c1, dst1.clone());
        let x2 = XudpPacketConn::new(c2, dst1.clone());
        x1.set_request_written(true);

        x1.write_packet(PacketBuf::from_slice_with_headroom(16, b"pkt1", 0), &dst1)
            .await
            .unwrap();
        x1.write_packet(PacketBuf::from_slice_with_headroom(16, b"pkt2-fqdn", 0), &dst2)
            .await
            .unwrap();

        let mut b1 = PacketBuf::new_packet();
        let got_dst1 = x2.read_packet(&mut b1).await.unwrap();
        assert_eq!(got_dst1, dst1);
        assert_eq!(b1.as_slice(), b"pkt1");

        let mut b2 = PacketBuf::new_packet();
        let got_dst2 = x2.read_packet(&mut b2).await.unwrap();
        assert_eq!(got_dst2, dst2);
        assert_eq!(b2.as_slice(), b"pkt2-fqdn");
    }
}
