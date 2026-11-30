//! V2Fly SeqPacket `packetaddr` codec (`packetaddr/conn.go` & `packetaddr.go` parity).

use std::io::{self, Cursor};

use async_trait::async_trait;
use sing::metadata::{AddressFamily, AddressSerializer};
use sing::{ArcPacketConn, AsyncPacketConn, PacketBuf, Socksaddr};

pub const SEQ_PACKET_MAGIC_ADDRESS: &str = "sp.packet-addr.v2fly.arpa";

pub const fn packetaddr_serializer() -> AddressSerializer {
    AddressSerializer::new()
        .with_family_byte(0x01, AddressFamily::Ipv4)
        .with_family_byte(0x02, AddressFamily::Ipv6)
}

pub static PACKETADDR_SERIALIZER: AddressSerializer = packetaddr_serializer();

/// Wraps an underlying [`ArcPacketConn`] with per-datagram `packetaddr` IP+port headers.
pub struct PacketAddrConn {
    inner: ArcPacketConn,
    bind_addr: Socksaddr,
}

impl PacketAddrConn {
    pub fn new(inner: ArcPacketConn, bind_addr: Socksaddr) -> Self {
        Self { inner, bind_addr }
    }

    pub fn bind_addr(&self) -> &Socksaddr {
        &self.bind_addr
    }
}

#[async_trait]
impl AsyncPacketConn for PacketAddrConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut raw = PacketBuf::new_packet();
        let _ = self.inner.read_packet(&mut raw).await?;
        let mut cursor = Cursor::new(raw.as_slice());
        let dst = PACKETADDR_SERIALIZER.read_addr_port(&mut cursor)?;
        let pos = cursor.position() as usize;
        let payload = &raw.as_slice()[pos..];
        if buf.free_len() < payload.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet buffer"));
        }
        buf.extend(payload.len()).copy_from_slice(payload);
        if let Some(sa) = dst.socket_addr()
            && let std::net::IpAddr::V6(v6) = sa.ip()
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Ok(Socksaddr::from_ipv4(v4, sa.port()));
        }
        Ok(dst)
    }

    async fn write_packet(&self, mut packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        if destination.is_domain() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("packetaddr: fqdn unsupported: {}", destination.host_str()),
            ));
        }
        let mut hdr = Vec::with_capacity(19);
        PACKETADDR_SERIALIZER.write_addr_port(&mut hdr, destination)?;
        if packet.front_headroom() >= hdr.len() {
            packet.extend_header(hdr.len()).copy_from_slice(&hdr);
            self.inner.write_packet(packet, &self.bind_addr).await
        } else {
            let mut combined = PacketBuf::with_headroom(
                self.inner.front_headroom(),
                hdr.len() + packet.len(),
                self.inner.rear_headroom(),
            );
            combined.put_slice(&hdr);
            combined.put_slice(packet.as_slice());
            self.inner.write_packet(combined, &self.bind_addr).await
        }
    }

    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn front_headroom(&self) -> usize {
        19 + self.inner.front_headroom()
    }

    async fn close(&self) -> io::Result<()> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn packetaddr_ipv4_roundtrip_and_fqdn_rejection() {
        let s1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let s2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let a1 = Socksaddr::from_socket_addr(s1.local_addr().unwrap());
        let a2 = Socksaddr::from_socket_addr(s2.local_addr().unwrap());

        let p1 = PacketAddrConn::new(s1, a2);
        let p2 = PacketAddrConn::new(s2, a1);

        let fqdn = Socksaddr::from_host_port("example.com", 53);
        assert!(p1
            .write_packet(PacketBuf::from_slice_with_headroom(24, b"x", 0), &fqdn)
            .await
            .is_err());

        let target = Socksaddr::from_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53);
        p1.write_packet(
            PacketBuf::from_slice_with_headroom(24, b"dns-payload", 0),
            &target,
        )
        .await
        .unwrap();

        let mut recv = PacketBuf::new_packet();
        let got_dst = p2.read_packet(&mut recv).await.unwrap();
        assert_eq!(got_dst, target);
        assert_eq!(recv.as_slice(), b"dns-payload");
    }
}
