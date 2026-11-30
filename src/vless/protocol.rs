//! VLESS v0 wire request/response & protobuf addons codec (`vless/protocol.go` parity).

use std::io::{self, Cursor, Read};

use sing::metadata::AddressSerializer;
use sing::varbin::{read_uvarint, uvarint_len, write_uvarint};
use sing::Socksaddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::COMMAND_MUX;
use crate::COMMAND_UDP;

pub const VERSION: u8 = 0;
pub const FLOW_VISION: &str = "xtls-rprx-vision";

pub struct FlowVisionCheck;

impl FlowVisionCheck {
    pub fn validate(flow: &str) -> io::Result<()> {
        match flow {
            "" | FLOW_VISION => Ok(()),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported flow: {other}"),
            )),
        }
    }
}

static VLESS_ADDR: AddressSerializer = AddressSerializer::vless();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub uuid: [u8; 16],
    pub command: u8,
    pub destination: Socksaddr,
    pub flow: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Addons {
    pub flow: String,
    pub seed: String,
}

pub fn decode_addons(bytes: &[u8]) -> io::Result<Addons> {
    let mut cur = Cursor::new(bytes);
    let mut addons = Addons::default();
    while (cur.position() as usize) < bytes.len() {
        let mut tag = [0u8; 1];
        Read::read_exact(&mut cur, &mut tag)?;
        match tag[0] {
            10 => {
                // (1 << 3) | 2 -> Flow
                let len = read_uvarint(&mut cur)? as usize;
                let rem = bytes.len() - (cur.position() as usize);
                if len > rem {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated vless flow addon",
                    ));
                }
                let mut fb = vec![0u8; len];
                Read::read_exact(&mut cur, &mut fb)?;
                addons.flow = String::from_utf8(fb)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
            18 => {
                // (2 << 3) | 2 -> Seed
                let len = read_uvarint(&mut cur)? as usize;
                let rem = bytes.len() - (cur.position() as usize);
                if len > rem {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated vless seed addon",
                    ));
                }
                let mut sb = vec![0u8; len];
                Read::read_exact(&mut cur, &mut sb)?;
                addons.seed = String::from_utf8(sb)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown vless protobuf header: {other}"),
                ));
            }
        }
    }
    Ok(addons)
}

pub fn addons_encoded_len(flow: &str) -> usize {
    if flow.is_empty() {
        0
    } else {
        1 + uvarint_len(flow.len() as u64) + flow.len()
    }
}

pub fn request_encoded_len(req: &Request) -> usize {
    let mut len = 1 + 16 + 1 + addons_encoded_len(&req.flow) + 1;
    if req.command != COMMAND_MUX {
        len += VLESS_ADDR.addr_port_len(&req.destination);
    }
    len
}

pub fn encode_request(req: &Request, out: &mut Vec<u8>) -> io::Result<()> {
    let addons_len = addons_encoded_len(&req.flow);
    if addons_len > u8::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vless addons exceed 255 bytes",
        ));
    }
    out.push(VERSION);
    out.extend_from_slice(&req.uuid);
    out.push(addons_len as u8);
    if addons_len > 0 {
        out.push(10);
        write_uvarint(out, req.flow.len() as u64)?;
        out.extend_from_slice(req.flow.as_bytes());
    }
    out.push(req.command);
    if req.command != COMMAND_MUX {
        VLESS_ADDR.write_addr_port(out, &req.destination)?;
    }
    Ok(())
}

pub fn encode_packet_request(req: &Request, initial_payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + initial_payload.len());
    out.push(VERSION);
    out.extend_from_slice(&req.uuid);
    out.push(0); // UDP packet request omits flow addons (`protocol.go:WritePacketRequest`)
    out.push(COMMAND_UDP);
    VLESS_ADDR.write_addr_port(&mut out, &req.destination)?;
    if !initial_payload.is_empty() {
        out.extend_from_slice(&(initial_payload.len() as u16).to_be_bytes());
        out.extend_from_slice(initial_payload);
    }
    Ok(out)
}

pub async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Request> {
    let version = reader.read_u8().await?;
    if version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown vless version: {version}"),
        ));
    }
    let mut uuid = [0u8; 16];
    reader.read_exact(&mut uuid).await?;
    let addons_len = reader.read_u8().await? as usize;
    let flow = if addons_len > 0 {
        let mut ab = vec![0u8; addons_len];
        reader.read_exact(&mut ab).await?;
        decode_addons(&ab)?.flow
    } else {
        String::new()
    };
    let command = reader.read_u8().await?;
    let destination = if command != COMMAND_MUX {
        VLESS_ADDR.read_addr_port_async(reader).await?
    } else {
        Socksaddr::empty()
    };
    Ok(Request {
        uuid,
        command,
        destination,
        flow,
    })
}

pub async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<()> {
    let version = reader.read_u8().await?;
    if version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown vless response version: {version}"),
        ));
    }
    let addons_len = reader.read_u8().await? as usize;
    if addons_len > 0 {
        let mut skip = vec![0u8; addons_len];
        reader.read_exact(&mut skip).await?;
    }
    Ok(())
}

pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    initial_payload: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2 + initial_payload.len());
    buf.push(VERSION);
    buf.push(0);
    buf.extend_from_slice(initial_payload);
    writer.write_all(&buf).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vless_request_and_response_roundtrip() {
        let req = Request {
            uuid: [0x55; 16],
            command: 1,
            destination: Socksaddr::from_host_port("xray.example", 443),
            flow: FLOW_VISION.to_string(),
        };
        let mut wire = Vec::new();
        encode_request(&req, &mut wire).unwrap();
        assert_eq!(wire.len(), request_encoded_len(&req));

        let mut rd = &wire[..];
        let parsed = read_request(&mut rd).await.unwrap();
        assert_eq!(parsed, req);
    }
}
