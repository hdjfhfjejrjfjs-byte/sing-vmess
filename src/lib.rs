#![forbid(unsafe_code)]
//! `sing-vmess` — Pure-Rust Tokio async VMess, VLESS, safe `xtls-rprx-vision`, XUDP, Cool v1 Mux,
//! and V2Fly `packetaddr` library built on top of `sing`.

use std::io;

use async_trait::async_trait;
use sing::metadata::AddressSerializer;
use sing::{ArcPacketConn, BoxStream, CancelToken, Socksaddr};

pub mod chunk;
pub mod client;
pub mod crypto;
pub mod kdf;
pub mod mux;
pub mod packetaddr;
pub mod service;
pub mod uuid_util;
pub mod vless;
pub mod xudp;

pub use client::{Client, ClientOptions, UnixTimeFn, VmessClientPacketConn, VmessClientStream};
pub use mux::{handle_mux_connection, MuxConnWrapper};
pub use service::{Service, ServiceOptions, VmessServerStream};
pub use uuid_util::{format_uuid, parse_user_uuid};
pub use xudp::XudpPacketConn;

pub const PROTOCOL_VERSION: u8 = 1;
pub const READ_CHUNK_SIZE: usize = 16384;
pub const WRITE_CHUNK_SIZE: usize = 15000;
pub const CACHE_DURATION_SECONDS: i64 = 120;

pub const SECURITY_TYPE_LEGACY: u8 = 1;
pub const SECURITY_TYPE_AUTO: u8 = 2;
pub const SECURITY_TYPE_AES_128_GCM: u8 = 3;
pub const SECURITY_TYPE_CHACHA20_POLY1305: u8 = 4;
pub const SECURITY_TYPE_NONE: u8 = 5;
pub const SECURITY_TYPE_ZERO: u8 = 6;

pub const COMMAND_TCP: u8 = 1;
pub const COMMAND_UDP: u8 = 2;
pub const COMMAND_MUX: u8 = 3;

pub const REQUEST_OPTION_CHUNK_STREAM: u8 = 1;
pub const REQUEST_OPTION_CONNECTION_REUSE: u8 = 2;
pub const REQUEST_OPTION_CHUNK_MASKING: u8 = 4;
pub const REQUEST_OPTION_GLOBAL_PADDING: u8 = 8;
pub const REQUEST_OPTION_AUTHENTICATED_LENGTH: u8 = 16;

pub fn mux_destination() -> Socksaddr {
    Socksaddr::from_host_port("v1.mux.cool", 666)
}

pub const fn address_serializer() -> AddressSerializer {
    AddressSerializer::vless()
}

pub const fn auto_security_type() -> u8 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "s390x"))]
    {
        SECURITY_TYPE_AES_128_GCM
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "s390x")))]
    {
        SECURITY_TYPE_CHACHA20_POLY1305
    }
}

pub const fn reader_overhead(security: u8, option: u8) -> usize {
    match security {
        SECURITY_TYPE_NONE => {
            if (option & REQUEST_OPTION_CHUNK_STREAM) != 0
                && (option & REQUEST_OPTION_AUTHENTICATED_LENGTH) != 0
            {
                2 + crypto::CIPHER_OVERHEAD
            } else {
                0
            }
        }
        SECURITY_TYPE_LEGACY => {
            if (option & REQUEST_OPTION_CHUNK_STREAM) != 0 {
                4
            } else {
                0
            }
        }
        SECURITY_TYPE_AES_128_GCM | SECURITY_TYPE_CHACHA20_POLY1305 => crypto::CIPHER_OVERHEAD,
        _ => 0,
    }
}

/// Async inbound connection handler for VMess and VLESS services (`vmess.Handler` / `vless.Handler` parity).
#[async_trait]
pub trait VmessHandler<U>: Send + Sync {
    async fn new_connection(
        &self,
        user: U,
        cancel: CancelToken,
        conn: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()>;

    async fn new_packet_connection(
        &self,
        user: U,
        cancel: CancelToken,
        conn: ArcPacketConn,
        source: Socksaddr,
        destination: Socksaddr,
    ) -> io::Result<()>;
}
