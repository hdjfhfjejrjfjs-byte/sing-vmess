//! VLESS v0 client, server, wire protocol, and safe `xtls-rprx-vision` splice transport.

pub mod client;
pub mod protocol;
pub mod service;
pub mod vision;

pub use client::{Client, VlessClientPacketConn, VlessClientStream};
pub use protocol::{Addons, Request, FLOW_VISION, VERSION};
pub use service::{Service, VlessServerStream};
pub use vision::{
    OuterRecordFraming, VisionBypassHandle, VisionBypassTransport, VisionOuterCarrier,
    VisionStream, COMMAND_PADDING_CONTINUE, COMMAND_PADDING_DIRECT, COMMAND_PADDING_END,
};
