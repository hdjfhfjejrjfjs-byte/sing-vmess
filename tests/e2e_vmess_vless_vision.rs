use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use async_trait::async_trait;
use rcgen::{CertificateParams, KeyPair};
use sing::tls::{TlsClientOptions, TlsServerOptions, UtlsFingerprint};
use sing::{ArcPacketConn, AsyncPacketConn, BoxStream, CancelToken, PacketBuf, Socksaddr};
use sing_vmess::vless::{
    self, OuterRecordFraming, VisionBypassTransport, FLOW_VISION,
};
use sing_vmess::{
    Client, ClientOptions, MuxConnWrapper, Service, ServiceOptions, VmessHandler,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct EchoProxyHandler;

#[async_trait]
impl VmessHandler<String> for EchoProxyHandler {
    async fn new_connection(
        &self,
        _user: String,
        _cancel: CancelToken,
        mut conn: BoxStream,
        _source: Socksaddr,
        _destination: Socksaddr,
    ) -> io::Result<()> {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = conn.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            conn.write_all(&buf[..n]).await?;
            conn.flush().await?;
        }
        let _ = conn.shutdown().await;
        Ok(())
    }

    async fn new_packet_connection(
        &self,
        _user: String,
        _cancel: CancelToken,
        conn: ArcPacketConn,
        _source: Socksaddr,
        _destination: Socksaddr,
    ) -> io::Result<()> {
        loop {
            let mut pkt = PacketBuf::new_packet();
            let Ok(dst) = conn.read_packet(&mut pkt).await else {
                break;
            };
            let mut reply = b"ECHO:".to_vec();
            reply.extend_from_slice(pkt.as_slice());
            if conn
                .write_packet(PacketBuf::from_slice_with_headroom(32, &reply, 0), &dst)
                .await
                .is_err()
            {
                break;
            }
        }
        Ok(())
    }
}

fn generate_self_signed_pem(domain: &str) -> (Vec<u8>, Vec<u8>) {
    let key_pair = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec![domain.to_string()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    (
        cert.pem().into_bytes(),
        key_pair.serialize_pem().into_bytes(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_all_security_modes_tcp_early_and_replay_guard() {
    let user_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
    let cases = [
        ("aes-128-gcm", 0usize, ClientOptions::default(), false),
        ("aes-128-gcm", 0usize, ClientOptions::default(), true),
        (
            "chacha20-poly1305",
            0usize,
            ClientOptions {
                global_padding: true,
                authenticated_length: true,
                time_fn: None,
            },
            false,
        ),
        (
            "none",
            0usize,
            ClientOptions {
                global_padding: true,
                authenticated_length: false,
                time_fn: None,
            },
            true,
        ),
        ("aes-128-cfb", 4usize, ClientOptions::default(), false),
    ];

    for (sec, alter_id, opts, early) in cases {
        let svc = Arc::new(Service::new(
            Arc::new(EchoProxyHandler),
            ServiceOptions::default(),
        ));
        svc.update_users(&["u1".to_string()], &[user_id.to_string()], &[alter_id])
            .unwrap();
        let cli = Client::new(user_id, sec, alter_id, opts).unwrap();

        let (c1, c2) = tokio::io::duplex(131072);
        let svc_task = {
            let svc = Arc::clone(&svc);
            tokio::spawn(async move {
                svc.new_connection(
                    CancelToken::new(),
                    c2,
                    Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 12345),
                )
                .await
            })
        };

        let dst = Socksaddr::from_host_port("example.com", 80);
        let mut conn = if early {
            cli.dial_early_conn(c1, dst).unwrap()
        } else {
            cli.dial_conn(c1, dst).await.unwrap()
        };

        let payload = b"hello-vmess-pure-rust-tokio!".repeat(700);
        conn.write_all(&payload).await.unwrap();
        conn.flush().await.unwrap();

        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload, "sec={sec} alter_id={alter_id} early={early}");
        conn.shutdown().await.unwrap();
        drop(conn);
        let _ = svc_task.await;
    }

    // Verify anti-replay protection rejects replayed AEAD handshake wire bytes
    let svc = Arc::new(Service::new(
        Arc::new(EchoProxyHandler),
        ServiceOptions::default(),
    ));
    svc.update_users(&["u1".to_string()], &[user_id.to_string()], &[0])
        .unwrap();
    let cli = Client::new(user_id, "aes-128-gcm", 0, ClientOptions::default()).unwrap();
    let (cap_in, mut cap_out) = tokio::io::duplex(65536);
    let mut c_owned = cli
        .dial_early_conn(cap_in, Socksaddr::from_host_port("replay.example", 443))
        .unwrap();
    c_owned.write_all(b"ping").await.unwrap();
    c_owned.flush().await.unwrap();
    drop(c_owned);
    let mut captured = Vec::new();
    cap_out.read_to_end(&mut captured).await.unwrap();
    let captured_first = captured.clone();

    // First delivery succeeds
    let (mut replay1_w, replay1_r) = tokio::io::duplex(65536);
    let writer_task = tokio::spawn(async move {
        replay1_w.write_all(&captured_first).await.unwrap();
        replay1_w.shutdown().await.unwrap();
        let mut sink = Vec::new();
        let _ = replay1_w.read_to_end(&mut sink).await;
    });
    svc.new_connection(
        CancelToken::new(),
        replay1_r,
        Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 1001),
    )
    .await
    .unwrap();
    writer_task.await.unwrap();

    // Second identical delivery must fail with replay error!
    let (mut replay2_w, replay2_r) = tokio::io::duplex(65536);
    replay2_w.write_all(&captured).await.unwrap();
    drop(replay2_w);
    let err = svc
        .new_connection(
            CancelToken::new(),
            replay2_r,
            Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 1002),
        )
        .await
        .expect_err("replayed vmess handshake must be rejected");
    assert!(err.to_string().contains("replayed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_udp_xudp_and_cool_mux_end_to_end() {
    let user_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
    let svc = Arc::new(Service::new(
        Arc::new(EchoProxyHandler),
        ServiceOptions::default(),
    ));
    svc.update_users(&["u1".to_string()], &[user_id.to_string()], &[0])
        .unwrap();
    let cli = Client::new(user_id, "aes-128-gcm", 0, ClientOptions::default()).unwrap();

    // 1. CommandUDP
    {
        let (c1, c2) = tokio::io::duplex(65536);
        let svc_cl = Arc::clone(&svc);
        tokio::spawn(async move {
            let _ = svc_cl
                .new_connection(
                    CancelToken::new(),
                    c2,
                    Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 2001),
                )
                .await;
        });
        let dst = Socksaddr::from_ipv4(Ipv4Addr::new(1, 1, 1, 1), 53);
        let pkt_conn = cli.dial_early_packet_conn(c1, dst.clone()).unwrap();
        pkt_conn
            .write_packet(PacketBuf::from_slice_with_headroom(16, b"udp-q1", 0), &dst)
            .await
            .unwrap();
        let mut resp = PacketBuf::new_packet();
        let got_dst = pkt_conn.read_packet(&mut resp).await.unwrap();
        assert_eq!(got_dst, dst);
        assert_eq!(resp.as_slice(), b"ECHO:udp-q1");
    }

    // 2. XUDP over CommandMux
    {
        let (c1, c2) = tokio::io::duplex(65536);
        let svc_cl = Arc::clone(&svc);
        tokio::spawn(async move {
            let _ = svc_cl
                .new_connection(
                    CancelToken::new(),
                    c2,
                    Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 2002),
                )
                .await;
        });
        let dst1 = Socksaddr::from_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53);
        let dst2 = Socksaddr::from_host_port("dns.quad9.net", 5353);
        let xudp = cli.dial_xudp_packet_conn(c1, dst1.clone()).await.unwrap();
        xudp.write_packet(PacketBuf::from_slice_with_headroom(16, b"xudp-1", 0), &dst1)
            .await
            .unwrap();
        let mut r1 = PacketBuf::new_packet();
        let gd1 = xudp.read_packet(&mut r1).await.unwrap();
        assert_eq!(gd1, dst1);
        assert_eq!(r1.as_slice(), b"ECHO:xudp-1");

        xudp.write_packet(PacketBuf::from_slice_with_headroom(16, b"xudp-2", 0), &dst2)
            .await
            .unwrap();
        let mut r2 = PacketBuf::new_packet();
        let gd2 = xudp.read_packet(&mut r2).await.unwrap();
        assert_eq!(gd2, dst2);
        assert_eq!(r2.as_slice(), b"ECHO:xudp-2");
    }

    // 3. MuxConnWrapper over Cool v1 Mux
    {
        let vless_svc = Arc::new(vless::Service::new(Arc::new(EchoProxyHandler)));
        vless_svc
            .update_users(
                &["u1".to_string()],
                &[user_id.to_string()],
                &[String::new()],
            )
            .unwrap();
        let (vc1, vc2) = tokio::io::duplex(65536);
        let vs_cl = Arc::clone(&vless_svc);
        tokio::spawn(async move {
            let _ = vs_cl
                .new_connection(
                    CancelToken::new(),
                    vc2,
                    Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 2004),
                    None,
                )
                .await;
        });
        let raw_vless_mux = vless::VlessClientStream::new(
            vc1,
            vless::Request {
                uuid: sing_vmess::parse_user_uuid(user_id),
                command: sing_vmess::COMMAND_MUX,
                destination: sing_vmess::mux_destination(),
                flow: String::new(),
            },
        )
        .unwrap();
        let mut mux_tcp =
            MuxConnWrapper::new(raw_vless_mux, Socksaddr::from_host_port("tcp.mux", 8080));
        mux_tcp.write_all(b"cool-mux-tcp-stream").await.unwrap();
        mux_tcp.flush().await.unwrap();
        let mut echo = [0u8; 19];
        mux_tcp.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"cool-mux-tcp-stream");
    }
}

/// Handler that terminates an INNER TLS 1.3 server over the VLESS Vision stream and echoes plaintext!
struct InnerTls13EchoHandler {
    inner_acceptor: Arc<dyn sing::tls::TlsServerAcceptor>,
}

#[async_trait]
impl VmessHandler<String> for InnerTls13EchoHandler {
    async fn new_connection(
        &self,
        _user: String,
        cancel: CancelToken,
        conn: BoxStream,
        _source: Socksaddr,
        _destination: Socksaddr,
    ) -> io::Result<()> {
        let mut inner_tls = self.inner_acceptor.accept(&cancel, conn).await?;
        let mut buf = vec![0u8; 16384];
        loop {
            let n = inner_tls.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            inner_tls.write_all(&buf[..n]).await?;
            inner_tls.flush().await?;
        }
        let _ = inner_tls.shutdown().await;
        Ok(())
    }

    async fn new_packet_connection(
        &self,
        _user: String,
        _cancel: CancelToken,
        _conn: ArcPacketConn,
        _source: Socksaddr,
        _destination: Socksaddr,
    ) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_vision_safe_tls13_direct_splice_over_rustls_and_boring_utls() {
    let user_id = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
    let (outer_cert, outer_key) = generate_self_signed_pem("outer.vision.test");
    let (inner_cert, inner_key) = generate_self_signed_pem("inner.target.test");

    let inner_acceptor = TlsServerOptions {
        cert_pem: inner_cert.clone(),
        key_pem: inner_key,
        ..TlsServerOptions::default()
    }
    .build()
    .unwrap();
    let inner_connector = TlsClientOptions {
        server_name: "inner.target.test".to_string(),
        root_pem_certs: vec![inner_cert],
        ..TlsClientOptions::default()
    }
    .build()
    .unwrap();

    for utls_fp in [None, Some(UtlsFingerprint::Chrome)] {
        let outer_acceptor = TlsServerOptions {
            cert_pem: outer_cert.clone(),
            key_pem: outer_key.clone(),
            force_boring: utls_fp.is_some(),
            ..TlsServerOptions::default()
        }
        .build()
        .unwrap();
        let outer_connector = TlsClientOptions {
            server_name: "outer.vision.test".to_string(),
            root_pem_certs: vec![outer_cert.clone()],
            utls_fingerprint: utls_fp,
            ..TlsClientOptions::default()
        }
        .build()
        .unwrap();

        let vless_svc = Arc::new(vless::Service::new(Arc::new(InnerTls13EchoHandler {
            inner_acceptor: Arc::clone(&inner_acceptor),
        })));
        vless_svc
            .update_users(
                &["vision-user".to_string()],
                &[user_id.to_string()],
                &[FLOW_VISION.to_string()],
            )
            .unwrap();
        let vless_cli = vless::Client::new(user_id, FLOW_VISION).unwrap();

        let (raw_c, raw_s) = tokio::io::duplex(262144);
        let (srv_carrier, srv_bypass) =
            VisionBypassTransport::wrap(Box::new(raw_s), OuterRecordFraming::TlsRecord);
        let (cli_carrier, cli_bypass) =
            VisionBypassTransport::wrap(Box::new(raw_c), OuterRecordFraming::TlsRecord);

        let srv_bypass_obs = srv_bypass.clone();
        let server_task = tokio::spawn(async move {
            let cancel = CancelToken::new();
            let outer_tls = outer_acceptor
                .accept(&cancel, Box::new(srv_carrier))
                .await
                .unwrap();
            let outer_stream: BoxStream = outer_tls;
            vless_svc
                .new_connection(
                    cancel,
                    outer_stream,
                    Socksaddr::from_ipv4(Ipv4Addr::LOCALHOST, 9443),
                    Some(srv_bypass),
                )
                .await
                .unwrap();
        });

        let cancel = CancelToken::new();
        let outer_tls = outer_connector
            .connect(&cancel, Box::new(cli_carrier))
            .await
            .unwrap();
        let outer_stream: BoxStream = outer_tls;
        let vision_stream = vless_cli
            .dial_early_conn(
                outer_stream,
                Socksaddr::from_host_port("inner.target.test", 443),
                Some(cli_bypass.clone()),
            )
            .unwrap();

        // Perform INNER TLS 1.3 handshake over VLESS Vision!
        let mut inner_tls = inner_connector
            .connect(&cancel, vision_stream)
            .await
            .unwrap();

        // Exchange large multi-record TLS 1.3 application data:
        // First write triggers COMMAND_PADDING_DIRECT; subsequent writes flow raw over the spliced stream!
        for round in 0..4 {
            let msg = format!("vision-splice-round-{round}-").repeat(1200);
            inner_tls.write_all(msg.as_bytes()).await.unwrap();
            inner_tls.flush().await.unwrap();

            let mut echoed = vec![0u8; msg.len()];
            inner_tls.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, msg.as_bytes(), "utls={utls_fp:?} round={round}");
        }

        // Prove BOTH client and server transitioned BOTH read & write halves to raw zero-double-encryption direct splice!
        assert!(
            cli_bypass.is_direct_write_active(),
            "client direct_write must activate for utls={utls_fp:?}"
        );
        assert!(
            cli_bypass.is_direct_read_active(),
            "client direct_read must activate for utls={utls_fp:?}"
        );
        assert!(
            srv_bypass_obs.is_direct_write_active(),
            "server direct_write must activate for utls={utls_fp:?}"
        );
        assert!(
            srv_bypass_obs.is_direct_read_active(),
            "server direct_read must activate for utls={utls_fp:?}"
        );

        inner_tls.shutdown().await.unwrap();
        drop(inner_tls);
        server_task.await.unwrap();
    }
}
