use std::time::Duration;

use agent_ai_proxy_core::DpiStrategy;
use agent_ai_proxy_core::dpi::{
    DpiDesyncStream, TlsClientHelloInspector, pad_dns_edns0, split_tls_record_at_sni,
    split_tls_record_chunks,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn build_synthetic_client_hello(host: &str) -> Vec<u8> {
    let host_bytes = host.as_bytes();

    // Server Name extension (0x0000)
    let mut sni_ext_data = Vec::new();
    let list_len = (1 + 2 + host_bytes.len()) as u16;
    sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_data.push(0x00); // host_name
    sni_ext_data.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(host_bytes);

    let mut extensions = Vec::new();
    // Dummy supported_groups extension before SNI to test extension scanning
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&[0x00, 0x02, 0x00, 0x1d]);

    // SNI extension
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data);

    // ClientHello body
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xaa; 32]); // Random
    body.push(0x20); // Session ID len = 32
    body.extend_from_slice(&[0xbb; 32]); // Session ID
    body.extend_from_slice(&4u16.to_be_bytes()); // Cipher suites len
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    body.push(0x01); // Compression methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    // Handshake header
    let hs_len = body.len();
    let mut handshake = vec![
        0x01, // ClientHello
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&body);

    // TLS record header
    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn reassemble_tls_records(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !data.is_empty() {
        assert!(data.len() >= 5, "truncated TLS record header");
        assert_eq!(data[0], 0x16);
        let len = u16::from_be_bytes([data[3], data[4]]) as usize;
        assert!(len > 0, "empty TLS record");
        assert!(data.len() >= 5 + len, "truncated TLS record body");
        out.extend_from_slice(&data[5..5 + len]);
        data = &data[5 + len..];
    }
    out
}

#[test]
fn sni_inspector_finds_sni_and_splits_tls_record_without_corrupting_payload() {
    let ch = build_synthetic_client_hello("cloudcode-pa.googleapis.com");
    let loc = TlsClientHelloInspector::find_sni(&ch).expect("sni");
    assert_eq!(loc.host, "cloudcode-pa.googleapis.com");

    let split = split_tls_record_at_sni(&ch).expect("split");
    assert_eq!(split.len(), ch.len() + 5);
    assert_eq!(split[0], 0x16);
    assert_eq!(reassemble_tls_records(&split), &ch[5..]);

    let chunks = split_tls_record_chunks(&ch, 16).expect("chunks");
    assert!(chunks.len() > ch.len() + 5);
    assert_eq!(reassemble_tls_records(&chunks), &ch[5..]);

    // Malformed / truncated inputs never panic.
    assert!(TlsClientHelloInspector::find_sni(&[]).is_none());
    assert!(TlsClientHelloInspector::find_sni(&ch[..10]).is_none());
    assert!(split_tls_record_at_sni(b"GET / HTTP/1.1\r\n\r\n").is_none());
    assert!(split_tls_record_chunks(&ch, 0).is_none());
}

#[tokio::test]
async fn dpi_desync_stream_passes_non_tls_and_fragmented_writes_without_deadlock() {
    // 1. Plain HTTP "GET / HTTP/1.1\r\n\r\n" passes through immediately on write+flush.
    let (client, mut server) = tokio::io::duplex(4096);
    let mut wrapped = DpiDesyncStream::new(client, DpiStrategy::TlsRecordSplit);
    let http_req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

    tokio::time::timeout(Duration::from_secs(2), async {
        wrapped.write_all(http_req).await.unwrap();
        wrapped.flush().await.unwrap();
    })
    .await
    .expect("plain HTTP must not deadlock");

    let mut received = vec![0u8; http_req.len()];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, http_req);

    // 2. TLS ClientHello written 1 byte at a time buffers until complete record, then flushes split records.
    let ch = build_synthetic_client_hello("api.openai.com");
    let (client2, mut server2) = tokio::io::duplex(8192);
    let mut wrapped2 = DpiDesyncStream::new(client2, DpiStrategy::TlsRecordSplit);

    tokio::time::timeout(Duration::from_secs(2), async {
        for &b in &ch {
            wrapped2.write_all(&[b]).await.unwrap();
        }
        wrapped2.flush().await.unwrap();
        // Subsequent payload after ClientHello also flows cleanly.
        wrapped2.write_all(b"POST_HS").await.unwrap();
        wrapped2.flush().await.unwrap();
        wrapped2.shutdown().await.unwrap();
    })
    .await
    .expect("1-byte fragmented ClientHello must not deadlock");

    let mut all = Vec::new();
    server2.read_to_end(&mut all).await.unwrap();
    assert_eq!(all.len(), ch.len() + 5 + b"POST_HS".len());
    let (tls_part, tail) = all.split_at(ch.len() + 5);
    assert_eq!(tail, b"POST_HS");
    assert_eq!(reassemble_tls_records(tls_part), &ch[5..]);
}

#[test]
fn edns0_padding_pads_dns_query_to_block_boundary_with_valid_opt() {
    // Minimal DNS query for example.com A (33 bytes, ARCOUNT = 0)
    let mut query = vec![
        0x12, 0x34, // ID
        0x01, 0x00, // Standard query, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ];
    query.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let padded = pad_dns_edns0(&query, 128);
    assert_eq!(padded.len() % 128, 0);
    assert_eq!(padded.len(), 128);
    assert_eq!(u16::from_be_bytes([padded[10], padded[11]]), 1); // ARCOUNT=1
    // OPT starts at query.len(): root 0x00 + TYPE 0x0029
    assert_eq!(padded[query.len()], 0x00);
    assert_eq!(
        u16::from_be_bytes([padded[query.len() + 1], padded[query.len() + 2]]),
        41
    );
    // Option code 12 (Padding)
    assert_eq!(
        u16::from_be_bytes([padded[query.len() + 11], padded[query.len() + 12]]),
        12
    );

    // Calling pad_dns_edns0 on a packet that already has an OPT RR updates RDLEN without adding a second OPT RR.
    let repadded = pad_dns_edns0(&padded, 256);
    assert_eq!(repadded.len(), 256);
    assert_eq!(u16::from_be_bytes([repadded[10], repadded[11]]), 1);
}

#[tokio::test]
async fn dpi_desync_stream_handles_multichunk_and_tcp_multisplit() {
    let ch = build_synthetic_client_hello("gemini.google.com");

    // TlsRecordMultiChunk(24)
    let (c1, mut s1) = tokio::io::duplex(8192);
    let mut w1 = DpiDesyncStream::new(c1, DpiStrategy::TlsRecordMultiChunk { chunk_size: 24 });
    w1.write_all(&ch).await.unwrap();
    w1.shutdown().await.unwrap();
    let mut out1 = Vec::new();
    s1.read_to_end(&mut out1).await.unwrap();
    assert!(out1.len() > ch.len() + 5);
    assert_eq!(reassemble_tls_records(&out1), &ch[5..]);

    // TcpMultiSplit with delay_ms = 1
    let (c2, mut s2) = tokio::io::duplex(8192);
    let mut w2 = DpiDesyncStream::new(c2, DpiStrategy::TcpMultiSplit { delay_ms: 1 });
    w2.write_all(&ch).await.unwrap();
    w2.shutdown().await.unwrap();
    let mut out2 = Vec::new();
    s2.read_to_end(&mut out2).await.unwrap();
    assert_eq!(out2, ch);

    // AutoCombo
    let (c3, mut s3) = tokio::io::duplex(8192);
    let mut w3 = DpiDesyncStream::new(c3, DpiStrategy::AutoCombo);
    w3.write_all(&ch).await.unwrap();
    w3.shutdown().await.unwrap();
    let mut out3 = Vec::new();
    s3.read_to_end(&mut out3).await.unwrap();
    assert_eq!(out3.len(), ch.len() + 5);
    assert_eq!(reassemble_tls_records(&out3), &ch[5..]);
}
