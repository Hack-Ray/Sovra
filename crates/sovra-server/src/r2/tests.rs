use std::{
    io::{BufRead, BufReader, ErrorKind, Read},
    net::{Ipv4Addr, TcpListener},
    thread,
    time::{Duration, Instant},
};

use sovra_protocol::{GroupId, Seq};

use super::*;

#[test]
fn conditional_upload_and_retirement_use_one_opaque_object() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut config = R2Config::new(
        "abcdef0123456789abcdef0123456789",
        "queue-fixture",
        "fixture_access_key",
        "fixture_signing_key",
        &"ab".repeat(32),
    )
    .unwrap();
    config.endpoint = format!("http://{}", listener.local_addr().unwrap());
    let storage = config.bind([0xEF; 16]);
    let key = ColdKey {
        group: GroupId(0x0123456789abcdeffedcba9876543210),
        seq: Seq(42),
    };
    let name = storage.object_name(key);
    assert_eq!(
        name,
        "v1/24d7da74f1045db465bc171fd226ffe58903896b96f7c0e3153cada35450213c"
    );
    assert!(!name.contains("0123456789abcdeffedcba9876543210"));
    assert_ne!(
        storage.object_name(ColdKey {
            seq: Seq(43),
            ..key
        }),
        name
    );

    let server = thread::spawn(move || {
        let mut object: Option<Vec<u8>> = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        for _ in 0..12 {
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "fixture request timed out");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("could not accept fixture request: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut first_line = String::new();
            reader.read_line(&mut first_line).unwrap();
            let mut fields = first_line.split_whitespace();
            let method = fields.next().unwrap();
            assert_eq!(fields.next().unwrap(), format!("/queue-fixture/{name}"));
            let mut content_length = 0;
            let mut conditional = false;
            let mut authorization = false;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                let (header, value) = line.split_once(':').unwrap();
                match header.to_ascii_lowercase().as_str() {
                    "content-length" => content_length = value.trim().parse().unwrap(),
                    "if-none-match" => conditional = value.trim() == "*",
                    "authorization" => {
                        let value = value.trim();
                        authorization = value
                            .starts_with("AWS4-HMAC-SHA256 Credential=fixture_access_key/")
                            && value.contains("/auto/s3/aws4_request");
                    }
                    _ => {}
                }
            }
            assert!(authorization);
            let mut uploaded = vec![0; content_length];
            reader.read_exact(&mut uploaded).unwrap();
            let (status, body) = match (method, conditional, object.as_ref()) {
                ("PUT", true, Some(_)) => ("412 Precondition Failed", &[][..]),
                ("PUT", true, None) => {
                    assert_eq!(&uploaded[32..], &[0, 0xff, 1]);
                    object = Some(uploaded);
                    ("200 OK", &[][..])
                }
                ("PUT", false, _) => {
                    assert!(uploaded.is_empty());
                    object = Some(uploaded);
                    ("200 OK", &[][..])
                }
                ("GET", false, Some(body)) => ("200 OK", body.as_slice()),
                ("GET", false, None) => ("404 Not Found", &b"fixture detail must stay private"[..]),
                _ => panic!("unexpected fixture request"),
            };
            let mut stream = reader.into_inner();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(body).unwrap();
        }
    });

    let data = [0, 0xff, 1];
    assert_eq!(storage.get(key).unwrap_err(), unavailable());
    storage.put_once(key, &data).unwrap();
    storage.put_once(key, &data).unwrap();
    assert!(storage.put_once(key, &[2]).is_err());
    assert_eq!(storage.get(key).unwrap(), data);
    storage.delete(key).unwrap();
    storage.delete(key).unwrap();
    assert!(storage.put_once(key, &data).is_err());
    assert!(storage.get(key).is_err());
    server.join().unwrap();
}
