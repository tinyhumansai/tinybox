//! Tests for the local end of a forward.
//!
//! A socket in a temporary directory stands in for the tunnel, and `cat` for
//! the per-connection `ssh`.

use std::time::Duration;

use tempfile::TempDir;
use tinybox_core::{Error, ForwardGuard as _, Result};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixListener};

use super::super::SshTarget;
use super::{Carrier, Relay, stdio_command};

fn directory() -> Result<TempDir> {
    TempDir::new().map_err(|error| Error::io("tempdir", &error))
}

/// Send `ping` through `relay` and return what comes back.
async fn round_trip(relay: &Relay) -> Result<[u8; 4]> {
    let mut stream = TcpStream::connect(relay.local_addr())
        .await
        .map_err(|e| Error::io("connect", &e))?;
    stream
        .write_all(b"ping")
        .await
        .map_err(|e| Error::io("write", &e))?;
    let mut reply = [0_u8; 4];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| Error::io("read", &e))?;
    Ok(reply)
}

#[tokio::test]
async fn bytes_cross_the_relay_both_ways() -> Result<()> {
    let directory = directory()?;
    let socket = directory.path().join("s");
    let far = UnixListener::bind(&socket).map_err(|e| Error::io("bind a socket", &e))?;
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = far.accept().await {
            let (mut read, mut write) = stream.split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        }
    });
    let relay = Relay::bind(Carrier::Socket(socket)).await?;

    assert_eq!(&round_trip(&relay).await?, b"ping");
    Ok(())
}

#[tokio::test]
async fn the_stdio_carrier_carries_bytes_both_ways() -> Result<()> {
    let relay = Relay::bind(Carrier::Stdio(vec!["cat".to_owned()])).await?;

    assert_eq!(&round_trip(&relay).await?, b"ping");
    Ok(())
}

#[tokio::test]
async fn a_stdio_carrier_that_cannot_start_closes_the_connection() -> Result<()> {
    let relay = Relay::bind(Carrier::Stdio(vec![
        "tinybox-no-such-program-exists".to_owned(),
    ]))
    .await?;

    let mut stream = TcpStream::connect(relay.local_addr())
        .await
        .map_err(|e| Error::io("connect", &e))?;
    let mut rest = Vec::new();
    let read = stream.read_to_end(&mut rest).await;

    assert_eq!(read.ok(), Some(0));
    Ok(())
}

#[tokio::test]
async fn closing_ends_open_connections_and_frees_the_port() -> Result<()> {
    let mut relay = Relay::bind(Carrier::Stdio(vec!["cat".to_owned()])).await?;
    let local = relay.local_addr();
    let mut stream = TcpStream::connect(local)
        .await
        .map_err(|e| Error::io("connect", &e))?;
    stream
        .write_all(b"ping")
        .await
        .map_err(|e| Error::io("write", &e))?;
    let mut reply = [0_u8; 4];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|e| Error::io("read", &e))?;

    relay.close();

    let mut rest = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(matches!(ended, Ok(Ok(0) | Err(_))), "{ended:?}");
    let mut rebound = tokio::net::TcpListener::bind(local).await;
    for _ in 0..20 {
        if rebound.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        rebound = tokio::net::TcpListener::bind(local).await;
    }
    assert!(rebound.is_ok(), "{rebound:?}");
    Ok(())
}

#[test]
fn the_stdio_carrier_names_only_the_far_address() -> Result<()> {
    let target = SshTarget::new("builder@example.invalid")?.with_port(2222);

    let argv = stdio_command(&target, ([10, 0, 0, 5], 7788).into());

    assert_eq!(argv.first().map(String::as_str), Some("ssh"));
    assert!(argv.contains(&"BatchMode=yes".to_owned()), "{argv:?}");
    assert!(argv.contains(&"2222".to_owned()), "{argv:?}");
    assert!(!argv.contains(&"-L".to_owned()), "{argv:?}");
    assert!(
        argv.contains(&"ServerAliveInterval=15".to_owned()),
        "{argv:?}"
    );
    assert_eq!(
        argv[argv.len() - 3..],
        ["-W", "10.0.0.5:7788", "builder@example.invalid"]
    );
    Ok(())
}

#[tokio::test]
async fn dropping_a_relay_frees_the_port() -> Result<()> {
    let relay = Relay::bind(Carrier::Stdio(vec!["cat".to_owned()])).await?;
    let local = relay.local_addr();

    drop(relay);

    let mut rebound = tokio::net::TcpListener::bind(local).await;
    for _ in 0..20 {
        if rebound.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        rebound = tokio::net::TcpListener::bind(local).await;
    }
    assert!(rebound.is_ok(), "{rebound:?}");
    Ok(())
}
