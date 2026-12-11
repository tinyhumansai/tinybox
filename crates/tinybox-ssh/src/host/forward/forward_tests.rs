//! Tests for the SSH port forward.
//!
//! Driving a real tunnel needs a real sshd, which is `live_ssh.rs`'s job. What
//! is checked here is everything that does not: the flags chosen, the refusal a
//! chained host gets, and — by standing an ordinary child process in for `ssh`
//! — that waiting really does resolve when the tunnel's socket appears and
//! really does give up when the child dies.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tempfile::TempDir;
use tinybox_core::{Capability, Error, ExecOutput, ExecRequest, ForwardGuard as _, Host, Result};

use super::super::{SshHost, SshTarget};
use super::{
    Carrier, LISTEN_TIMEOUT, Relay, SocketDirectory, SshTunnel, exit_diagnostic, holds_socket,
    tunnel_command, wait_until_listening,
};

/// A host that is not `local`, so an [`SshHost`] wrapping it is a chain.
#[derive(Debug)]
struct NotLocal;

#[async_trait]
impl Host for NotLocal {
    fn name(&self) -> &'static str {
        "ssh"
    }

    async fn run(&self, _request: &ExecRequest) -> Result<ExecOutput> {
        Ok(ExecOutput::new(0, Vec::new(), Vec::new()))
    }
}

/// A destination in a reserved TLD, so no test can reach a real machine.
fn target() -> Result<SshTarget> {
    SshTarget::new("builder@example.invalid")
}

/// A directory holding no socket, so nothing can ever accept at `s` in it.
fn empty_directory() -> Result<TempDir> {
    TempDir::new().map_err(|error| Error::io("tempdir", &error))
}

/// Start `argv` as a stand-in for the `ssh` that would carry a tunnel.
fn stand_in(argv: &[&str]) -> Result<SshTunnel> {
    SshTunnel::spawn(&argv.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
}

#[tokio::test]
async fn the_chosen_port_stays_bound_while_the_forward_is_open() -> Result<()> {
    let relay = Relay::bind(Carrier::Stdio(vec!["cat".to_owned()])).await?;

    let second = TcpListener::bind(relay.local_addr());

    assert_eq!(
        second.err().map(|error| error.kind()),
        Some(std::io::ErrorKind::AddrInUse)
    );
    Ok(())
}

#[test]
fn the_tunnel_binds_a_private_socket_not_a_local_port() -> Result<()> {
    let argv = tunnel_command(
        &target()?,
        Path::new("/tmp/tbx-1/s"),
        ([10, 0, 0, 5], 7788).into(),
    );

    // No remote command: a login shell on the far side is one more thing that
    // can fail, and this connection has no use for one.
    assert!(argv.contains(&"-N".to_owned()), "{argv:?}");
    // Without this, a refused forward leaves `ssh` connected and idle, which
    // looks exactly like success until the first connection attempt.
    assert!(
        argv.contains(&"ExitOnForwardFailure=yes".to_owned()),
        "{argv:?}"
    );
    let spec = argv
        .iter()
        .position(|part| part == "-L")
        .map(|at| &argv[at + 1]);
    assert_eq!(spec.map(String::as_str), Some("/tmp/tbx-1/s:10.0.0.5:7788"));
    // The destination is last, so nothing after it can be read as a flag.
    assert_eq!(
        argv.last().map(String::as_str),
        Some("builder@example.invalid")
    );
    Ok(())
}

#[test]
fn the_tunnel_inherits_the_targets_connection_settings() -> Result<()> {
    // A forward that ignored `--ssh-port` or `BatchMode` would behave
    // differently from every other command against the same target.
    let argv = tunnel_command(
        &target()?.with_port(2222),
        Path::new("/tmp/tbx-1/s"),
        ([127, 0, 0, 1], 2).into(),
    );

    assert!(argv.contains(&"BatchMode=yes".to_owned()), "{argv:?}");
    assert!(argv.contains(&"2222".to_owned()), "{argv:?}");
    Ok(())
}

#[tokio::test]
async fn an_unrelated_local_listener_is_not_taken_for_the_tunnel() -> Result<()> {
    let _unrelated = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| Error::io("bind", &e))?;
    let directory = empty_directory()?;
    let mut tunnel = stand_in(&["sleep", "30"])?;

    let outcome = wait_until_listening(
        &mut tunnel,
        &directory.path().join("s"),
        Duration::from_millis(200),
    )
    .await;

    tunnel.close();
    match outcome.err() {
        Some(Error::Backend { message, .. }) => {
            assert!(message.contains("did not start accepting"), "{message:?}");
        }
        other => assert_eq!(format!("{other:?}"), "a backend error"),
    }
    Ok(())
}

#[tokio::test]
async fn waiting_resolves_when_the_tunnels_socket_appears() -> Result<()> {
    let directory = empty_directory()?;
    let socket = directory.path().join("s");
    let _listening =
        tokio::net::UnixListener::bind(&socket).map_err(|e| Error::io("bind a socket", &e))?;
    let mut tunnel = stand_in(&["sleep", "30"])?;

    let outcome = wait_until_listening(&mut tunnel, &socket, LISTEN_TIMEOUT).await;

    tunnel.close();
    assert!(outcome.is_ok(), "{outcome:?}");
    Ok(())
}

#[test]
fn the_socket_directory_is_private_and_removed_on_close() -> Result<()> {
    let directory = SocketDirectory::create()?;
    let path = directory.0.clone();
    let mode = std::fs::metadata(&path)
        .map_err(|e| Error::io("stat", &e))?
        .permissions()
        .mode();
    let mut tunnel = stand_in(&["sleep", "30"])?;
    tunnel.directory = Some(directory);

    tunnel.close();

    assert_eq!(mode & 0o777, 0o700);
    assert!(!path.exists(), "{}", path.display());
    Ok(())
}

#[tokio::test]
async fn a_tunnel_that_dies_is_reported_with_its_own_diagnostic() -> Result<()> {
    // Waiting out the full timeout for a process that has already exited would
    // turn a rejected key into a ten-second hang and then a message saying
    // nothing about why.
    let directory = empty_directory()?;
    let mut tunnel = stand_in(&["/bin/sh", "-c", "echo 'Permission denied' >&2; exit 255"])?;

    let outcome =
        wait_until_listening(&mut tunnel, &directory.path().join("s"), LISTEN_TIMEOUT).await;

    match outcome.err() {
        Some(Error::Backend { message, .. }) => {
            assert!(message.contains("Permission denied"), "{message:?}");
        }
        other => assert_eq!(format!("{other:?}"), "a backend error"),
    }
    Ok(())
}

#[tokio::test]
async fn waiting_gives_up_rather_than_holding_a_tunnel_that_never_works() -> Result<()> {
    // A tunnel whose `ssh` is alive but never binds — a forward the server
    // silently dropped — has no event to wait for, so only the deadline ends
    // it. Reported with the deadline in it, because "it did not work" without
    // "and I waited this long" tells an operator nothing.
    let directory = empty_directory()?;
    let mut tunnel = stand_in(&["sleep", "30"])?;

    let outcome = wait_until_listening(
        &mut tunnel,
        &directory.path().join("s"),
        Duration::from_millis(1),
    )
    .await;

    tunnel.close();
    match outcome.err() {
        Some(Error::Backend { message, .. }) => {
            assert!(message.contains("did not start accepting"), "{message:?}");
            assert!(message.contains("1ms"), "{message:?}");
        }
        other => assert_eq!(format!("{other:?}"), "a backend error"),
    }
    Ok(())
}

#[test]
fn a_silent_exit_still_says_something() -> Result<()> {
    // An error with no message is the least useful thing this could report.
    let mut tunnel = stand_in(&["/bin/sh", "-c", "exit 1"])?;
    let _ = tunnel.child.wait();

    assert_eq!(
        exit_diagnostic(&mut tunnel),
        "ssh exited before the forward was established"
    );
    Ok(())
}

#[test]
fn closing_a_tunnel_twice_is_harmless() -> Result<()> {
    // `Forward`'s `Drop` calls this, and a test may have called it already.
    let mut tunnel = stand_in(&["sleep", "30"])?;

    tunnel.close();
    tunnel.close();
    Ok(())
}

#[test]
fn a_missing_program_is_reported_rather_than_silently_absent() {
    let outcome = stand_in(&["tinybox-no-such-program-exists"]);

    assert!(matches!(outcome.err(), Some(Error::Io { .. })));
}

#[tokio::test]
async fn a_chained_host_refuses_rather_than_tunnelling_from_the_wrong_machine() -> Result<()> {
    // Every other operation composes, because it is a command line the inner
    // host runs. A tunnel is a process that has to keep running, so opening it
    // here would put it on this machine and report an address leading nowhere.
    let chained = SshHost::new(Arc::new(NotLocal), target()?);

    let outcome = chained.forward(([127, 0, 0, 1], 7788).into()).await;

    assert_eq!(
        outcome.err(),
        Some(Error::Unsupported {
            sandbox: "ssh".to_owned(),
            capability: Capability::PortForward,
        })
    );
    Ok(())
}

#[tokio::test]
async fn an_unreachable_destination_settles_quickly_instead_of_hanging() -> Result<()> {
    // `BatchMode=yes` is what makes this settle at all: without it `ssh` would
    // prompt for a password nobody is there to answer, and the call would hang
    // rather than fail.
    //
    // Which way it settles is not asserted: the property that matters is that
    // no outcome takes the full `LISTEN_TIMEOUT`.
    let host = SshHost::new(Arc::new(tinybox_host::LocalHost::new()), target()?);

    let started = std::time::Instant::now();
    let outcome = host.forward(([127, 0, 0, 1], 7788).into()).await;
    let elapsed = started.elapsed();

    assert!(elapsed < LISTEN_TIMEOUT, "took {elapsed:?}");
    if let Err(error) = outcome {
        assert!(
            matches!(
                error,
                Error::Backend {
                    operation: "open a port forward",
                    ..
                } | Error::Io { .. } // No `ssh` binary on this host.
            ),
            "unexpected error: {error:?}"
        );
    }
    Ok(())
}

#[test]
fn a_socket_base_that_ssh_could_not_bind_is_refused() {
    let name = format!("tbx-{}", "0".repeat(32));
    assert!(holds_socket(Path::new("/tmp"), &name));
    assert!(holds_socket(Path::new("/var/folders/ab/cdef/T"), &name));
    assert!(!holds_socket(Path::new("/tmp/a:b"), &name));
    assert!(!holds_socket(Path::new("/tmp/50%d"), &name));
    assert!(!holds_socket(Path::new("/tmp/${HOME}"), &name));
    assert!(!holds_socket(
        Path::new(&format!("/tmp/{}", "d".repeat(80))),
        &name
    ));
}
