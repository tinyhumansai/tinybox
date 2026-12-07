//! The local end of a forward.
//!
//! A [`Relay`] binds a loopback port once and keeps the listener for the
//! forward's whole life, so the address handed to a caller is never free for
//! anything else to take. Each accepted connection is joined to a [`Carrier`].

use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tinybox_core::{Error, ForwardGuard, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

#[cfg(any(not(unix), test))]
use super::SshTarget;

/// How long to back off when the listener cannot accept.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// What an accepted connection is joined to.
#[derive(Debug)]
pub(super) enum Carrier {
    /// The socket a long-lived `ssh -L` listens on.
    #[cfg(unix)]
    Socket(PathBuf),
    /// A command started per connection, speaking over its stdin and stdout.
    #[cfg(any(not(unix), test))]
    Stdio(Vec<String>),
}

impl Carrier {
    /// Copy bytes both ways until either side is done. A carrier that cannot
    /// be reached drops `inbound`, which closes it.
    async fn carry(&self, mut inbound: TcpStream) {
        match self {
            #[cfg(unix)]
            Self::Socket(path) => {
                if let Ok(mut outbound) = tokio::net::UnixStream::connect(path).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            }
            #[cfg(any(not(unix), test))]
            Self::Stdio(argv) => {
                let spawned = tokio::process::Command::new(&argv[0])
                    .args(&argv[1..])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn();
                let Ok(mut child) = spawned else { return };
                if let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) {
                    let mut outbound = tokio::io::join(stdout, stdin);
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
                let _ = child.kill().await;
            }
        }
    }
}

/// The `ssh` command that carries one connection to `remote` over its stdio.
#[cfg(any(not(unix), test))]
pub(super) fn stdio_command(target: &SshTarget, remote: SocketAddr) -> Vec<String> {
    let mut argv = vec!["ssh".to_owned()];
    argv.extend(target.connection_flags());
    argv.push("-W".to_owned());
    argv.push(remote.to_string());
    argv.push(target.destination().to_owned());
    argv
}

/// A loopback listener, bound until [`close`](ForwardGuard::close).
#[derive(Debug)]
pub(super) struct Relay {
    local: SocketAddr,
    listener: Option<TcpListener>,
    accepting: Option<JoinHandle<()>>,
}

impl Relay {
    /// Bind a loopback port the operating system chooses.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when no port can be bound.
    pub(super) async fn bind() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|error| Error::io("bind a local port for a forward", &error))?;
        let local = listener
            .local_addr()
            .map_err(|error| Error::io("read a forward's local address", &error))?;
        Ok(Self {
            local,
            listener: Some(listener),
            accepting: None,
        })
    }

    pub(super) const fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Start joining accepted connections to `carrier`.
    pub(super) fn serve(&mut self, carrier: Carrier) {
        let Some(listener) = self.listener.take() else {
            return;
        };
        let carrier = Arc::new(carrier);
        self.accepting = Some(tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((inbound, _)) => {
                            let carrier = Arc::clone(&carrier);
                            connections.spawn(async move { carrier.carry(inbound).await });
                        }
                        Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
                    },
                    Some(_) = connections.join_next() => {}
                }
            }
        }));
    }
}

impl ForwardGuard for Relay {
    fn close(&mut self) {
        self.listener = None;
        if let Some(accepting) = self.accepting.take() {
            accepting.abort();
        }
    }
}

#[cfg(all(test, unix))]
#[path = "relay_tests.rs"]
mod tests;
