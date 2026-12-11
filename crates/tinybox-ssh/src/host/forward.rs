//! Making a port on the far machine reachable from this one.
//!
//! Everything else in this crate builds a command line and hands it to an inner
//! [`Host`](tinybox_core::Host) to run to completion. A tunnel cannot work that
//! way: it *is* the running process, and it has to outlive the call that
//! created it.
//!
//! The local port is bound once and held until the [`Forward`] is dropped; `ssh
//! -N -L` listens on a socket in a private directory and each connection
//! accepted on the port is relayed to it.

use std::net::SocketAddr;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use tinybox_core::{Error, ForwardGuard};
use tinybox_core::{Forward, Result};

use super::target::SshTarget;

mod relay;

use relay::{Carrier, Relay};

/// How long to wait for the tunnel's socket to start accepting.
#[cfg(unix)]
const LISTEN_TIMEOUT: Duration = Duration::from_secs(10);

/// How often to retry the connect while waiting.
#[cfg(unix)]
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The longest socket path accepted on every supported Unix, with room for the
/// terminating byte (macOS allows 104 in all).
#[cfg(unix)]
const MAX_SOCKET_PATH: usize = 100;

/// The name of the tunnel's socket inside its directory.
#[cfg(unix)]
const SOCKET_NAME: &str = "s";

/// The `ssh` command that carries a forward and nothing else.
///
/// Pure, and separate from spawning it, for the reason ADR 0004 gives for
/// `tinybox-docker`'s `args` module: which flags a backend chooses is the
/// interesting part, and it should be assertable as a value rather than only
/// observable by running the tool.
#[cfg(unix)]
fn tunnel_command(target: &SshTarget, socket: &Path, remote: SocketAddr) -> Vec<String> {
    let mut argv = vec!["ssh".to_owned()];
    argv.extend(target.connection_flags());
    argv.push("-N".to_owned());
    argv.push("-o".to_owned());
    argv.push("ExitOnForwardFailure=yes".to_owned());
    argv.push("-o".to_owned());
    argv.push("ServerAliveInterval=15".to_owned());
    argv.push("-L".to_owned());
    argv.push(format!("{}:{remote}", socket.display()));
    argv.push(target.destination().to_owned());
    argv
}

/// A directory only this user can enter, removed when dropped.
#[cfg(unix)]
#[derive(Debug)]
struct SocketDirectory(PathBuf);

#[cfg(unix)]
impl SocketDirectory {
    /// Create a new directory under the system's temporary one.
    ///
    /// The name is short because a socket path has a small fixed limit.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the directory cannot be created, which
    /// includes the path already existing.
    fn create() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;

        let name = format!("tbx-{}", uuid::Uuid::new_v4().simple());
        let base = socket_base(&name)?;
        let path = base.join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| Error::io("create a directory for a forward's socket", &error))?;
        Ok(Self(path))
    }

    fn socket(&self) -> PathBuf {
        self.0.join(SOCKET_NAME)
    }
}

/// The directory to create the socket directory in: the system's temporary
/// one, or `/tmp` when that cannot hold a socket `ssh -L` can bind.
#[cfg(unix)]
fn socket_base(name: &str) -> Result<PathBuf> {
    let temporary = std::env::temp_dir();
    let fallback = PathBuf::from("/tmp");
    for base in [&temporary, &fallback] {
        if holds_socket(base, name) {
            return Ok(base.clone());
        }
    }
    Err(Error::Backend {
        sandbox: super::NAME.to_owned(),
        operation: "open a port forward",
        message: format!(
            "no directory can hold the forward's socket: {} is too long or contains a character ssh -L reads as a delimiter",
            temporary.display()
        ),
    })
}

/// Whether a socket at `base/name/SOCKET_NAME` fits the platform's socket path
/// limit and avoids the characters OpenSSH's `-L` parser treats specially.
#[cfg(unix)]
fn holds_socket(base: &Path, name: &str) -> bool {
    let Some(base) = base.to_str() else {
        return false;
    };
    base.len() + name.len() + SOCKET_NAME.len() + 2 <= MAX_SOCKET_PATH
        && !base.contains([':', '%', '$', '\\'])
}

#[cfg(unix)]
impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A child process holding a forward open, with the local listener and the
/// socket directory that belong to it. All three end when the [`Forward`] that
/// owns it is dropped.
#[cfg(unix)]
#[derive(Debug)]
struct SshTunnel {
    child: Child,
    relay: Option<Relay>,
    directory: Option<SocketDirectory>,
}

#[cfg(unix)]
impl SshTunnel {
    /// Start `argv`, with every stream detached except the stderr a failure
    /// diagnostic is read from.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the program cannot be started at all — no
    /// `ssh` on `PATH` being the usual reason.
    fn spawn(argv: &[String]) -> Result<Self> {
        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]);
        command.stdin(Stdio::null());
        command.stdout(Stdio::null());
        command.stderr(Stdio::piped());

        let child = command
            .spawn()
            .map_err(|error| Error::io("spawn ssh for a port forward", &error))?;
        Ok(Self {
            child,
            relay: None,
            directory: None,
        })
    }
}

#[cfg(unix)]
impl ForwardGuard for SshTunnel {
    fn close(&mut self) {
        if let Some(mut relay) = self.relay.take() {
            relay.close();
        }
        // Both results are deliberately ignored: a tunnel whose `ssh` already
        // exited is closed, which is the state this method exists to reach.
        // `wait` follows `kill` so the child is reaped rather than left a
        // zombie for the lifetime of the host process.
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.directory = None;
    }
}

/// Open a tunnel from a local loopback port to `remote` on `target`.
///
/// The returned address is bound before `ssh` starts and stays bound until the
/// [`Forward`] is dropped.
///
/// # What a successful return proves, and what it does not
///
/// It proves the tunnel's own socket is accepting. It does **not** prove the
/// far port is reachable: only the far side knows, and a connection made while
/// it is not is accepted and then closed.
///
/// So a caller that needs a *working* endpoint must check the endpoint. That is
/// not a shortcoming of this function: whatever is listening over there has its
/// own readiness, later than the tunnel's, and only the caller knows how to ask
/// about it.
///
/// The forward runs on the async runtime that opened it, and stops carrying
/// connections when that runtime does.
///
/// # Errors
///
/// Returns [`Error::Io`] when a local port cannot be bound, the socket
/// directory cannot be created or `ssh` cannot be started, and
/// [`Error::Backend`] when `ssh` exits before its socket appears, or when it
/// never appears within [`LISTEN_TIMEOUT`].
#[cfg(unix)]
pub(super) async fn open(target: &SshTarget, remote: SocketAddr) -> Result<Forward> {
    let directory = SocketDirectory::create()?;
    let socket = directory.socket();
    let relay = Relay::bind(Carrier::Socket(socket.clone())).await?;
    let local = relay.local_addr();

    let mut tunnel = SshTunnel::spawn(&tunnel_command(target, &socket, remote))?;
    tunnel.directory = Some(directory);
    tunnel.relay = Some(relay);

    match wait_until_listening(&mut tunnel, &socket, LISTEN_TIMEOUT).await {
        Ok(()) => Ok(Forward::guarded(local, Box::new(tunnel))),
        Err(error) => {
            tunnel.close();
            Err(error)
        }
    }
}

/// Open a forward from a local loopback port to `remote` on `target`.
///
/// The returned address is bound until the [`Forward`] is dropped. Each
/// connection to it starts its own `ssh -W`, so a destination that cannot be
/// reached shows up on first use rather than here.
///
/// # Errors
///
/// Returns [`tinybox_core::Error::Io`] when a local port cannot be bound.
#[cfg(not(unix))]
pub(super) async fn open(target: &SshTarget, remote: SocketAddr) -> Result<Forward> {
    let relay = Relay::bind(Carrier::Stdio(relay::stdio_command(target, remote))).await?;
    let local = relay.local_addr();
    Ok(Forward::guarded(local, Box::new(relay)))
}

/// Wait until the tunnel accepts on `socket`, or the tunnel dies, or `timeout`
/// runs out.
///
/// The deadline is a parameter rather than a constant read here so the
/// giving-up path is reachable in a test without waiting out
/// [`LISTEN_TIMEOUT`]; `open` supplies that constant.
///
/// Asynchronous throughout: `Host::forward` is called from a runtime worker,
/// and a ten-second blocking poll there would stall every other task sharing
/// that thread.
#[cfg(unix)]
async fn wait_until_listening(
    tunnel: &mut SshTunnel,
    socket: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if tokio::net::UnixStream::connect(socket).await.is_ok() {
            return Ok(());
        }
        // An `ssh` that has already exited is never going to start listening,
        // so report its own diagnostic instead of waiting out the deadline.
        if let Ok(Some(_)) = tunnel.child.try_wait() {
            return Err(Error::Backend {
                sandbox: super::NAME.to_owned(),
                operation: "open a port forward",
                message: exit_diagnostic(tunnel),
            });
        }
        if Instant::now() >= deadline {
            return Err(Error::Backend {
                sandbox: super::NAME.to_owned(),
                operation: "open a port forward",
                message: format!(
                    "the forward did not start accepting on {} within {}ms",
                    socket.display(),
                    timeout.as_millis()
                ),
            });
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Whatever `ssh` said on its way out.
///
/// Falls back to a description rather than an empty string: an error with no
/// message is the least useful thing this could report.
#[cfg(unix)]
fn exit_diagnostic(tunnel: &mut SshTunnel) -> String {
    use std::io::Read as _;

    let mut text = String::new();
    if let Some(stderr) = tunnel.child.stderr.as_mut() {
        let _ = stderr.read_to_string(&mut text);
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "ssh exited before the forward was established".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(all(test, unix))]
#[path = "forward/forward_tests.rs"]
mod test;
