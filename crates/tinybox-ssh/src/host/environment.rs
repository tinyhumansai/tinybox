//! Carrying a command's environment to the far side on standard input.
//!
//! The SSH exec channel carries one command string, which is an argument of
//! the local `ssh` client and of the remote shell. Environment values are sent
//! on the channel's standard input instead: [`stdin`] writes them ahead of the
//! caller's payload and [`script`] puts a reader for them in front of the
//! remote command.

use tinybox_core::shell::quote;
use tinybox_core::{Error, ExecRequest, Result};

const SHELL: &str = "/bin/sh";
const RESERVED_PREFIX: &str = "tinybox_";

/// Exports one quoted `export` statement per line until an empty line.
///
/// `read` consumes exactly one line, so the caller's payload is left for the
/// command. A truncated block exits rather than running the command with part
/// of its environment. `tinybox_nl` holds a newline; see [`export`].
const RECEIVE: &str = "tinybox_nl=$(printf '\\n.'); tinybox_nl=${tinybox_nl%.}; \
     while :; do \
     IFS= read -r tinybox_line || exit 125; \
     [ -n \"$tinybox_line\" ] || break; \
     eval \"$tinybox_line\" || exit 125; \
     done; ";

/// Refuse an environment the far shell could not export.
///
/// # Errors
///
/// Returns [`Error::InvalidIdentifier`] when a variable's name is not a shell
/// name or starts with `tinybox_`, the prefix of the reader's own variables.
pub(super) fn check(request: &ExecRequest) -> Result<()> {
    let refused = |key: &&String| !is_shell_name(key) || key.starts_with(RESERVED_PREFIX);
    if let Some(key) = request.env.keys().find(refused) {
        return Err(Error::InvalidIdentifier {
            kind: "environment variable name",
            value: key.clone(),
        });
    }
    Ok(())
}

/// The remote command for `request`, with the environment reader in front of
/// it when the request has an environment. No environment value appears in it.
pub(super) fn script(request: &ExecRequest) -> String {
    let command = tinybox_core::shell::script(&request.argv, request.cwd.as_deref());
    if request.env.is_empty() {
        return command;
    }
    format!("{SHELL} -c {}", quote(&format!("{RECEIVE}{command}")))
}

/// The standard input for `request`: its environment block, then its payload.
pub(super) fn stdin(request: &ExecRequest) -> Option<Vec<u8>> {
    if request.env.is_empty() {
        return request.stdin.clone();
    }

    let mut sent = String::new();
    for (key, value) in &request.env {
        sent.push_str(&export(key, value));
        sent.push('\n');
    }
    sent.push('\n');

    let mut sent = sent.into_bytes();
    if let Some(payload) = &request.stdin {
        sent.extend_from_slice(payload);
    }
    Some(sent)
}

/// One `export` statement on a single line, with each newline in the value
/// written as a reference to the reader's `tinybox_nl`.
fn export(key: &str, value: &str) -> String {
    let assignment = quote(&format!("{key}={value}")).replace('\n', "'\"$tinybox_nl\"'");
    format!("export {assignment}")
}

/// Whether `key` matches `[A-Za-z_][A-Za-z0-9_]*`.
fn is_shell_name(key: &str) -> bool {
    let mut chars = key.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
#[path = "environment_tests.rs"]
mod tests;
