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

/// Reads `export` statements, one per line, until an empty line, then runs
/// them with the newline and the statement as positional parameters, so no
/// requested variable name can collide with the reader's state.
///
/// `read` consumes exactly one line, so the caller's payload is left for the
/// command. A truncated block exits rather than running the command with part
/// of its environment.
const RECEIVE: &str = "tinybox_apply() { eval \"$1\"; }; \
     tinybox_nl=$(printf '\\n.'); tinybox_nl=${tinybox_nl%.}; \
     set --; \
     while IFS= read -r tinybox_line || exit 125; do \
     [ -n \"$tinybox_line\" ] || break; \
     set -- \"$@\" \"$tinybox_nl\" \"$tinybox_line\"; \
     done; \
     while [ $# -gt 0 ]; do tinybox_apply \"$2\" \"$1\" || exit 125; shift 2; done; \
     unset -f tinybox_apply; ";

/// Variables Bash assigns specially: read-only, or evaluating their value as
/// arithmetic, which would run a command substitution inside it.
const SHELL_MANAGED: &[&str] = &[
    "UID",
    "EUID",
    "PPID",
    "GROUPS",
    "SHELLOPTS",
    "BASHOPTS",
    "RANDOM",
    "SRANDOM",
    "SECONDS",
    "LINENO",
    "HISTCMD",
    "OPTIND",
    "FUNCNAME",
    "BASHPID",
    "EPOCHSECONDS",
    "EPOCHREALTIME",
];

/// Refuse an environment the far shell could not export.
///
/// # Errors
///
/// Returns [`Error::InvalidIdentifier`] when a variable's name is not a shell
/// name, or is one the far shell manages itself.
pub(super) fn check(request: &ExecRequest) -> Result<()> {
    for key in request.env.keys() {
        if !is_shell_name(key) {
            return Err(Error::InvalidIdentifier {
                kind: "environment variable name",
                value: key.clone(),
            });
        }
        if is_shell_managed(key) {
            return Err(Error::InvalidIdentifier {
                kind: "environment variable name managed by the far shell",
                value: key.clone(),
            });
        }
    }
    Ok(())
}

/// Whether `key` is a variable the far shell assigns itself.
fn is_shell_managed(key: &str) -> bool {
    SHELL_MANAGED.contains(&key) || (key.starts_with("BASH_") && key != "BASH_ENV")
}

/// The remote command for `request`, with the environment reader in front of
/// it when the request has an environment. No environment value appears in it.
/// The working directory is entered before the environment is applied, so a
/// requested `CDPATH` cannot redirect it.
pub(super) fn script(request: &ExecRequest) -> String {
    if request.env.is_empty() {
        return tinybox_core::shell::script(&request.argv, request.cwd.as_deref());
    }
    let change_directory = request.cwd.as_deref().map_or_else(String::new, |cwd| {
        format!("cd {} || exit; ", quote(&cwd.display().to_string()))
    });
    let command = tinybox_core::shell::command_line(&request.argv);
    format!(
        "{SHELL} -c {}",
        quote(&format!("{change_directory}{RECEIVE}{command}"))
    )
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
/// written as a reference to the newline the reader passes as `$2`.
fn export(key: &str, value: &str) -> String {
    let assignment = quote(&format!("{key}={value}")).replace('\n', "'\"$2\"'");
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
