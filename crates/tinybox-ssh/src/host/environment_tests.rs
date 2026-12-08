//! Tests for carrying an environment over the connection on stdin.

use std::io::Write as _;
use std::process::{Command, Stdio};

use tinybox_core::{Error, ExecRequest};

use super::*;

#[test]
fn a_command_without_an_environment_is_sent_as_it_was_written() {
    let request = ExecRequest::new(["make"])
        .with_cwd("/srv/work")
        .with_stdin("payload");

    assert_eq!(script(&request), "cd '/srv/work' && 'make'");
    assert_eq!(stdin(&request), Some(b"payload".to_vec()));
    assert_eq!(stdin(&ExecRequest::new(["make"])), None);
}

#[test]
fn no_value_is_written_into_the_command() {
    let request = ExecRequest::new(["server"])
        .with_cwd("/srv/work")
        .with_env("PORT", "7788")
        .with_env("TOKEN", "opaque-bearer");

    let command = script(&request);

    assert!(command.starts_with("/bin/sh -c '"), "{command:?}");
    assert!(
        command.contains("cd '\\''/srv/work'\\'' || exit;"),
        "{command:?}"
    );
    assert!(command.ends_with("'\\''server'\\'''"), "{command:?}");
    assert!(!command.contains("opaque-bearer"), "{command:?}");
    assert!(!command.contains("7788"), "{command:?}");
}

#[test]
fn the_environment_is_sent_ahead_of_the_payload() {
    let request = ExecRequest::new(["server"])
        .with_env("PORT", "7788")
        .with_env("TOKEN", "opaque-bearer")
        .with_stdin([0, 1, 255]);

    let mut expected = b"export 'PORT=7788'\nexport 'TOKEN=opaque-bearer'\n\n".to_vec();
    expected.extend([0, 1, 255]);
    assert_eq!(stdin(&request), Some(expected));
}

#[test]
fn a_name_the_far_shell_could_not_export_is_refused() {
    for bad in ["", "1ST", "WITH-DASH", "WITH SPACE", "X;touch /tmp/marker"] {
        assert_eq!(
            check(&ExecRequest::new(["server"]).with_env(bad, "value")).err(),
            Some(Error::InvalidIdentifier {
                kind: "environment variable name",
                value: bad.to_owned(),
            }),
            "{bad:?} should be rejected as a variable name"
        );
    }
    assert_eq!(
        check(&ExecRequest::new(["server"]).with_env("_OK_1", "value")),
        Ok(())
    );
    for fine in [
        "TINYBOX_LINE",
        "tinybox",
        "my_tinybox_line",
        "tinybox_line",
        "tinybox_nl",
        "tinybox_apply",
    ] {
        assert_eq!(
            check(&ExecRequest::new(["server"]).with_env(fine, "value")),
            Ok(()),
            "{fine:?}"
        );
    }
}

#[test]
fn a_name_the_far_shell_manages_itself_is_refused() {
    for managed in [
        "UID",
        "EUID",
        "PPID",
        "RANDOM",
        "SECONDS",
        "LINENO",
        "OPTIND",
        "SHELLOPTS",
        "BASH_COMPAT",
        "BASH_XTRACEFD",
    ] {
        assert_eq!(
            check(&ExecRequest::new(["server"]).with_env(managed, "a[$(touch /tmp/marker)]")).err(),
            Some(Error::InvalidIdentifier {
                kind: "environment variable name managed by the far shell",
                value: managed.to_owned(),
            }),
            "{managed:?}"
        );
    }
    for fine in ["BASH_ENV", "BASHFUL", "PATH", "HOME", "IFS", "CDPATH"] {
        assert_eq!(
            check(&ExecRequest::new(["server"]).with_env(fine, "value")),
            Ok(()),
            "{fine:?}"
        );
    }
}

/// Run `request` as the far side would; `None` where no shell exists.
fn run(request: &ExecRequest) -> Option<String> {
    let mut child = Command::new("/bin/sh")
        .args(["-c", &script(request)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    if let (Some(mut pipe), Some(sent)) = (child.stdin.take(), stdin(request)) {
        pipe.write_all(&sent).ok()?;
    }
    let output = child.wait_with_output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[test]
fn a_shell_exports_every_value_and_leaves_the_payload_for_the_command() {
    let awkward = "it's $(echo no) `echo no`; \\ \"two  spaces\"\n\n third line $tinybox_nl $2\n";
    let request = ExecRequest::new(["sh", "-c", "printf '%s|%s|' \"$PLAIN\" \"$AWKWARD\"; cat"])
        .with_env("PLAIN", "7788")
        .with_env("AWKWARD", awkward)
        .with_stdin("payload\nbytes");

    let Some(output) = run(&request) else {
        return; // No shell on this host.
    };

    assert_eq!(output, format!("7788|{awkward}|payload\nbytes"));
}

#[test]
fn the_reader_leaves_nothing_of_its_own_in_the_command_s_environment() {
    let request = ExecRequest::new(["env"]).with_env("PORT", "7788");

    let Some(output) = run(&request) else {
        return; // No shell on this host.
    };

    assert!(output.contains("PORT=7788"), "{output:?}");
    assert!(
        !output.lines().any(|line| line.starts_with("tinybox_")),
        "{output:?}"
    );
}

#[test]
fn names_the_reader_once_used_keep_their_requested_values() {
    let request = ExecRequest::new([
        "sh",
        "-c",
        "printf '%s|%s|%s|' \"$tinybox_line\" \"$tinybox_nl\" \"$MULTI\"",
    ])
    .with_env("tinybox_line", "keep")
    .with_env("tinybox_nl", "X")
    .with_env("MULTI", "a\nb");

    let Some(output) = run(&request) else {
        return; // No shell on this host.
    };

    assert_eq!(output, "keep|X|a\nb|");
}

#[test]
fn a_multiline_value_is_unchanged_by_a_variable_named_like_the_reader_s_newline() {
    let request = ExecRequest::new([
        "sh",
        "-c",
        "printf '%s|%s|' \"$tinybox_nl\" \"$zz_multiline\"",
    ])
    .with_env("tinybox_nl", "X")
    .with_env("zz_multiline", "a\nb");

    let Some(output) = run(&request) else {
        return; // No shell on this host.
    };

    assert_eq!(output, "X|a\nb|");
}

#[test]
fn a_requested_cdpath_does_not_redirect_the_working_directory() {
    let scratch = std::env::temp_dir().join(format!("tinybox-cdpath-{}", std::process::id()));
    let elsewhere = scratch.join("elsewhere");
    let _ = std::fs::create_dir_all(elsewhere.join("work"));
    let _ = std::fs::create_dir_all(scratch.join("base/work"));
    let request = ExecRequest::new(["pwd"])
        .with_cwd("work")
        .with_env("CDPATH", elsewhere.display().to_string());
    let command = script(&request);

    let output = Command::new("/bin/sh")
        .args(["-c", &command])
        .current_dir(scratch.join("base"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()
        .and_then(|mut child| {
            child.stdin.take()?.write_all(&stdin(&request)?).ok()?;
            child.wait_with_output().ok()
        });
    let expected = scratch.join("base/work").canonicalize().ok();
    let printed = output.as_ref().map(|out| {
        let text = String::from_utf8_lossy(&out.stdout).trim_end().to_owned();
        let resolved = std::path::Path::new(&text).canonicalize().ok();
        (out.status.success(), text, resolved)
    });
    let _ = std::fs::remove_dir_all(&scratch);

    if let (Some((succeeded, text, resolved)), Some(expected)) = (printed, expected) {
        assert!(succeeded, "{text:?}");
        assert_eq!(resolved, Some(expected), "{text:?}");
    }
}
