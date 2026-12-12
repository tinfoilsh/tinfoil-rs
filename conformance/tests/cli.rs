//! Runs the adapter binary itself: argument dispatch, stdin, stdout and the
//! process exit code.

// Test helpers: a failure to spawn or parse is a test failure.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tinfoil_conformance::{EXIT_INTERNAL, EXIT_MALFORMED, EXIT_REJECTED, EXIT_UNSUPPORTED};

fn adapter(arguments: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tinfoil-conformance"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The adapter may exit without reading, which closes the pipe.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn capabilities_are_printed_as_json() {
    let output = adapter(&["capabilities"], "");
    assert_eq!(output.status.code(), Some(0));
    let capabilities = stdout_json(&output);
    assert_eq!(capabilities["sdk"], "tinfoil-rs");
    assert!(capabilities["v3"]["stages_supported"].is_array());
}

#[test]
fn a_stage_reads_stdin_and_reports_its_exit_code() {
    let output = adapter(&["v3-check-envelope"], r#"{"schema_version":"1"}"#);
    // The input carries an empty document, which the stage rejects when it
    // is compiled in.
    let want = if cfg!(tinfoil_conformance) {
        EXIT_REJECTED
    } else {
        EXIT_UNSUPPORTED
    };
    assert_eq!(output.status.code(), Some(want));
    let json = stdout_json(&output);
    assert_eq!(json["stage"], "v3-check-envelope");
    assert_eq!(json["accepted"], false);
}

#[test]
fn capabilities_list_the_stages_of_this_build() {
    let capabilities = stdout_json(&adapter(&["capabilities"], ""));
    let stages = capabilities["v3"]["stages_supported"].as_array().unwrap();
    for stage in [
        "v3-check-envelope",
        "v3-check-timestamped-envelope",
        "v3-authenticate-approval",
        "v3-verify-timestamp",
        "v3-authenticate-containers",
    ] {
        let listed = stages.iter().any(|listed| listed == stage);
        assert_eq!(listed, cfg!(tinfoil_conformance), "{stage}");
    }
    if !cfg!(tinfoil_conformance) {
        assert!(stages.is_empty());
    }
    let sigstore = &capabilities["v3"]["synthetic_roots"]["sigstore"];
    assert_eq!(sigstore, cfg!(tinfoil_conformance));
}

#[test]
fn malformed_stdin_exits_with_the_malformed_code() {
    let output = adapter(&["v3-check-envelope"], "{");
    assert_eq!(output.status.code(), Some(EXIT_MALFORMED));
    assert_eq!(stdout_json(&output)["rejection"]["code"], "MALFORMED_INPUT");
}

#[test]
fn live_verify_refuses_malformed_input_before_it_contacts_anything() {
    for stdin in [
        "",
        "{",
        r#"{"host":"enclave.example"}"#,
        r#"{"host":"https://enclave.example","repo":"owner/name"}"#,
    ] {
        let output = adapter(&["live-verify"], stdin);
        assert_eq!(output.status.code(), Some(EXIT_MALFORMED), "{stdin}");
        let json = stdout_json(&output);
        assert_eq!(json["stage"], "live-verify");
        assert_eq!(json["accepted"], false);
        assert_eq!(json["rejection"]["code"], "MALFORMED_INPUT");
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn capabilities_report_live_verification_over_a_pinned_connection() {
    let capabilities = stdout_json(&adapter(&["capabilities"], ""));
    assert_eq!(capabilities["v3"]["live_verify"], true);
    assert_eq!(capabilities["v3"]["channel_binding"], "tls-spki");
}

#[test]
fn capture_is_unsupported() {
    let output = adapter(&["capture", "-host", "enclave.example"], "");
    assert_eq!(output.status.code(), Some(EXIT_UNSUPPORTED));
    assert_eq!(stdout_json(&output)["stage"], "capture");
}

#[test]
fn a_missing_command_is_an_adapter_error_without_output() {
    let output = adapter(&[], "");
    assert_eq!(output.status.code(), Some(EXIT_INTERNAL));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}
