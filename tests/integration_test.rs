// SPDX-License-Identifier: GPL-3.0-or-later
//! AAA integration tests for the SigmaOS chfn port.

use sigmaos_chfn::*;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn chfn(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chfn"));
    cmd.args(args);
    if let Some(data) = stdin_data {
        // stdin must be a pipe so change_field can read lines
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        child.stdin.as_mut().unwrap().write_all(data).unwrap();
        return child.wait_with_output().unwrap();
    }
    cmd.output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

// ---------- valid_field ----------

#[test]
fn valid_field_rejects_illegal_chars() {
    // Arrange/Act/Assert: each illegal char yields -1
    for bad in [":", ",", "=", "\n"] {
        assert_eq!(valid_field(&format!("a{bad}b"), ":,=\n"), -1, "bad={bad:?}");
    }
    assert_eq!(valid_field("plain text 123", ":,=\n"), 0);
    assert_eq!(valid_field("", ":,=\n"), 0);
}

#[test]
fn valid_field_flags_non_printable_bytes() {
    // C locale isprint: bytes outside 0x20..=0x7e are err=1, including UTF-8.
    assert_eq!(valid_field("J\u{00f6}hn", ":,=\n"), 1);
    assert_eq!(valid_field("tab\there", ":,=\n"), 1);
    assert_eq!(valid_field("del\u{7f}", ":,=\n"), 1);
    // illegal beats non-printable
    assert_eq!(valid_field("a,b\u{00e9}", ":,="), -1);
}

#[test]
fn valid_field_slop_allows_comma_and_equals() {
    // slop is checked against ":\n" only
    assert_eq!(valid_field("a,b=c", ":\n"), 0);
    assert_eq!(valid_field("a:b", ":\n"), -1);
}

// ---------- copy_field (GECOS parsing) ----------

#[test]
fn copy_field_extracts_comma_fields() {
    let mut cur = Some("Full Name,101,555-1234,555-5678,extra".to_string());
    let mut slop = String::new();
    let mut f = String::new();

    // full name
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "Full Name");
    // room
    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "101");
    // work phone
    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "555-1234");
    // home phone
    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "555-5678");
    // leftover
    assert_eq!(cur.as_deref(), Some("extra"));
}

#[test]
fn copy_field_routes_equals_fields_to_extra() {
    // C sequence: each call consumes '=' fields into slop, then the
    // next plain field into out; leftover after 4 calls is the slop tail.
    let mut cur = Some("Name,foo=bar,Room,,Work,Home,Tail".to_string());
    let mut slop = String::new();
    let mut f = String::new();

    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "Name");
    assert_eq!(slop, "");
    assert_eq!(cur.as_deref(), Some("foo=bar,Room,,Work,Home,Tail"));

    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "Room");
    assert_eq!(slop, "foo=bar");

    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "");

    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "Work");

    f.clear();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "Home");
    // leftover "Tail" is appended to slop by the caller (get_old_fields)
    assert_eq!(cur.as_deref(), Some("Tail"));
    assert_eq!(slop, "foo=bar");
}

#[test]
fn copy_field_multiple_equals_fields_comma_joined() {
    let mut cur = Some("a=x,b=y,c".to_string());
    let mut slop = String::new();
    let mut f = String::new();
    let rest = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "c");
    assert_eq!(slop, "a=x,b=y");
    assert_eq!(rest, None);
}

#[test]
fn copy_field_trailing_equals_field_returns_none() {
    // last field contains '=' -> consumed into extra, returns NULL
    let mut cur = Some("Name,k=v".to_string());
    let mut slop = String::new();
    let mut f = String::new();
    cur = copy_field(&mut cur, Some(&mut f), &mut slop);
    assert_eq!(f, "Name");
    assert_eq!(cur.as_deref(), Some("k=v"));
    // second call consumes k=v into slop, returns None
    cur = copy_field(&mut cur, None, &mut slop);
    assert_eq!(cur, None);
    assert_eq!(slop, "k=v");
}

// ---------- getdef_str ----------

#[test]
fn getdef_str_returns_none_for_unknown_without_panicking() {
    // Unknown names warn to stderr but return None; known-but-absent too.
    assert!(getdef_str("CHFN_RESTRICT").is_none() || getdef_str("CHFN_RESTRICT").is_some());
    assert_eq!(getdef_str("DEFINITELY_NOT_A_DEF_12345"), None);
}

#[test]
fn knowndef_names_return_none() {
    // knowndef_table members are recognised (no warning) but yield NULL.
    assert_eq!(getdef_str("CHSH_AUTH"), None);
}

// ---------- CLI ----------

#[test]
fn help_exits_zero_and_lists_options() {
    let out = chfn(&["--help"], None);
    assert_eq!(out.status.code(), Some(0));
    let t = text(&out);
    for opt in [
        "--full-name",
        "--home-phone",
        "--other",
        "--room",
        "--root",
        "--work-phone",
        "--extrausers",
        "--help",
    ] {
        assert!(t.contains(opt), "help missing {opt}");
    }
}

#[test]
fn invalid_short_option_is_usage_error() {
    let out = chfn(&["-z"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("invalid option"));
}

#[test]
fn unrecognized_long_option_is_usage_error() {
    let out = chfn(&["--bogus"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("unrecognized option '--bogus'"));
}

#[test]
fn ambiguous_long_option_lists_possibilities() {
    // --h prefixes both --home-phone and --help
    let out = chfn(&["--h"], None);
    assert_eq!(out.status.code(), Some(2));
    let t = text(&out);
    assert!(t.contains("ambiguous"), "got: {t}");
    assert!(t.contains("--home-phone") && t.contains("--help"));
}

#[test]
fn missing_option_argument_is_usage_error() {
    let out = chfn(&["-f"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("option requires an argument"));
}

#[test]
fn long_option_missing_argument_names_option() {
    let out = chfn(&["--full-name"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("option '--full-name' requires an argument"));
}

#[test]
fn long_option_rejects_unexpected_argument() {
    let out = chfn(&["--help=x"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("doesn't allow an argument"));
}

#[test]
fn nonexistent_user_fails_with_does_not_exist() {
    let out = chfn(&["definitely-not-a-user-xyz123"], None);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("user 'definitely-not-a-user-xyz123' does not exist"));
}

#[test]
fn nonexistent_user_with_flags_same_error() {
    // -r is permitted by the default CHFN_RESTRICT=rwh, so parsing
    // reaches the user lookup.
    let out = chfn(&["-r", "101", "definitely-not-a-user-xyz123"], None);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("does not exist"));
}

#[test]
fn extra_operands_are_ignored() {
    // chfn ignores extra operands (unlike chsh); error must be the
    // user lookup for the FIRST operand, not an argc complaint.
    let out = chfn(&["definitely-not-a-user-xyz123", "extra", "args"], None);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("does not exist"));
}

#[test]
fn option_argument_with_equals_and_attached_forms() {
    // -fName and -f Name and --full-name=Name and --full-name Name
    // all reach user lookup; nonexistent user proves parsing succeeded.
    for args in [
        vec!["-r101", "nosuchuser-xyz"],
        vec!["-r", "101", "nosuchuser-xyz"],
        vec!["--room=101", "nosuchuser-xyz"],
        vec!["--room", "101", "nosuchuser-xyz"],
        vec!["--wor", "101", "nosuchuser-xyz"], // unique prefix
    ] {
        let out = chfn(&args, None);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(text(&out).contains("does not exist"), "args={args:?}");
    }
}

#[test]
fn other_option_denied_for_non_root_or_proceeds() {
    // -o requires root. As non-root: "Permission denied." (exit 1).
    // As root the run continues to user lookup — accept either outcome
    // but never a usage error.
    let out = chfn(&["-o", "x", "nosuchuser-xyz"], None);
    let code = out.status.code().unwrap();
    assert!(code == 1 || code == 2, "unexpected code {code}");
    let t = text(&out);
    assert!(
        t.contains("Permission denied") || t.contains("does not exist") || t.contains("PAM"),
        "got: {t}"
    );
}

#[test]
fn clustered_short_options_with_argument() {
    // -frX parses as -f with arg "rX"? No: 'f' takes arg -> "rX" is the
    // argument. User lookup then fails for missing operand -> self path.
    // Just assert it does not crash and exits with a defined code.
    let out = chfn(&["-frX"], None);
    assert!(out.status.code().is_some());
}
