//! End-to-end tests that run the real binary over a fake Chrome profile, so exit
//! codes, the stdout/stderr split, and the printed output are checked without the lab.
#![cfg(test)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::{
    METAMASK_FORMAT, TEST_PASSWORD, TEST_PHRASE, UNLOCKABLE_VAULT, record, write_leveldb,
};
use hwd_core::bundle::Bundle;

const METAMASK_EXTENSION_ID: &str = "nkbihfbeogaeaoehlefnkodbefgpgknn";
const OKX_EXTENSION_ID: &str = "mcohilncbfahbmgdjkbpemcciiolgcge";
const WRONG_PASSWORD: &str = "decoy candidate";

fn hwd<'a>(args: impl IntoIterator<Item = &'a str>) -> Output {
    hwd_in(Path::new(env!("CARGO_MANIFEST_DIR")), args)
}

fn hwd_in<'a>(dir: &Path, args: impl IntoIterator<Item = &'a str>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hack-wallet-data"))
        .current_dir(dir)
        .args(args)
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn arg(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Replaces the per-run temporary directory and Windows separators so snapshots
/// compare equal on every platform.
fn scrub(text: &str, root: &Path) -> String {
    text.replace(arg(root), "<tmp>").replace('\\', "/")
}

/// Compares `actual` with `tests/snapshots/<name>`, or rewrites the file when
/// `UPDATE_SNAPSHOTS` is set (`just update-snapshots`).
fn assert_snapshot(name: &str, actual: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(name);
    if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}; run `just update-snapshots`", path.display()));
    assert_eq!(
        actual, expected,
        "{name} changed; if intended, run `just update-snapshots` and review the diff"
    );
}

/// A Chrome user data dir whose Default profile holds one MetaMask vault.
fn chrome_profile(root: &Path) -> PathBuf {
    let user_data = root.join("Chrome");
    let controller = serde_json::json!({ "vault": UNLOCKABLE_VAULT }).to_string();
    write_leveldb(
        &user_data
            .join("Default/Local Extension Settings")
            .join(METAMASK_EXTENSION_ID),
        &[("KeyringController", controller.as_bytes())],
    );
    user_data
}

fn archive(user_data: &Path, bundle: &Path) -> Output {
    hwd([
        "archive",
        "-b",
        "chrome",
        "-p",
        arg(user_data),
        "-o",
        arg(bundle),
    ])
}

fn assert_no_secrets_in_diagnostics(restored: &Output) {
    let diagnostic = stderr(restored);
    for secret in [TEST_PASSWORD, TEST_PHRASE, WRONG_PASSWORD] {
        assert!(!diagnostic.contains(secret), "secret leaked to stderr");
    }
}

fn expected_restore_stdout(out: &Path) -> String {
    let written = fs::read_to_string(out.join("mnemonic.json")).unwrap();
    let mnemonics: Vec<serde_json::Value> = serde_json::from_str(&written).unwrap();
    assert_eq!(mnemonics.len(), 1);
    let row = &mnemonics[0];
    assert_eq!(row["wallet"], "metamask");
    assert_eq!(row["mnemonic"], TEST_PHRASE);
    assert_eq!(row["password"], TEST_PASSWORD);
    let vault_id = row["vault_id"].as_str().unwrap();
    format!("metamask/{vault_id}\n  Password: {TEST_PASSWORD:?}\n  Mnemonic: {TEST_PHRASE}\n")
}

fn assert_restored_mnemonic(restored: &Output, out: &Path) {
    assert_no_secrets_in_diagnostics(restored);
    assert_eq!(stdout(restored), expected_restore_stdout(out));
}

#[test]
fn archive_inspect_and_restore_recover_the_mnemonic() {
    let root = tempfile::tempdir().unwrap();
    let user_data = chrome_profile(root.path());
    let bundle = root.path().join("case.hwd");

    let archived = archive(&user_data, &bundle);
    assert_eq!(code(&archived), 0, "{}", stderr(&archived));
    assert_eq!(stdout(&archived), "");
    assert_snapshot(
        "archive.stderr.txt",
        &scrub(&stderr(&archived), root.path()),
    );

    let inspected = hwd(["inspect", arg(&bundle)]);
    assert_eq!(code(&inspected), 0, "{}", stderr(&inspected));
    assert_eq!(stderr(&inspected), "");
    assert_snapshot("inspect.stdout.txt", &stdout(&inspected));

    let inspected = hwd(["inspect", arg(&bundle), "--json"]);
    assert_eq!(code(&inspected), 0, "{}", stderr(&inspected));
    assert_snapshot("inspect-json.stdout.txt", &stdout(&inspected));

    let out = root.path().join("out");
    let rejected = hwd([
        "restore",
        arg(&bundle),
        "--password",
        WRONG_PASSWORD,
        "-d",
        arg(&out),
    ]);
    let rejected_stderr = stderr(&rejected);
    assert_eq!(code(&rejected), 1, "{rejected_stderr}");
    assert_eq!(stdout(&rejected), "");
    assert!(rejected_stderr.contains("restore summary: 0 vault(s) recovered; 1 failed"));
    assert!(!rejected_stderr.contains(WRONG_PASSWORD));
    assert!(!out.join("mnemonic.json").exists());

    let passwords = root.path().join("passwords.txt");
    fs::write(&passwords, format!("{WRONG_PASSWORD}\n{TEST_PASSWORD}\n")).unwrap();
    let restored = hwd([
        "restore",
        arg(&bundle),
        "--password-file",
        arg(&passwords),
        "-d",
        arg(&out),
        "-v",
    ]);
    assert_eq!(code(&restored), 0, "{}", stderr(&restored));
    assert_restored_mnemonic(&restored, &out);
    assert_snapshot(
        "restore.stderr.txt",
        &scrub(&stderr(&restored), root.path()),
    );
}

#[test]
fn restore_without_path_recovers_bundles_in_the_current_directory() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let second = dir.join("win.hwd");
    let archived = archive(&chrome_profile(dir), &second);
    assert_eq!(code(&archived), 0, "{}", stderr(&archived));
    fs::copy(second, dir.join("mac.hwd")).unwrap();
    fs::create_dir(dir.join("nested.hwd")).unwrap();
    fs::write(dir.join("nested.hwd/ignored.hwd"), b"not a bundle").unwrap();
    fs::write(
        dir.join("passwords.txt"),
        format!("{WRONG_PASSWORD}\n{TEST_PASSWORD}\n"),
    )
    .unwrap();

    let restored = hwd_in(dir, ["restore", "--password-file", "passwords.txt"]);
    let diagnostic = stderr(&restored);
    assert_eq!(code(&restored), 0, "{diagnostic}");
    assert_no_secrets_in_diagnostics(&restored);
    assert!(diagnostic.find("mac.hwd").unwrap() < diagnostic.find("win.hwd").unwrap());
    assert!(
        diagnostic.contains("restore batch summary: 2 bundle(s) recovered, 0 partial, 0 failed")
    );
    assert_eq!(
        stdout(&restored),
        expected_restore_stdout(&dir.join("results/mac"))
            + &expected_restore_stdout(&dir.join("results/win")),
    );
}

#[test]
fn batch_restore_continues_after_invalid_bundles_and_existing_results() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let good = dir.join("good.hwd");
    let archived = archive(&chrome_profile(dir), &good);
    assert_eq!(code(&archived), 0, "{}", stderr(&archived));
    fs::write(dir.join("broken.hwd"), b"not a bundle").unwrap();
    fs::copy(good, dir.join("existing.hwd")).unwrap();
    fs::create_dir(dir.join("existing")).unwrap();
    let existing = dir.join("existing/mnemonic.json");
    fs::write(&existing, b"keep this result").unwrap();

    let restored = hwd_in(dir, ["restore", "--password", TEST_PASSWORD, "-d", "."]);
    let diagnostic = stderr(&restored);
    assert_eq!(code(&restored), 3, "{diagnostic}");
    assert!(diagnostic.contains("broken.hwd"));
    assert!(diagnostic.contains("output file already exists"));
    assert!(
        diagnostic.contains("restore batch summary: 1 bundle(s) recovered, 0 partial, 2 failed")
    );
    assert_eq!(fs::read(existing).unwrap(), b"keep this result");
    assert!(!dir.join("broken").exists());
    assert_restored_mnemonic(&restored, &dir.join("good"));
}

#[test]
fn batch_restore_exits_1_without_any_recoverable_bundle() {
    let root = tempfile::tempdir().unwrap();
    let empty = hwd_in(root.path(), ["restore"]);
    assert_eq!(code(&empty), 1);
    assert_eq!(stdout(&empty), "");
    assert!(stderr(&empty).contains("no .hwd bundles found"));

    fs::write(root.path().join("broken.hwd"), b"not a bundle").unwrap();
    let invalid = hwd_in(root.path(), ["restore", "--password", TEST_PASSWORD]);
    assert_eq!(code(&invalid), 1);
    assert_eq!(stdout(&invalid), "");
    assert_no_secrets_in_diagnostics(&invalid);
    assert!(!root.path().join("results").exists());
}

#[test]
fn archive_exits_3_and_keeps_the_bundle_when_an_extraction_fails() {
    let root = tempfile::tempdir().unwrap();
    let user_data = chrome_profile(root.path());
    let okx = user_data
        .join("Default/Local Extension Settings")
        .join(OKX_EXTENSION_ID);
    fs::create_dir_all(&okx).unwrap();
    fs::write(okx.join("notes.txt"), b"not LevelDB").unwrap();
    let bundle = root.path().join("case.hwd");

    let archived = archive(&user_data, &bundle);
    assert_eq!(code(&archived), 3, "{}", stderr(&archived));
    assert!(bundle.exists());
    assert_snapshot(
        "archive-partial.stderr.txt",
        &scrub(&stderr(&archived), root.path()),
    );
}

#[test]
fn failures_exit_1_and_usage_errors_exit_2() {
    let root = tempfile::tempdir().unwrap();

    let missing = hwd(["inspect", arg(&root.path().join("missing.hwd"))]);
    assert_eq!(code(&missing), 1);
    assert_eq!(stdout(&missing), "");
    assert!(
        stderr(&missing).starts_with("[ERR] "),
        "{}",
        stderr(&missing)
    );

    let empty = root.path().join("Chrome");
    fs::create_dir_all(empty.join("Default")).unwrap();
    let nothing = archive(&empty, &root.path().join("case.hwd"));
    assert_eq!(code(&nothing), 1, "{}", stderr(&nothing));

    let usage = hwd(["archive", "--no-such-flag"]);
    assert_eq!(code(&usage), 2);
}

#[test]
fn help_matches_the_snapshots() {
    for (name, args) in [
        ("help.txt", vec!["--help"]),
        ("archive-help.txt", vec!["archive", "--help"]),
        ("inspect-help.txt", vec!["inspect", "--help"]),
        ("restore-help.txt", vec!["restore", "--help"]),
    ] {
        let output = hwd(args);
        assert_eq!(code(&output), 0, "{name}");
        let text = stdout(&output).replace("hack-wallet-data.exe", "hack-wallet-data");
        assert_snapshot(name, &text);
    }
}

#[test]
fn inspect_and_restore_say_why_a_record_cannot_be_read() {
    let root = tempfile::tempdir().unwrap();
    let bundle = root.path().join("case.hwd");
    let vaults = vec![
        record(
            "metamask",
            METAMASK_FORMAT,
            serde_json::from_str(UNLOCKABLE_VAULT).unwrap(),
        ),
        record(
            "trust",
            "trust-wallet-extension-v2",
            serde_json::json!({ "passkey_active": false }),
        ),
    ];
    Bundle::new("test".to_owned(), vaults, Vec::new())
        .write(&bundle)
        .unwrap();

    let inspected = hwd(["inspect", arg(&bundle)]);
    assert_eq!(code(&inspected), 3, "{}", stderr(&inspected));
    assert_snapshot("inspect-unreadable.stdout.txt", &stdout(&inspected));
    let inspected = hwd(["inspect", arg(&bundle), "--json"]);
    assert_eq!(code(&inspected), 3, "{}", stderr(&inspected));
    assert_snapshot("inspect-unreadable-json.stdout.txt", &stdout(&inspected));

    let passwords = root.path().join("passwords.txt");
    fs::write(&passwords, format!("{TEST_PASSWORD}\n")).unwrap();
    let out = root.path().join("out");
    let restored = hwd([
        "restore",
        arg(&bundle),
        "--password-file",
        arg(&passwords),
        "-d",
        arg(&out),
    ]);
    assert_eq!(code(&restored), 3, "{}", stderr(&restored));
    assert_restored_mnemonic(&restored, &out);
    assert_snapshot(
        "restore-unreadable.stderr.txt",
        &scrub(&stderr(&restored), root.path()),
    );
}
