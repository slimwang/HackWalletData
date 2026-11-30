use std::ffi::OsString;
use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::builder::{NonEmptyStringValueParser, PossibleValuesParser, TypedValueParser};
use clap::{Args, Parser, Subcommand};
use hwd_core::CancelToken;
use hwd_core::Password;
use hwd_core::browser::Browser;
use hwd_core::bundle::Record;
use hwd_core::recovery::Recovered;
use hwd_wallets::Wallet;

use crate::app::export::Format;
use crate::{Status, app, version};

const ABOUT: &str = "Collect and recover encrypted browser-extension wallet data";

const LONG_ABOUT: &str = "hack-wallet-data collects encrypted browser-extension wallet vaults into a\n\
    .hwd bundle on the origin host, then inspects and recovers mnemonics from that\n\
    bundle offline on the analyst host.\n\
    \n\
    For authorized security research and defensive wallet recovery only.";

const ARCHIVE_EXAMPLES: &str = "Examples:\n  \
    hack-wallet-data archive\n  \
    hack-wallet-data archive -b chrome -p /path/to/user-data-dir -o case.hwd";

const INSPECT_EXAMPLES: &str = "Examples:\n  \
    hack-wallet-data inspect wallet-data.hwd\n  \
    hack-wallet-data inspect wallet-data.hwd --json";

const RESTORE_FOOTER: &str = "Successful recovery prints passwords and mnemonics to stdout.\n\
    Keep stdout and result files private.\n\n\
    Examples:\n  \
    hack-wallet-data restore wallet-data.hwd --password-file passwords.txt\n  \
    hack-wallet-data restore --password-file passwords.txt\n  \
    hack-wallet-data restore wallet-data.hwd -w metamask,trust -f csv -d out";

#[derive(Debug, Parser)]
#[command(
    name = "hack-wallet-data",
    about = ABOUT,
    long_about = LONG_ABOUT,
    version = version::tool_version(),
    long_version = version::long_version(),
    arg_required_else_help = true,
    args_override_self = true
)]
struct Cli {
    /// Enable debug logging
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Collect located wallet vaults into one .hwd bundle
    #[command(after_help = ARCHIVE_EXAMPLES)]
    Archive(ArchiveArgs),

    /// Validate a bundle and describe every vault without a password
    #[command(after_help = INSPECT_EXAMPLES)]
    Inspect(InspectArgs),

    /// Recover mnemonics from .hwd bundles offline
    #[command(after_help = RESTORE_FOOTER)]
    Restore(RestoreArgs),

    /// Print version, commit, and build information
    Version,
}

#[derive(Debug, Args)]
struct ArchiveArgs {
    /// Browser to read; every supported one when omitted
    #[arg(short, long, ignore_case = true, value_parser = choice(&Browser::ALL, Browser::as_str))]
    browser: Option<Browser>,

    /// User data dir, or a profile dir from chrome://version
    #[arg(short, long, value_name = "DIR", requires = "browser")]
    profile_path: Option<PathBuf>,

    /// Wallets to collect, comma-separated; every supported one when omitted
    #[arg(
        short,
        long,
        value_delimiter = ',',
        ignore_case = true,
        value_parser = choice(&Wallet::ALL, Wallet::as_str)
    )]
    wallet: Vec<Wallet>,

    /// Bundle path; an existing file is never overwritten
    #[arg(short, long, value_name = "FILE", default_value = "wallet-data.hwd")]
    output: PathBuf,
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// Bundle written by archive
    #[arg(value_name = "bundle.hwd")]
    bundle: PathBuf,

    /// Print the report as JSON instead of a table
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RestoreArgs {
    #[command(flatten)]
    options: RestoreOptionArgs,

    #[command(flatten)]
    passwords: PasswordArgs,
}

#[derive(Debug, Args)]
struct RestoreOptionArgs {
    /// Bundle to restore. Omit to scan the current directory for .hwd files
    #[arg(value_name = "bundle.hwd")]
    bundle: Option<PathBuf>,

    /// Wallets to restore, comma-separated; every one in the bundle when omitted
    #[arg(
        short,
        long,
        value_delimiter = ',',
        ignore_case = true,
        value_parser = choice(&Wallet::ALL, Wallet::as_str)
    )]
    wallet: Vec<Wallet>,

    /// Result file format
    #[arg(
        short,
        long,
        ignore_case = true,
        default_value_t = Format::Json,
        value_parser = choice(&Format::ALL, Format::as_str)
    )]
    format: Format,

    /// Result directory
    #[arg(short, long, value_name = "DIR", default_value = app::DEFAULT_OUTPUT_DIR)]
    dir: PathBuf,

    /// Parallel attempts per vault; omit to use every CPU
    #[arg(long, value_name = "N")]
    workers: Option<NonZeroUsize>,
}

#[derive(Debug, Args)]
#[group(multiple = false)]
struct PasswordArgs {
    /// One password candidate; it lands in shell history, so prefer --password-file
    #[arg(long, value_name = "PASSWORD", value_parser = NonEmptyStringValueParser::new())]
    password: Option<String>,

    /// File of password candidates, one per line
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum PasswordSource {
    Flag(Password),
    File(PathBuf),
    Prompt,
}

impl From<PasswordArgs> for PasswordSource {
    fn from(args: PasswordArgs) -> Self {
        match (args.password, args.password_file) {
            (Some(password), _) => Self::Flag(Password::new(password)),
            (None, Some(path)) => Self::File(path),
            (None, None) => Self::Prompt,
        }
    }
}

impl From<ArchiveArgs> for app::ArchiveOptions {
    fn from(args: ArchiveArgs) -> Self {
        Self {
            browsers: args
                .browser
                .map_or_else(|| Browser::ALL.to_vec(), |browser| vec![browser]),
            wallets: in_registry_order(&args.wallet),
            profile_path: args.profile_path,
            bundle_path: args.output,
            tool_version: version::tool_version().to_owned(),
        }
    }
}

impl RestoreOptionArgs {
    fn for_bundle(&self, bundle_path: PathBuf, output_dir: PathBuf) -> app::RestoreOptions {
        app::RestoreOptions {
            bundle_path,
            wallets: in_registry_order(&self.wallet),
            format: self.format,
            output_dir,
            workers: self.workers,
        }
    }
}

/// Parses a library enum by name, so hwd-core and hwd-wallets need no clap: it
/// lists the possible values in help and honors `ignore_case`.
fn choice<T: Copy + Send + Sync + 'static>(
    all: &'static [T],
    name: fn(T) -> &'static str,
) -> impl TypedValueParser<Value = T> {
    PossibleValuesParser::new(all.iter().map(|&value| name(value))).map(move |text: String| {
        all.iter()
            .copied()
            .find(|&value| name(value).eq_ignore_ascii_case(&text))
            .expect("PossibleValuesParser passes only listed names")
    })
}

fn in_registry_order(selected: &[Wallet]) -> Vec<Wallet> {
    Wallet::ALL
        .into_iter()
        .filter(|wallet| selected.is_empty() || selected.contains(wallet))
        .collect()
}

pub fn run<I, T>(args: I, cancel: &CancelToken) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let Cli { verbose, command } = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(2));
        }
    };
    crate::logger::init();
    log::set_max_level(if verbose {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    });
    let status = match command {
        Command::Archive(args) => archive(cancel, &args.into()),
        Command::Inspect(InspectArgs { bundle, json }) => inspect(&bundle, json),
        Command::Restore(RestoreArgs { options, passwords }) => {
            restore(cancel, &options, passwords.into())
        }
        Command::Version => Ok(print_version()),
    };
    match status {
        Ok(status) => status,
        Err(app::Error::Stopped(_)) => {
            log::warn!("interrupted");
            Status::Interrupted
        }
        Err(error) => {
            log::error!("{}", app::ErrorChain(&error));
            Status::Failure
        }
    }
    .into()
}

fn archive(cancel: &CancelToken, options: &app::ArchiveOptions) -> Result<Status, app::Error> {
    options.validate()?;
    let report = app::archive(cancel, options);
    if report.result.is_ok() {
        log::info!(
            "archived {} vault(s) to {}",
            report.summary.vaults(),
            options.bundle_path.display()
        );
    }
    let rows = report.summary.rows();
    let stopped = matches!(report.result, Err(app::Error::Stopped(_)));
    if !stopped && !rows.is_empty() {
        eprint!("{}", SummaryTable(&rows));
    }
    report.result?;
    let failures = report.summary.failures();
    Ok(if failures > 0 {
        log::warn!("{failures} extraction(s) failed or partial; see the summary");
        Status::Partial
    } else {
        Status::Success
    })
}

/// The archive summary, one aligned row per user-data dir and wallet.
struct SummaryTable<'a>(&'a [hwd_core::bundle::SummaryRow]);

impl fmt::Display for SummaryTable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut table = tabwriter::TabWriter::new(Vec::new()).minwidth(0).padding(2);
        writeln!(table, "Browser\tProfile\tWallet\tResult\tVaults\tDetail")
            .map_err(|_| fmt::Error)?;
        for row in self.0 {
            writeln!(
                table,
                "{}\t{}\t{}\t{}\t{}\t{}",
                row.browser,
                or_dash(&row.profile),
                or_dash(&row.wallet),
                row.outcome,
                row.vaults,
                summary_detail(row)
            )
            .map_err(|_| fmt::Error)?;
        }
        let aligned = table.into_inner().map_err(|_| fmt::Error)?;
        f.write_str(std::str::from_utf8(&aligned).map_err(|_| fmt::Error)?)
    }
}

fn or_dash(value: &str) -> &str {
    if value.is_empty() { "-" } else { value }
}

fn summary_detail(row: &hwd_core::bundle::SummaryRow) -> String {
    match (row.detail.as_str(), row.skipped.as_slice()) {
        (detail, _) if !detail.is_empty() => detail.to_owned(),
        (_, [only]) => format!("1 entry skipped: {only}"),
        (_, [first, ..]) if row.skipped.len() > 1 => {
            format!("{} entries skipped, first: {first}", row.skipped.len())
        }
        _ => String::new(),
    }
}

fn inspect(bundle: &Path, json: bool) -> Result<Status, app::Error> {
    let inspection = app::inspect(bundle)?;
    if json {
        print!("{}", inspect_json(&inspection));
    } else {
        print!("{}", InspectText(&inspection));
    }
    Ok(if inspection.unparsed() > 0 {
        Status::Partial
    } else {
        Status::Success
    })
}

#[derive(serde::Serialize)]
struct InspectJson<'a> {
    schema_version: u32,
    tool_version: &'a str,
    vaults: Vec<VaultJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<&'a [hwd_core::bundle::SummaryRow]>,
}

#[derive(serde::Serialize)]
struct VaultJson<'a> {
    id: hwd_core::bundle::VaultId,
    wallet: &'a str,
    browser: &'a str,
    profile: &'a str,
    format: &'a str,
    #[serde(flatten)]
    body: VaultBodyJson<'a>,
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum VaultBodyJson<'a> {
    Described(&'a hwd_core::vault::Description),
    Error { error: String },
}

fn inspect_json(inspection: &app::Inspection) -> String {
    let view = InspectJson {
        schema_version: inspection.schema_version,
        tool_version: &inspection.tool_version,
        vaults: inspection.vaults.iter().map(vault_json).collect(),
        summary: (!inspection.summary.is_empty()).then_some(inspection.summary.as_slice()),
    };
    let mut text = serde_json::to_string_pretty(&view).expect("inspection serializes");
    text.push('\n');
    text
}

fn vault_json(vault: &app::InspectedVault) -> VaultJson<'_> {
    let record = &vault.record;
    VaultJson {
        id: record.id(),
        wallet: record.wallet(),
        browser: record.browser(),
        profile: record.profile(),
        format: record.format(),
        body: match &vault.description {
            Ok(description) => VaultBodyJson::Described(description),
            Err(error) => VaultBodyJson::Error {
                error: error.detail(),
            },
        },
    }
}

/// The inspection as text: a header line, then one line per vault.
struct InspectText<'a>(&'a app::Inspection);

impl fmt::Display for InspectText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inspection = self.0;
        writeln!(
            f,
            "schema v{} · {} vault(s) · {}",
            inspection.schema_version,
            inspection.vaults.len(),
            inspection.tool_version
        )?;
        for vault in &inspection.vaults {
            let record = &vault.record;
            match &vault.description {
                Ok(description) => {
                    let layers: Vec<&str> = description
                        .layers
                        .iter()
                        .map(|layer| layer.name.as_str())
                        .collect();
                    writeln!(
                        f,
                        "{}  {}  {}  {}  [{}]",
                        record.id(),
                        record.wallet(),
                        record.format(),
                        description.authentication,
                        layers.join(", ")
                    )?;
                }
                Err(error) => writeln!(
                    f,
                    "{}  {}  {}  error: {}",
                    record.id(),
                    record.wallet(),
                    record.format(),
                    error.detail()
                )?,
            }
        }
        Ok(())
    }
}

fn restore(
    cancel: &CancelToken,
    args: &RestoreOptionArgs,
    passwords: PasswordSource,
) -> Result<Status, app::Error> {
    if let Some(bundle) = &args.bundle {
        let options = args.for_bundle(bundle.clone(), args.dir.clone());
        options.validate()?;
        return restore_bundle(cancel, &options, &passwords.resolve()?);
    }

    let bundles = app::discover_bundles(Path::new("."))?;
    let candidates = passwords.resolve()?;
    let total = bundles.len();
    let mut complete = 0;
    let mut exported = 0;
    for bundle in bundles {
        cancel.check()?;
        let stem = bundle
            .file_stem()
            .expect("a discovered .hwd file has a stem");
        // Removing the extension can leave a stem of `.` or `..`.
        let name = Path::new(stem).file_name().unwrap_or_else(|| {
            bundle
                .file_name()
                .expect("a discovered .hwd file has a name")
        });
        let output_dir = args.dir.join(name);
        let options = args.for_bundle(bundle, output_dir);
        log::info!("restoring bundle {}", options.bundle_path.display());
        match options
            .validate()
            .and_then(|()| restore_bundle(cancel, &options, &candidates))
        {
            Ok(status) => {
                complete += usize::from(status == Status::Success);
                exported += 1;
            }
            Err(error @ app::Error::Stopped(_)) => return Err(error),
            Err(error) => log::error!(
                "{}: {}",
                options.bundle_path.display(),
                app::ErrorChain(&error)
            ),
        }
    }
    cancel.check()?;
    log::info!(
        "restore batch summary: {complete} bundle(s) recovered, {} partial, {} failed",
        exported - complete,
        total - exported,
    );
    Ok(if complete == total {
        Status::Success
    } else if exported == 0 {
        Status::Failure
    } else {
        Status::Partial
    })
}

fn restore_bundle(
    cancel: &CancelToken,
    options: &app::RestoreOptions,
    candidates: &[Password],
) -> Result<Status, app::Error> {
    let mut stdout_error = None;
    let report = app::restore(cancel, options, candidates, |record, recovered| {
        if stdout_error.is_none() {
            stdout_error = print_recovered(record, recovered).err();
        }
    });
    let summary = &report.summary;
    report_restore_failures(summary);
    if let Some(error) = &stdout_error {
        log::warn!("could not write recovered results to stdout: {error}");
    }
    if report.result.is_ok() {
        log::info!(
            "wrote {} recovered mnemonic(s) to {}",
            summary.mnemonics(),
            options.output_dir.display()
        );
    }
    let recovered = summary.recovered();
    let failed = summary.vaults.len() - recovered;
    if !summary.vaults.is_empty() {
        log::info!("restore summary: {recovered} vault(s) recovered; {failed} failed");
    }
    report.result?;
    Ok(if failed > 0 || stdout_error.is_some() {
        Status::Partial
    } else {
        Status::Success
    })
}

fn print_recovered(record: &Record, recovered: &Recovered) -> io::Result<()> {
    let mut out = io::stdout().lock();
    // Quote the password to distinguish surrounding spaces and escape control characters.
    writeln!(
        out,
        "{}/{}\n  Password: {:?}",
        record.wallet(),
        record.id(),
        recovered.password.as_str()
    )?;
    for phrase in &recovered.phrases {
        writeln!(out, "  Mnemonic: {}", phrase.as_str())?;
    }
    out.flush()
}

impl PasswordSource {
    fn resolve(self) -> Result<Vec<Password>, app::Error> {
        match self {
            Self::Flag(password) => Ok(vec![password]),
            Self::File(path) => Ok(app::candidates::read_candidate_file(&path)?),
            Self::Prompt => {
                if !io::stdin().is_terminal() {
                    return Err(app::Error::PasswordRequired);
                }
                let password =
                    rpassword::prompt_password("Password: ").map_err(app::Error::PasswordPrompt)?;
                if password.is_empty() {
                    return Err(app::Error::EmptyPassword);
                }
                Ok(vec![Password::new(password)])
            }
        }
    }
}

fn report_restore_failures(summary: &app::RestoreSummary) {
    for restored in &summary.vaults {
        let Err(error) = &restored.recovery else {
            continue;
        };
        let record = &restored.record;
        log::warn!(
            "{}/{} was not recovered: {}",
            record.wallet(),
            record.id(),
            error.detail()
        );
        if matches!(error, app::VaultError::NoCandidateMatched) {
            log::warn!(
                "  no candidate decrypted it; either the password is absent from the list, or {} changed a key-derivation parameter this build does not follow",
                record.wallet()
            );
            if restored.wallet.is_some_and(Wallet::binds_to_device) {
                log::warn!(
                    "  {} can bind a vault to the machine that wrote it; archiving the profile on another machine records the wrong device facts",
                    record.wallet()
                );
            }
        }
    }
}

fn print_version() -> Status {
    match version::print(io::stdout().lock()) {
        Ok(()) => Status::Success,
        Err(_) => Status::Failure,
    }
}

#[cfg(test)]
mod tests {
    use std::iter;
    use std::num::NonZeroUsize;
    use std::path::PathBuf;

    use crate::app::export::Format;
    use clap::Parser;
    use hwd_core::Password;
    use hwd_core::browser::Browser;
    use hwd_core::bundle::Outcome;
    use hwd_wallets::Wallet;

    use super::{Cli, Command, PasswordSource, RestoreArgs};
    use crate::app;
    use crate::testsupport::{METAMASK_FORMAT, METAMASK_VAULT, record};

    fn parse(args: &[&str]) -> Result<Command, clap::Error> {
        Cli::try_parse_from(iter::once("hack-wallet-data").chain(args.iter().copied()))
            .map(|cli| cli.command)
    }

    fn summary_row(wallet: &str, outcome: Outcome, vaults: usize) -> hwd_core::bundle::SummaryRow {
        hwd_core::bundle::SummaryRow {
            browser: Browser::Chrome,
            profile: "Default".to_owned(),
            wallet: wallet.to_owned(),
            outcome,
            vaults,
            detail: String::new(),
            skipped: Vec::new(),
        }
    }

    #[test]
    fn summary_table_aligns_columns_and_formats_skips() {
        let mut partial = summary_row("trust", Outcome::Partial, 1);
        partial.skipped = vec![
            r#"StoredKey "x" is not valid JSON"#.to_owned(),
            r#"StoredKey "y" is not valid JSON"#.to_owned(),
        ];
        let rows = vec![
            hwd_core::bundle::SummaryRow::dir_failure(
                Browser::Chrome,
                "permission denied".to_owned(),
            ),
            summary_row("metamask", Outcome::Ok, 1),
            partial,
            summary_row("phantom", Outcome::Absent, 0),
        ];
        let expected = concat!(
            "Browser  Profile  Wallet    Result   Vaults  Detail\n",
            "chrome   -        -         error    0       permission denied\n",
            "chrome   Default  metamask  ok       1       \n",
            "chrome   Default  trust     partial  1       2 entries skipped, first: StoredKey \"x\" is not valid JSON\n",
            "chrome   Default  phantom   absent   0       \n",
        );
        assert_eq!(super::SummaryTable(&rows).to_string(), expected);
    }

    #[test]
    fn inspect_renders_text_and_json() {
        let good = record(
            "metamask",
            METAMASK_FORMAT,
            serde_json::from_str(METAMASK_VAULT).unwrap(),
        );
        let bad = record(
            "metamask",
            METAMASK_FORMAT,
            serde_json::json!({ "data": "AA==", "iv": "AA==", "salt": "AA==" }),
        );
        let (good_id, bad_id) = (good.id().to_string(), bad.id().to_string());
        let bundle = hwd_core::bundle::Bundle::new("test".to_owned(), vec![good, bad], Vec::new());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.hwd");
        bundle.write(&path).unwrap();
        let inspection = app::inspect(&path).unwrap();

        let text = super::InspectText(&inspection).to_string();
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "schema v{} · 2 vault(s) · test",
                hwd_core::bundle::SCHEMA_VERSION
            )
        );
        assert_eq!(
            lines.next().unwrap(),
            format!("{good_id}  metamask  metamask-keyring-controller-vault-v1  password  [vault]")
        );
        let bad_line = lines.next().unwrap();
        assert!(bad_line.starts_with(&format!("{bad_id}  metamask")));
        assert!(bad_line.contains("error:"));

        let raw_json = super::inspect_json(&inspection);
        assert!(
            raw_json.find("\"format\"").unwrap() < raw_json.find("\"authentication\"").unwrap(),
            "the flattened description follows the vault's own fields"
        );
        let json: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(json["schema_version"], hwd_core::bundle::SCHEMA_VERSION);
        assert_eq!(json["tool_version"], "test");
        let vaults = json["vaults"].as_array().unwrap();
        assert_eq!(vaults.len(), 2);
        assert_eq!(vaults[0]["id"], good_id);
        assert_eq!(vaults[0]["authentication"], "password");
        assert_eq!(vaults[0]["layers"][0]["name"], "vault");
        assert!(vaults[1]["error"].is_string());
    }

    #[test]
    fn summary_detail_prefers_detail_then_describes_skips() {
        let mut row = summary_row("trust", Outcome::Partial, 1);
        row.skipped = vec!["only one".to_owned()];
        assert_eq!(super::summary_detail(&row), "1 entry skipped: only one");
        row.detail = "explicit".to_owned();
        assert_eq!(super::summary_detail(&row), "explicit");
    }

    fn parse_archive(args: &[&str]) -> app::ArchiveOptions {
        match parse(&[&["archive"], args].concat()) {
            Ok(Command::Archive(args)) => args.into(),
            other => panic!("parsed {other:?}"),
        }
    }

    fn parse_restore(args: &[&str]) -> RestoreArgs {
        match parse(&[&["restore", "case.hwd"], args].concat()) {
            Ok(Command::Restore(args)) => args,
            other => panic!("parsed {other:?}"),
        }
    }

    fn restore_options(args: &[&str]) -> app::RestoreOptions {
        let options = parse_restore(args).options;
        options.for_bundle(options.bundle.clone().unwrap(), options.dir.clone())
    }

    fn password_source(args: &[&str]) -> PasswordSource {
        parse_restore(args).passwords.into()
    }

    #[test]
    fn usage_errors_exit_2() {
        for args in [
            &[][..],
            &["nosuch"],
            &["archiv"],
            &["archive", "--nosuch"],
            &["archive", "extra"],
            &["archive", "-b", "nosuch"],
            &["archive", "-w", "metamask,nosuch"],
            &["archive", "-p", "somewhere"],
            &["archive", "-o", ""],
            &["inspect"],
            &["inspect", "a.hwd", "b.hwd"],
            &["restore", "a.hwd", "b.hwd"],
            &["restore", "case.hwd", "-f", "xml"],
            &["restore", "case.hwd", "-w", "nosuch"],
            &[
                "restore",
                "case.hwd",
                "--password",
                "p",
                "--password-file",
                "list.txt",
            ],
            &["restore", "case.hwd", "--password", ""],
            &["restore", "case.hwd", "--workers", "-1"],
            &["version", "extra"],
        ] {
            let error = parse(args).expect_err("rejected");
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
        assert_eq!(parse(&["-h"]).expect_err("help").exit_code(), 0);
    }

    #[test]
    fn wallets_are_a_comma_list_in_any_case_kept_in_registry_order() {
        assert_eq!(
            parse_archive(&["-w", "TRUST,MetaMask"]).wallets,
            [Wallet::Metamask, Wallet::Trust]
        );
        assert_eq!(
            parse_archive(&["-w", "trust", "-w", "okx"]).wallets,
            [Wallet::Okx, Wallet::Trust]
        );
        assert_eq!(parse_archive(&[]).wallets, Wallet::ALL);
        assert_eq!(
            restore_options(&["-w", "phantom"]).wallets,
            [Wallet::Phantom]
        );
    }

    #[test]
    fn a_profile_path_comes_with_a_named_browser() {
        let options = parse_archive(&["-b", "Chrome", "-p", "dir"]);
        assert_eq!(options.browsers, [Browser::Chrome]);
        assert_eq!(options.profile_path, Some(PathBuf::from("dir")));
        assert_eq!(parse_archive(&[]).browsers, Browser::ALL);
    }

    #[test]
    fn the_last_value_of_a_repeated_flag_wins() {
        assert_eq!(
            parse_archive(&["-o", "a.hwd", "-o", "b.hwd"]).bundle_path,
            PathBuf::from("b.hwd")
        );
        assert_eq!(
            restore_options(&["-f", "csv", "-f", "JSON"]).format,
            Format::Json
        );
    }

    #[test]
    fn omitting_workers_means_every_cpu() {
        assert_eq!(restore_options(&[]).workers, None);
        assert_eq!(
            restore_options(&["--workers", "4"]).workers,
            NonZeroUsize::new(4)
        );
        assert_eq!(
            parse(&["restore", "case.hwd", "--workers", "0"])
                .unwrap_err()
                .exit_code(),
            2
        );
    }

    #[test]
    fn passwords_come_from_one_source() {
        assert_eq!(password_source(&[]), PasswordSource::Prompt);
        assert_eq!(
            password_source(&["--password", "p"]),
            PasswordSource::Flag(Password::new("p".to_owned()))
        );
        assert_eq!(
            password_source(&["--password-file", "list.txt"]),
            PasswordSource::File(PathBuf::from("list.txt"))
        );
    }

    #[test]
    fn flags_may_follow_positionals_and_verbose_is_global() {
        let cli =
            Cli::try_parse_from(["hack-wallet-data", "restore", "-w", "okx", "case.hwd", "-v"])
                .unwrap();
        assert!(cli.verbose);
        let Command::Restore(args) = cli.command else {
            panic!("restore");
        };
        assert_eq!(args.options.bundle, Some(PathBuf::from("case.hwd")));
        assert_eq!(args.options.wallet, [Wallet::Okx]);
    }
}
