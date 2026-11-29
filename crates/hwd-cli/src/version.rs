use std::io::{self, Write};

use hwd_core::bundle::SCHEMA_VERSION;

pub(crate) fn tool_version() -> &'static str {
    stamp(option_env!("HWD_VERSION"), "dev")
}

pub(crate) fn long_version() -> &'static str {
    static LONG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    LONG.get_or_init(|| format!("{}\n{}", tool_version(), details()))
}

pub(crate) fn print(mut out: impl Write) -> io::Result<()> {
    writeln!(out, "hack-wallet-data {}", tool_version())?;
    writeln!(out, "{}", details())
}

fn details() -> String {
    let commit = stamp(option_env!("HWD_COMMIT"), "unknown");
    let built = stamp(option_env!("HWD_BUILD_DATE"), "unknown");
    let rustc = stamp(option_env!("HWD_RUSTC_VERSION"), "unknown");
    let os = os_name(std::env::consts::OS);
    let arch = arch_name(std::env::consts::ARCH);
    format!(
        "commit:   {commit}\n\
         built:    {built}\n\
         rustc:    {rustc}\n\
         platform: {os}/{arch}\n\
         bundle:   schema v{SCHEMA_VERSION}"
    )
}

fn stamp(value: Option<&'static str>, fallback: &'static str) -> &'static str {
    value.filter(|value| !value.is_empty()).unwrap_or(fallback)
}

fn os_name(os: &str) -> &str {
    match os {
        "macos" => "darwin",
        os => os,
    }
}

fn arch_name(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        arch => arch,
    }
}

#[cfg(test)]
mod tests {
    use super::{SCHEMA_VERSION, arch_name, long_version, os_name, print, stamp};

    #[test]
    fn long_version_matches_the_version_command_after_the_binary_name() {
        let mut out = Vec::new();
        print(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(format!("hack-wallet-data {}\n", long_version()), text);
    }

    #[test]
    fn platform_names_match_release_archive_names() {
        assert_eq!(os_name("macos"), "darwin");
        assert_eq!(os_name("linux"), "linux");
        assert_eq!(os_name("windows"), "windows");
        assert_eq!(arch_name("x86_64"), "amd64");
        assert_eq!(arch_name("aarch64"), "arm64");
    }

    #[test]
    fn an_empty_stamp_reads_as_unset() {
        assert_eq!(stamp(None, "dev"), "dev");
        assert_eq!(stamp(Some(""), "dev"), "dev");
        assert_eq!(stamp(Some("v1.2.3"), "dev"), "v1.2.3");
    }

    #[test]
    fn version_prints_six_labeled_lines() {
        let mut out = Vec::new();
        print(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let labels: Vec<_> = text
            .lines()
            .map(|line| line.split_whitespace().next().unwrap())
            .collect();
        assert_eq!(
            labels,
            [
                "hack-wallet-data",
                "commit:",
                "built:",
                "rustc:",
                "platform:",
                "bundle:"
            ]
        );
        assert!(text.ends_with(&format!("bundle:   schema v{SCHEMA_VERSION}\n")));
    }
}
