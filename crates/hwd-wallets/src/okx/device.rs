//! Probing the host for the device facts the OKX extension records.
//!
//! Each platform-specific probe lives here so the wallet logic in the parent
//! module stays platform-independent.

#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

#[cfg(target_os = "macos")]
use wait_timeout::ChildExt;

use super::DeviceContext;

#[cfg(target_os = "macos")]
const DEVICE_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The device facts this host reports, and the one it could not.
#[derive(Debug)]
pub(super) struct Probe {
    pub(super) device: DeviceContext,
    pub(super) missing: Option<MissingFact>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum MissingFact {
    #[error("unsupported OKX device platform {0:?}")]
    Platform(&'static str),
    #[error("could not determine the CPU model reported to the OKX extension")]
    CpuModel,
}

/// What one platform reports; a fact is `None` when the host would not say.
struct Host {
    platform_os: Option<&'static str>,
    cpu_model: Option<String>,
}

pub(super) fn probe() -> Probe {
    Probe::from(host())
}

impl From<Host> for Probe {
    fn from(
        Host {
            platform_os,
            cpu_model,
        }: Host,
    ) -> Self {
        let missing = match (platform_os, &cpu_model) {
            (None, _) => Some(MissingFact::Platform(std::env::consts::OS)),
            (Some(_), None) => Some(MissingFact::CpuModel),
            (Some(_), Some(_)) => None,
        };
        Self {
            device: DeviceContext {
                platform_os: platform_os.unwrap_or_default().to_owned(),
                extension_id: crate::Wallet::Okx.extension_id().to_owned(),
                cpu_model,
            },
            missing,
        }
    }
}

#[cfg(target_os = "macos")]
fn host() -> Host {
    Host {
        platform_os: Some("mac"),
        cpu_model: command_output("sysctl", &["-n", "machdep.cpu.brand_string"])
            .or_else(mac_chip_name),
    }
}

#[cfg(target_os = "linux")]
fn host() -> Host {
    Host {
        platform_os: Some("linux"),
        cpu_model: linux_cpu_model(),
    }
}

#[cfg(target_os = "windows")]
fn host() -> Host {
    // Chromium uses this registry value for chrome.system.cpu.getInfo().modelName.
    // OKX hashes the name as reported, including any spaces at the ends.
    let cpu_model = windows_registry::LOCAL_MACHINE
        .open(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
        .and_then(|key| key.get_string("ProcessorNameString"))
        .ok()
        .filter(|name| !name.is_empty());
    Host {
        platform_os: Some("win"),
        cpu_model,
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn host() -> Host {
    Host {
        platform_os: None,
        cpu_model: None,
    }
}

#[cfg(target_os = "macos")]
fn non_empty(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(target_os = "macos")]
fn command_output(name: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(name)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    match child.wait_timeout(DEVICE_PROBE_TIMEOUT) {
        Ok(Some(status)) if status.success() => {
            let mut output = String::new();
            child.stdout.take()?.read_to_string(&mut output).ok()?;
            non_empty(&output)
        }
        Ok(Some(_)) => None,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

#[cfg(target_os = "macos")]
fn mac_chip_name() -> Option<String> {
    let output = command_output("system_profiler", &["SPHardwareDataType"])?;
    for line in output.lines() {
        if let Some((key, value)) = line.trim().split_once(':') {
            let key = key.trim();
            if key == "Chip" || key == "Processor Name" {
                return non_empty(value);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn linux_cpu_model() -> Option<String> {
    let content = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    Some(linux_model_name(&content).to_owned())
}

#[cfg(any(target_os = "linux", test))]
fn linux_model_name(cpuinfo: &str) -> &str {
    // Chromium's SysInfo::CPUModelName() returns the model name verbatim on
    // Linux x86-64 and ARM64, or an empty string if the kernel omits it.
    cpuinfo
        .split('\n')
        .find(|line| line.starts_with("model name"))
        .and_then(|line| line.split_once(": "))
        .map_or("", |(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::{Host, MissingFact, Probe};
    use crate::Wallet;

    #[test]
    fn a_probe_records_every_fact_the_host_reports() {
        let probe = Probe::from(Host {
            platform_os: Some("mac"),
            cpu_model: Some("Test CPU".to_owned()),
        });
        assert!(probe.missing.is_none(), "{probe:?}");
        assert_eq!(probe.device.platform_os, "mac");
        assert_eq!(probe.device.extension_id, Wallet::Okx.extension_id());
        assert_eq!(probe.device.cpu_model.as_deref(), Some("Test CPU"));
    }

    #[test]
    fn linux_model_name_keeps_the_first_value_verbatim() {
        let cpuinfo = "processor\t: 0\nmodel name\t:  Test CPU  \nmodel name\t: Other CPU\n";
        assert_eq!(super::linux_model_name(cpuinfo), " Test CPU  ");
    }

    #[test]
    fn linux_probe_keeps_chromiums_empty_model_name() {
        let cpuinfo = "processor\t: 0\nCPU implementer\t: 0x61\nCPU architecture: 8\n\
                       Hardware\t: Virtual Machine\nProcessor\t: AArch64\n";
        let probe = Probe::from(Host {
            platform_os: Some("linux"),
            cpu_model: Some(super::linux_model_name(cpuinfo).to_owned()),
        });
        assert!(probe.missing.is_none(), "{probe:?}");
        assert_eq!(probe.device.cpu_model.as_deref(), Some(""));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn a_windows_probe_reports_chromiums_registry_value_verbatim() {
        let model = windows_registry::LOCAL_MACHINE
            .open(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            .and_then(|key| key.get_string("ProcessorNameString"))
            .unwrap_or_default();
        let probe = super::probe();
        assert_eq!(probe.device.platform_os, "win");
        assert_eq!(
            probe.device.cpu_model.as_deref(),
            (!model.is_empty()).then_some(model.as_str())
        );
        assert_eq!(
            matches!(probe.missing, Some(MissingFact::CpuModel)),
            model.is_empty()
        );
    }

    #[test]
    fn a_probe_names_the_fact_the_host_did_not_report() {
        let probe = Probe::from(Host {
            platform_os: Some("linux"),
            cpu_model: None,
        });
        assert!(
            matches!(probe.missing, Some(MissingFact::CpuModel)),
            "{probe:?}"
        );
        assert_eq!(probe.device.platform_os, "linux");
        assert!(probe.device.cpu_model.is_none(), "{probe:?}");

        let probe = Probe::from(Host {
            platform_os: None,
            cpu_model: None,
        });
        assert!(
            matches!(probe.missing, Some(MissingFact::Platform(_))),
            "{probe:?}"
        );
        assert!(probe.device.platform_os.is_empty(), "{probe:?}");
    }
}
