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
                cpu_model: cpu_model.unwrap_or_default(),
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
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
    let mut fallback = String::new();
    for line in content.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "model name" => return non_empty(value),
            "Hardware" | "Processor" if fallback.is_empty() => fallback = value.trim().to_owned(),
            _ => {}
        }
    }
    non_empty(&fallback)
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
        assert_eq!(probe.device.cpu_model, "Test CPU");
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
        assert_eq!(probe.device.cpu_model, model);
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
        assert!(probe.device.cpu_model.is_empty(), "{probe:?}");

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
