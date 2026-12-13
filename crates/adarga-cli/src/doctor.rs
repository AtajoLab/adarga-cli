// SPDX-License-Identifier: Apache-2.0
//! `adarga doctor`: pre-flight, read-only report of the host.

use adarga_core::{RealSystem, System};

/// One doctor finding: a label, its value, and whether the value matters
/// (informational rows are still shown).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorItem {
    pub label: String,
    pub value: String,
}

/// Collect the host report. Read-only: no command here changes anything.
pub fn collect(system: &RealSystem) -> Vec<DoctorItem> {
    let mut items = Vec::new();

    items.push(DoctorItem {
        label: "Operating system".to_string(),
        value: os_pretty_name().unwrap_or_else(|| "unknown".to_string()),
    });
    items.push(DoctorItem {
        label: "Kernel".to_string(),
        value: system
            .read_file("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string()),
    });
    items.push(DoctorItem {
        label: "Architecture".to_string(),
        value: std::env::consts::ARCH.to_string(),
    });
    items.push(DoctorItem {
        label: "Running as root".to_string(),
        value: if system.is_root() { "yes" } else { "no" }.to_string(),
    });
    items.push(DoctorItem {
        label: "Memory".to_string(),
        value: memory_total().unwrap_or_else(|| "unknown".to_string()),
    });
    items.push(DoctorItem {
        label: "Disk on /".to_string(),
        value: disk_usage("/").unwrap_or_else(|| "unknown".to_string()),
    });
    items.push(DoctorItem {
        label: "Virtualization".to_string(),
        value: virtualization(system),
    });
    items.push(DoctorItem {
        label: "Pending reboot".to_string(),
        value: if system.file_exists("/var/run/reboot-required") {
            "yes (a package upgrade requires a reboot)".to_string()
        } else {
            "no".to_string()
        },
    });

    for (tool, purpose) in TOOL_USES {
        items.push(DoctorItem {
            label: format!("Tool `{tool}`"),
            value: if tool_present(system, tool) {
                format!("present ({purpose})")
            } else {
                format!("absent ({purpose})")
            },
        });
    }
    items
}

const TOOL_USES: &[(&str, &str)] = &[
    ("ufw", "firewall rule management"),
    ("fail2ban-client", "brute-force protection"),
    ("freshclam", "antimalware signature updates"),
    ("auditctl", "audit rule control"),
    ("aa-status", "AppArmor status"),
    ("apparmor_parser", "AppArmor profile loading"),
    ("sshd", "SSH configuration validation"),
    ("visudo", "sudoers validation"),
    ("systemctl", "systemd service management"),
    ("dpkg", "package state checks"),
];

fn tool_present(system: &RealSystem, tool: &str) -> bool {
    system
        .run_command(&["sh", "-c", &format!("command -v {tool} >/dev/null 2>&1")])
        .map(|o| o.exit_code == 0)
        .unwrap_or(false)
}

fn os_pretty_name() -> Option<String> {
    let content = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            return Some(rest.trim_matches('"').to_string());
        }
    }
    None
}

fn memory_total() -> Option<String> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.trim().trim_end_matches(" kB").trim().parse().ok()?;
            let gib = kb as f64 / 1024.0 / 1024.0;
            return Some(format!("{gib:.1} GiB"));
        }
    }
    None
}

fn disk_usage(path: &str) -> Option<String> {
    use std::ffi::CString;
    let cpath = CString::new(path).ok()?;
    // SAFETY: cpath is a valid NUL-terminated string; statvfs only reads it.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if ret != 0 {
        return None;
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    } as u64;
    let total = stat.f_blocks as u64 * frsize;
    let available = stat.f_bavail as u64 * frsize;
    let free_gib = available as f64 / 1024.0 / 1024.0 / 1024.0;
    let total_gib = total as f64 / 1024.0 / 1024.0 / 1024.0;
    Some(format!(
        "{total_gib:.1} GiB total, {free_gib:.1} GiB available"
    ))
}

fn virtualization(system: &RealSystem) -> String {
    if system.is_container() {
        return "container (detected)".to_string();
    }
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        if cpuinfo.contains("hypervisor") {
            return "virtual machine (detected)".to_string();
        }
    }
    // /proc/xen or /proc/bus/pci hints for common hypervisors without the
    // cpuinfo flag.
    if system.file_exists("/proc/xen") || system.file_exists("/sys/hypervisor") {
        return "virtual machine (detected)".to_string();
    }
    "bare metal (likely)".to_string()
}

/// Print the doctor report as plain text (default) or JSON.
pub fn print_report(items: &[DoctorItem], format: &str) -> Result<(), String> {
    match format {
        "json" => {
            let json = serde_json::to_string_pretty(items)
                .map_err(|e| format!("serialization failed: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "text" => {
            println!("adarga doctor — host report");
            println!();
            for item in items {
                println!("{:<24} {}", item.label, item.value);
            }
            Ok(())
        }
        other => Err(format!("unknown format `{other}` (expected text or json)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_and_disk_do_not_panic_on_dev_machine() {
        // These read /proc and statvfs("/"): both exist on the dev host.
        let _ = memory_total();
        let _ = disk_usage("/");
        let _ = os_pretty_name();
    }

    #[test]
    fn doctor_items_cover_the_expected_sections() {
        let system = RealSystem::new();
        let items = collect(&system);
        let labels: Vec<&str> = items.iter().map(|i| i.label.as_str()).collect();
        for expected in [
            "Operating system",
            "Kernel",
            "Architecture",
            "Running as root",
            "Memory",
            "Disk on /",
            "Virtualization",
            "Pending reboot",
        ] {
            assert!(labels.contains(&expected), "missing doctor item {expected}");
        }
        assert!(labels.iter().any(|l| l.starts_with("Tool `ufw`")));
    }

    #[test]
    fn report_rejects_unknown_format() {
        let items = vec![DoctorItem {
            label: "x".to_string(),
            value: "y".to_string(),
        }];
        assert!(print_report(&items, "yaml").is_err());
        assert!(print_report(&items, "text").is_ok());
        assert!(print_report(&items, "json").is_ok());
    }
}
