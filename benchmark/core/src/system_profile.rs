use std::env;
use std::process::Command;

#[cfg(any(target_os = "windows", target_os = "macos"))]
use serde_json::Value;
use sysinfo::System;

use crate::models::{CpuProfile, GpuProfile, MemoryProfile, SystemProfile};

/// Capture a hardware/software snapshot for every benchmark execution.
pub fn collect_system_profile() -> Result<SystemProfile, sysinfo::Error> {
    let mut system = System::new()?;
    system.refresh_memory();
    system.refresh_cpu_all();

    let cpus = system.cpus();
    let first_cpu = cpus.first();
    let cpu = CpuProfile {
        brand: first_cpu.map(|cpu| cpu.brand().trim().to_string()).filter(|value| !value.is_empty()),
        vendor_id: first_cpu.map(|cpu| cpu.vendor_id().trim().to_string()).filter(|value| !value.is_empty()),
        physical_cores: System::physical_core_count().ok(),
        logical_threads: cpus.len(),
        reported_frequency_mhz: cpus.iter().map(|cpu| cpu.frequency()).max().filter(|value| *value > 0),
    };

    let memory = MemoryProfile {
        total_bytes: system.total_memory(),
        available_bytes: system.available_memory(),
        used_bytes: system.used_memory(),
        free_bytes: system.free_memory(),
        swap_total_bytes: system.total_swap(),
        swap_used_bytes: system.used_swap(),
        swap_free_bytes: system.free_swap(),
    };

    let host_name = System::host_name()
        .ok()
        .or_else(|| env::var("COMPUTERNAME").ok())
        .or_else(|| env::var("HOSTNAME").ok());

    let mut gpus = detect_nvidia_smi();
    #[allow(unused_variables)]
    let nvidia_smi_found = !gpus.is_empty();
    let mut detection_notes = Vec::new();
    if !nvidia_smi_found {
        detection_notes.push(
            "nvidia-smi did not report NVIDIA GPU details (the GPU may be absent or the utility unavailable).".to_string(),
        );
    }

    #[cfg(target_os = "windows")]
    {
        let mut detected = detect_windows_gpus();
        if detected.is_empty() {
            detection_notes.push(
                "Windows Win32_VideoController enumeration did not return GPU details. PowerShell/CIM may be unavailable or GPU information may be restricted."
                    .to_string(),
            );
        }
        if nvidia_smi_found {
            detected.retain(|gpu| {
                !gpu.vendor.as_deref().unwrap_or_default().to_ascii_lowercase().contains("nvidia")
            });
        }
        gpus.extend(detected);
    }

    #[cfg(target_os = "linux")]
    {
        let mut detected = detect_linux_gpus();
        if detected.is_empty() {
            detection_notes.push(
                "lspci did not return display-controller details. Install/use pciutils or a vendor tool such as nvidia-smi."
                    .to_string(),
            );
        }
        if nvidia_smi_found {
            detected.retain(|gpu| {
                !gpu.vendor.as_deref().unwrap_or_default().to_ascii_lowercase().contains("nvidia")
            });
        }
        gpus.extend(detected);
    }

    #[cfg(target_os = "macos")]
    {
        let detected = detect_macos_gpus();
        if detected.is_empty() {
            detection_notes.push("system_profiler did not return display-controller details.".to_string());
        }
        gpus.extend(detected);
    }

    if gpus.is_empty() {
        detection_notes.push(
            "No GPU details were detected. GPU absence is not inferred; detection may be limited by missing OS/vendor utilities or permissions."
                .to_string(),
        );
    }

    Ok(SystemProfile {
        captured_at_utc: chrono::Utc::now().to_rfc3339(),
        host_name,
        operating_system: System::name().ok(),
        os_version: System::os_version().ok(),
        kernel_version: System::kernel_version().ok(),
        architecture: env::consts::ARCH.to_string(),
        cpu,
        memory,
        gpus,
        gpu_detection_notes: detection_notes,
        rust_version: command_first_line("rustc", &["--version"]),
    })
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn command_first_line(program: &str, args: &[&str]) -> Option<String> {
    command_output(program, args)?
        .lines()
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

#[cfg(target_os = "windows")]
fn parse_unsigned(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.trim().parse::<u64>().ok())
}

fn parse_csv_memory_mib(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()?.checked_mul(1024 * 1024)
}

fn non_na(value: &str) -> Option<String> {
    let normalized = value.trim();
    if normalized.is_empty() || normalized.eq_ignore_ascii_case("n/a") || normalized == "[N/A]" {
        None
    } else {
        Some(normalized.to_string())
    }
}

fn detect_nvidia_smi() -> Vec<GpuProfile> {
    let Some(output) = command_output(
        "nvidia-smi",
        &[
            "--query-gpu=name,memory.total,memory.free,memory.used,driver_version",
            "--format=csv,noheader,nounits",
        ],
    ) else {
        return Vec::new();
    };

    output
        .lines()
        .filter_map(|line| {
            let columns: Vec<&str> = line.splitn(5, ',').map(str::trim).collect();
            if columns.is_empty() || columns[0].is_empty() {
                return None;
            }
            let value = |index: usize| columns.get(index).copied().unwrap_or("N/A");
            Some(GpuProfile {
                name: columns[0].to_string(),
                vendor: Some("NVIDIA".to_string()),
                driver_version: non_na(value(4)),
                dedicated_memory_total_bytes: parse_csv_memory_mib(value(1)),
                dedicated_memory_free_bytes: parse_csv_memory_mib(value(2)),
                dedicated_memory_used_bytes: parse_csv_memory_mib(value(3)),
                shared_memory_bytes: None,
                detection_source: "nvidia-smi".to_string(),
            })
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn detect_windows_gpus() -> Vec<GpuProfile> {
    const SCRIPT: &str = concat!(
        "$ErrorActionPreference='Stop'; ",
        "$items = Get-CimInstance Win32_VideoController | ",
        "Select-Object @{Name='name';Expression={$_.Name}}, ",
        "@{Name='vendor';Expression={$_.AdapterCompatibility}}, ",
        "@{Name='driver_version';Expression={$_.DriverVersion}}, ",
        "@{Name='adapter_ram_bytes';Expression={$_.AdapterRAM}}; ",
        "ConvertTo-Json -InputObject @($items) -Compress"
    );

    let Some(output) =
        command_output("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .or_else(|| command_output("pwsh.exe", &["-NoProfile", "-NonInteractive", "-Command", SCRIPT]))
    else {
        return Vec::new();
    };

    let Ok(value) = serde_json::from_str::<Value>(&output) else {
        return Vec::new();
    };
    let entries: Vec<&Value> =
        value.as_array().map(|items| items.iter().collect()).unwrap_or_else(|| vec![&value]);

    entries
        .into_iter()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?.trim();
            if name.is_empty() {
                return None;
            }
            // Win32_VideoController.AdapterRAM is 32-bit; avoid reporting capped values.
            let adapter_ram = item
                .get("adapter_ram_bytes")
                .and_then(parse_unsigned)
                .filter(|value| *value > 0 && *value < u32::MAX as u64);

            Some(GpuProfile {
                name: name.to_string(),
                vendor: item.get("vendor").and_then(Value::as_str).and_then(non_na),
                driver_version: item.get("driver_version").and_then(Value::as_str).and_then(non_na),
                dedicated_memory_total_bytes: adapter_ram,
                dedicated_memory_free_bytes: None,
                dedicated_memory_used_bytes: None,
                shared_memory_bytes: None,
                detection_source: "Windows Win32_VideoController (PowerShell/CIM)".to_string(),
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn detect_linux_gpus() -> Vec<GpuProfile> {
    let Some(output) = command_output("lspci", &["-vmm"]) else {
        return Vec::new();
    };

    output
        .split("\n\n")
        .filter_map(|block| {
            let mut class = String::new();
            let mut vendor = None;
            let mut device = None;
            for line in block.lines() {
                if let Some((key, value)) = line.split_once(':') {
                    let value = value.trim();
                    match key.trim() {
                        "Class" => class = value.to_string(),
                        "Vendor" => vendor = non_na(value),
                        "Device" => device = non_na(value),
                        _ => {}
                    }
                }
            }

            let normalized_class = class.to_ascii_lowercase();
            if !normalized_class.contains("vga")
                && !normalized_class.contains("3d")
                && !normalized_class.contains("display")
            {
                return None;
            }

            let device_name = device?;
            let name = vendor.as_ref().map(|value| format!("{value} {device_name}")).unwrap_or(device_name);

            Some(GpuProfile {
                name,
                vendor,
                driver_version: None,
                dedicated_memory_total_bytes: None,
                dedicated_memory_free_bytes: None,
                dedicated_memory_used_bytes: None,
                shared_memory_bytes: None,
                detection_source: "lspci".to_string(),
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn detect_macos_gpus() -> Vec<GpuProfile> {
    let Some(output) = command_output("system_profiler", &["-json", "SPDisplaysDataType"]) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(&output) else {
        return Vec::new();
    };

    value
        .get("SPDisplaysDataType")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let name = item.get("sppci_model").or_else(|| item.get("_name")).and_then(Value::as_str)?.trim();
            if name.is_empty() {
                return None;
            }

            let vendor = item.get("spdisplays_vendor").and_then(Value::as_str).and_then(non_na);
            let driver = item.get("spdisplays_driver").and_then(Value::as_str).and_then(non_na);
            let total = item.get("spdisplays_vram").and_then(Value::as_str).and_then(parse_human_memory);
            let shared =
                item.get("spdisplays_vram_shared").and_then(Value::as_str).and_then(parse_human_memory);

            Some(GpuProfile {
                name: name.to_string(),
                vendor,
                driver_version: driver,
                dedicated_memory_total_bytes: total,
                dedicated_memory_free_bytes: None,
                dedicated_memory_used_bytes: None,
                shared_memory_bytes: shared,
                detection_source: "system_profiler".to_string(),
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn parse_human_memory(value: &str) -> Option<u64> {
    let normalized = value.trim().to_ascii_lowercase();
    let mut parts = normalized.split_whitespace();
    let amount: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("mb");
    let multiplier = match unit {
        "b" | "byte" | "bytes" => 1.0,
        "kb" => 1024.0,
        "mb" => 1024.0 * 1024.0,
        "gb" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    (amount >= 0.0).then_some((amount * multiplier) as u64)
}
