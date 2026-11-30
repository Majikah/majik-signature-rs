use std::env;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use sysinfo::System;

use crate::models::{MachineInfo, ResourceSummary};

pub const RESOURCE_SAMPLING_INTERVAL_MS: u64 = 200;

#[derive(Default)]
struct Samples {
    initial_rss_bytes: u64,
    peak_rss_bytes: u64,
    sum_rss_bytes: u128,
    sample_count: u64,
    sum_cpu_percent: f64,
    peak_cpu_percent: f64,
}

pub struct ResourceSampler {
    stop: Arc<AtomicBool>,
    samples: Arc<Mutex<Samples>>,
    worker: Option<JoinHandle<()>>,
}

impl ResourceSampler {
    pub fn start() -> io::Result<Self> {
        let pid = sysinfo::get_current_pid()
            .map_err(|error| io::Error::other(format!("Unable to resolve benchmark process ID: {error}")))?;

        let mut initial_system = System::new_all();
        initial_system.refresh_all();
        let initial_rss = initial_system.process(pid).map(|process| process.memory()).unwrap_or(0);

        let samples = Arc::new(Mutex::new(Samples {
            initial_rss_bytes: initial_rss,
            peak_rss_bytes: initial_rss,
            sum_rss_bytes: initial_rss as u128,
            sample_count: 1,
            ..Samples::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let thread_stop = Arc::clone(&stop);
        let thread_samples = Arc::clone(&samples);
        let worker = thread::Builder::new()
            .name("majik-benchmark-resource-sampler".into())
            .spawn(move || {
                let mut system = System::new();
                while !thread_stop.load(Ordering::Relaxed) {
                    system.refresh_process(pid);
                    if let Some(process) = system.process(pid) {
                        let rss = process.memory();
                        let cpu = process.cpu_usage() as f64;
                        if let Ok(mut current) = thread_samples.lock() {
                            current.peak_rss_bytes = current.peak_rss_bytes.max(rss);
                            current.sum_rss_bytes += rss as u128;
                            current.sample_count += 1;
                            current.sum_cpu_percent += cpu;
                            current.peak_cpu_percent = current.peak_cpu_percent.max(cpu);
                        }
                    }
                    thread::sleep(Duration::from_millis(RESOURCE_SAMPLING_INTERVAL_MS));
                }
            })?;

        Ok(Self {
            stop,
            samples,
            worker: Some(worker),
        })
    }

    pub fn finish(mut self) -> ResourceSummary {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }

        let snapshot = self.samples.lock().map(|value| {
            let average_rss = if value.sample_count == 0 {
                value.initial_rss_bytes
            } else {
                (value.sum_rss_bytes / value.sample_count as u128) as u64
            };
            let cpu_samples = value.sample_count.saturating_sub(1);
            let average_cpu = if cpu_samples == 0 {
                0.0
            } else {
                value.sum_cpu_percent / cpu_samples as f64
            };

            ResourceSummary {
                initial_rss_bytes: value.initial_rss_bytes,
                peak_rss_bytes: value.peak_rss_bytes,
                average_rss_bytes: average_rss,
                average_process_cpu_percent: average_cpu,
                peak_process_cpu_percent: value.peak_cpu_percent,
                sample_count: value.sample_count,
                sampling_interval_ms: RESOURCE_SAMPLING_INTERVAL_MS,
            }
        });

        snapshot.unwrap_or_else(|_| ResourceSummary {
            initial_rss_bytes: 0,
            peak_rss_bytes: 0,
            average_rss_bytes: 0,
            average_process_cpu_percent: 0.0,
            peak_process_cpu_percent: 0.0,
            sample_count: 0,
            sampling_interval_ms: RESOURCE_SAMPLING_INTERVAL_MS,
        })
    }
}

impl Drop for ResourceSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub fn collect_machine_info() -> MachineInfo {
    let mut system = System::new_all();
    system.refresh_all();

    let host_name = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .ok()
        .filter(|value| !value.trim().is_empty());
    let cpu_model = system.cpus().first().map(|cpu| cpu.brand().trim().to_string());

    MachineInfo {
        host_name,
        operating_system: env::consts::OS.to_string(),
        architecture: env::consts::ARCH.to_string(),
        cpu_model,
        logical_cpu_count: system.cpus().len(),
        total_memory_bytes: system.total_memory(),
        storage_description: env::var("MAJIK_BENCHMARK_STORAGE").ok(),
    }
}
