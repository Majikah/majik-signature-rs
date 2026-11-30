use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct BenchmarkReport {
    pub schema_version: u32,
    pub benchmark_name: String,
    pub benchmark_version: String,
    pub generated_at_utc: String,
    pub git_commit: Option<String>,
    pub machine: MachineInfo,
    pub configuration: RunConfiguration,
    pub key_setup_duration_ms: f64,
    pub inputs: Vec<InputInfo>,
    pub results: Vec<OperationResult>,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct MachineInfo {
    pub host_name: Option<String>,
    pub operating_system: String,
    pub architecture: String,
    pub cpu_model: Option<String>,
    pub logical_cpu_count: usize,
    pub total_memory_bytes: u64,
    pub storage_description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RunConfiguration {
    pub operations: Vec<String>,
    pub chunk_sizes_bytes: Vec<usize>,
    pub repeats: u32,
    pub resource_sampling_interval_ms: u64,
    pub api_scope: String,
}

#[derive(Debug, Serialize)]
pub struct InputInfo {
    pub label: String,
    pub file_name: String,
    pub source_path: String,
    pub file_size_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct OperationResult {
    pub input_label: String,
    pub file_name: String,
    pub source_path: String,
    pub file_size_bytes: u64,
    pub operation: String,
    pub chunk_size_bytes: usize,
    pub repeat_index: u32,
    pub bytes_processed: u64,
    pub duration_ms: f64,
    pub throughput_bytes_per_second: f64,
    pub throughput_mib_per_second: f64,
    pub observed_chunks: usize,
    pub chunk_latency_ms: LatencySummary,
    pub resources: ResourceSummary,
    pub operation_success: bool,
    pub verification_valid: Option<bool>,
    pub signature_metadata_bytes: Option<u64>,
    pub hash_strategy: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct LatencySummary {
    pub p50: Option<f64>,
    pub p95: Option<f64>,
    pub maximum: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct ResourceSummary {
    pub initial_rss_bytes: u64,
    pub peak_rss_bytes: u64,
    pub average_rss_bytes: u64,
    pub average_process_cpu_percent: f64,
    pub peak_process_cpu_percent: f64,
    pub sample_count: u64,
    pub sampling_interval_ms: u64,
}
