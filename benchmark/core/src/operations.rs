use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::Instant;

use majik_key::MajikKey;
use majik_signature::{hash_reader, MajikSignerPublicKeys, StreamingHashOptions, StreamingHashProgress};
use majik_signature::protocol::v1::signature::MajikSignature;

use crate::metrics::ResourceSampler;
use crate::models::{LatencySummary, OperationResult, ResourceSummary};

fn latency_summary(values: &[f64]) -> LatencySummary {
    if values.is_empty() {
        return LatencySummary::default();
    }

    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let quantile = |percent: f64| -> f64 {
        let index = ((percent / 100.0) * sorted.len() as f64).ceil() as usize;
        sorted[index.saturating_sub(1).min(sorted.len() - 1)]
    };

    LatencySummary { p50: Some(quantile(50.0)), p95: Some(quantile(95.0)), maximum: sorted.last().copied() }
}

#[allow(clippy::too_many_arguments)]
fn build_result(
    input_name: &str,
    path: &Path,
    file_size_bytes: u64,
    format: Option<&str>,
    format_detection: &str,
    operation: &str,
    chunk_size_bytes: usize,
    repeat_index: u32,
    bytes_processed: u64,
    elapsed_ms: f64,
    latencies: &[f64],
    resources: ResourceSummary,
    operation_success: bool,
    verification_valid: Option<bool>,
    signature_metadata_bytes: Option<u64>,
    hash_strategy: Option<String>,
) -> OperationResult {
    let seconds = elapsed_ms / 1000.0;
    let throughput = if seconds > 0.0 { bytes_processed as f64 / seconds } else { 0.0 };

    OperationResult {
        input_name: input_name.to_string(),
        file_name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
        source: path.to_string_lossy().into_owned(),
        file_size_bytes,
        format: format.map(str::to_string),
        format_detection: format_detection.to_string(),
        operation: operation.to_string(),
        chunk_size_bytes,
        repeat_index,
        bytes_processed,
        duration_ms: elapsed_ms,
        throughput_bytes_per_second: throughput,
        throughput_mib_per_second: throughput / (1024.0 * 1024.0),
        observed_chunks: latencies.len(),
        chunk_latency_ms: latency_summary(latencies),
        resources,
        operation_success,
        verification_valid,
        signature_metadata_bytes,
        hash_strategy,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn measure_read(
    input_name: &str,
    path: &Path,
    file_size_bytes: u64,
    format: Option<&str>,
    format_detection: &str,
    chunk_size: usize,
    repeat_index: u32,
) -> io::Result<OperationResult> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0u8; chunk_size];
    let mut latencies = Vec::new();
    let sampler = ResourceSampler::start()?;
    let started = Instant::now();
    let mut bytes_processed = 0u64;

    loop {
        let read_started = Instant::now();
        let count = file.read(&mut buffer)?;
        let elapsed = read_started.elapsed().as_secs_f64() * 1000.0;
        if count == 0 {
            break;
        }
        bytes_processed += count as u64;
        latencies.push(elapsed);
    }

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let resources = sampler.finish();
    if bytes_processed != file_size_bytes {
        return Err(io::Error::other(format!(
            "Input changed during read benchmark: expected {file_size_bytes} bytes, read {bytes_processed}"
        )));
    }

    Ok(build_result(
        input_name,
        path,
        file_size_bytes,
        format,
        format_detection,
        "read",
        chunk_size,
        repeat_index,
        bytes_processed,
        elapsed_ms,
        &latencies,
        resources,
        true,
        None,
        None,
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn measure_hash(
    input_name: &str,
    path: &Path,
    file_size_bytes: u64,
    format: Option<&str>,
    format_detection: &str,
    chunk_size: usize,
    repeat_index: u32,
) -> Result<OperationResult, Box<dyn std::error::Error>> {
    let mut file = File::open(path)?;
    let sampler = ResourceSampler::start()?;
    let started = Instant::now();
    let mut previous_chunk_at = started;
    let mut latencies = Vec::new();

    let result = {
        let mut on_progress = |_: StreamingHashProgress| {
            let now = Instant::now();
            latencies.push(now.duration_since(previous_chunk_at).as_secs_f64() * 1000.0);
            previous_chunk_at = now;
        };
        let mut options = StreamingHashOptions {
            chunk_size,
            total_bytes: Some(file_size_bytes),
            max_bytes: Some(file_size_bytes),
            on_progress: Some(&mut on_progress),
            ..StreamingHashOptions::default()
        };
        hash_reader(&mut file, &mut options)?
    };

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let resources = sampler.finish();
    let success = result.bytes_processed == file_size_bytes;

    Ok(build_result(
        input_name,
        path,
        file_size_bytes,
        format,
        format_detection,
        "hash",
        chunk_size,
        repeat_index,
        result.bytes_processed,
        elapsed_ms,
        &latencies,
        resources,
        success,
        None,
        None,
        Some(format!("{:?}", result.strategy)),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn measure_sign(
    input_name: &str,
    path: &Path,
    file_size_bytes: u64,
    format: Option<&str>,
    format_detection: &str,
    chunk_size: usize,
    repeat_index: u32,
    key: &MajikKey,
) -> Result<(OperationResult, MajikSignature), Box<dyn std::error::Error>> {
    let mut file = File::open(path)?;
    let sampler = ResourceSampler::start()?;
    let started = Instant::now();
    let mut previous_chunk_at = started;
    let mut latencies = Vec::new();

    let signature = {
        let mut on_progress = |_: StreamingHashProgress| {
            let now = Instant::now();
            latencies.push(now.duration_since(previous_chunk_at).as_secs_f64() * 1000.0);
            previous_chunk_at = now;
        };
        let mut options = StreamingHashOptions {
            chunk_size,
            total_bytes: Some(file_size_bytes),
            max_bytes: Some(file_size_bytes),
            on_progress: Some(&mut on_progress),
            ..StreamingHashOptions::default()
        };
        MajikSignature::sign_reader_with_options(&mut file, key, None, &mut options)?
    };

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let resources = sampler.finish();
    let metadata_bytes = signature.serialize()?.len() as u64;
    let success = !signature.content_hash().is_empty();

    let result = build_result(
        input_name,
        path,
        file_size_bytes,
        format,
        format_detection,
        "sign",
        chunk_size,
        repeat_index,
        file_size_bytes,
        elapsed_ms,
        &latencies,
        resources,
        success,
        None,
        Some(metadata_bytes),
        None,
    );
    Ok((result, signature))
}

#[allow(clippy::too_many_arguments)]
pub fn measure_verify(
    input_name: &str,
    path: &Path,
    file_size_bytes: u64,
    format: Option<&str>,
    format_detection: &str,
    chunk_size: usize,
    repeat_index: u32,
    signature: &MajikSignature,
    public_keys: &MajikSignerPublicKeys,
) -> Result<OperationResult, Box<dyn std::error::Error>> {
    let mut file = File::open(path)?;
    let sampler = ResourceSampler::start()?;
    let started = Instant::now();
    let mut previous_chunk_at = started;
    let mut latencies = Vec::new();

    let verification = {
        let mut on_progress = |_: StreamingHashProgress| {
            let now = Instant::now();
            latencies.push(now.duration_since(previous_chunk_at).as_secs_f64() * 1000.0);
            previous_chunk_at = now;
        };
        let mut options = StreamingHashOptions {
            chunk_size,
            total_bytes: Some(file_size_bytes),
            max_bytes: Some(file_size_bytes),
            on_progress: Some(&mut on_progress),
            ..StreamingHashOptions::default()
        };
        MajikSignature::verify_reader_with_options(&mut file, signature, public_keys, None, &mut options)?
    };

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let resources = sampler.finish();
    let valid = verification.valid;

    Ok(build_result(
        input_name,
        path,
        file_size_bytes,
        format,
        format_detection,
        "verify",
        chunk_size,
        repeat_index,
        file_size_bytes,
        elapsed_ms,
        &latencies,
        resources,
        valid,
        Some(valid),
        None,
        None,
    ))
}
