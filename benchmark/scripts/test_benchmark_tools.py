from __future__ import annotations

import unittest
from pathlib import Path

from generate_report import aggregate_chunks, aggregate_results, format_bytes, markdown_report
from run_benchmarks import parse_benchmark_files


class BenchmarkFileConfigTests(unittest.TestCase):
    def test_reads_mapped_sources_with_optional_formats(self) -> None:
        text = r"""
        export const BENCHMARK_FILES = [
          {
            source: "D:/Benchmarks/video-10gb.mp4",
            name: "Large video",
            format: "mp4",
          },
          {
            source: "E:/Samples/archive.bin",
            name: "Opaque archive",
          },
        ] as const;
        """
        files = parse_benchmark_files(text)

        self.assertEqual(len(files), 2)
        self.assertEqual(files[0]["name"], "Large video")
        self.assertEqual(files[0]["source"], "D:/Benchmarks/video-10gb.mp4")
        self.assertEqual(files[0]["format"], "mp4")
        self.assertEqual(files[1]["name"], "Opaque archive")
        self.assertIsNone(files[1]["format"])

    def test_preserves_escaped_path_characters(self) -> None:
        text = r'''
        export const BENCHMARK_FILES = [
          { source: "D:\\Benchmark Files\\sample.mp4", name: "Windows path" },
        ] as const;
        '''
        files = parse_benchmark_files(text)
        self.assertEqual(files[0]["source"], "D:\\Benchmark Files\\sample.mp4")

    def test_empty_array_is_valid_configuration(self) -> None:
        self.assertEqual(parse_benchmark_files("export const BENCHMARK_FILES = [] as const;"), [])

    def test_ignores_commented_entries_but_preserves_comment_markers_in_paths(self) -> None:
        text = r"""
        export const BENCHMARK_FILES = [
          // { source: "D:/ignored.bin", name: "commented out" },
          {
            source: "D:/folder//name/video.mp4",
            name: "Active source", /* optional format intentionally omitted */
          },
        ] as const;
        """
        files = parse_benchmark_files(text)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["name"], "Active source")
        self.assertEqual(files[0]["source"], "D:/folder//name/video.mp4")

    def test_rejects_duplicate_names(self) -> None:
        text = """
        export const BENCHMARK_FILES = [
          { source: "a.bin", name: "same" },
          { source: "b.bin", name: "same" },
        ] as const;
        """
        with self.assertRaisesRegex(ValueError, "unique"):
            parse_benchmark_files(text)

    def test_requires_source_and_name(self) -> None:
        with self.assertRaisesRegex(ValueError, "source"):
            parse_benchmark_files('export const BENCHMARK_FILES = [{ name: "missing source" }] as const;')


class ReportAggregationTests(unittest.TestCase):
    def test_aggregates_repetitions_by_chunk_size(self) -> None:
        def row(throughput: float, duration: float, peak: int) -> dict:
            return {
                "input_name": "Large video",
                "operation": "hash",
                "chunk_size_bytes": 1_048_576,
                "throughput_mib_per_second": throughput,
                "duration_ms": duration,
                "resources": {"peak_rss_bytes": peak},
                "chunk_latency_ms": {"p95": 2.0},
                "operation_success": True,
                "verification_valid": None,
            }

        grouped = aggregate_results([row(100, 1000, 200), row(120, 900, 250)])
        summary = aggregate_chunks(grouped[("Large video", "hash")])

        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["throughput_mib_per_second"], 110)
        self.assertEqual(summary[0]["duration_ms"], 950)
        self.assertEqual(summary[0]["peak_rss_bytes"], 250)

    def test_formats_binary_byte_units(self) -> None:
        self.assertEqual(format_bytes(1024 * 1024), "1.00 MiB")

    def test_report_uses_actual_names_and_formats(self) -> None:
        data = {
            "schema_version": 2,
            "benchmark_name": "Majik Signature Core Performance Lab",
            "benchmark_version": "0.1.0",
            "generated_at_utc": "2026-12-01T00:00:00Z",
            "git_commit": None,
            "machine": {
                "host_name": "test-host",
                "operating_system": "windows",
                "architecture": "x86_64",
                "cpu_model": "Test CPU",
                "logical_cpu_count": 8,
                "total_memory_bytes": 16 * 1024 * 1024 * 1024,
                "storage_description": None,
            },
            "configuration": {
                "operations": ["hash"],
                "chunk_sizes_bytes": [65536],
                "repeats": 1,
                "resource_sampling_interval_ms": 200,
                "api_scope": "test",
            },
            "key_setup_duration_ms": 1,
            "inputs": [{
                "name": "Movie sample",
                "file_name": "movie.mp4",
                "source": "D:/test/movie.mp4",
                "file_size_bytes": 123,
                "format": "mp4",
                "format_detection": "content_signature",
            }],
            "results": [{
                "input_name": "Movie sample",
                "file_name": "movie.mp4",
                "source": "D:/test/movie.mp4",
                "file_size_bytes": 123,
                "format": "mp4",
                "format_detection": "content_signature",
                "operation": "hash",
                "chunk_size_bytes": 65536,
                "repeat_index": 1,
                "bytes_processed": 123,
                "duration_ms": 1,
                "throughput_bytes_per_second": 123000,
                "throughput_mib_per_second": 0.117,
                "observed_chunks": 1,
                "chunk_latency_ms": {"p50": 1, "p95": 1, "maximum": 1},
                "resources": {
                    "initial_rss_bytes": 1,
                    "peak_rss_bytes": 2,
                    "average_rss_bytes": 1,
                    "average_process_cpu_percent": 0,
                    "peak_process_cpu_percent": 0,
                    "sample_count": 1,
                    "sampling_interval_ms": 200,
                },
                "operation_success": True,
                "verification_valid": None,
                "signature_metadata_bytes": None,
                "hash_strategy": "Streaming",
            }],
            "notes": [],
        }
        data["system_profile"] = {
            "captured_at_utc": "2026-12-01T00:00:00Z",
            "host_name": "benchmark-host",
            "operating_system": "windows",
            "os_version": "11",
            "kernel_version": "10.0",
            "architecture": "x86_64",
            "cpu": {
                "brand": "Test CPU",
                "vendor_id": "GenuineTest",
                "physical_cores": 4,
                "logical_threads": 8,
                "reported_frequency_mhz": 4200,
            },
            "memory": {
                "total_bytes": 16 * 1024 * 1024 * 1024,
                "available_bytes": 8 * 1024 * 1024 * 1024,
                "used_bytes": 8 * 1024 * 1024 * 1024,
                "free_bytes": 4 * 1024 * 1024 * 1024,
                "swap_total_bytes": 2 * 1024 * 1024 * 1024,
                "swap_used_bytes": 0,
                "swap_free_bytes": 2 * 1024 * 1024 * 1024,
            },
            "gpus": [{
                "name": "Test GPU",
                "vendor": "Test Vendor",
                "driver_version": "1.0",
                "dedicated_memory_total_bytes": 8 * 1024 * 1024 * 1024,
                "dedicated_memory_free_bytes": 6 * 1024 * 1024 * 1024,
                "dedicated_memory_used_bytes": 2 * 1024 * 1024 * 1024,
                "shared_memory_bytes": None,
                "detection_source": "test",
            }],
            "gpu_detection_notes": [],
            "rust_version": "rustc test",
        }
        report = markdown_report(data, Path("latest.json"))
        self.assertIn("Movie sample", report)
        self.assertIn("mp4", report)
        self.assertIn("content signature", report.lower())
        self.assertIn("Test CPU", report)
        self.assertIn("Test GPU", report)
        self.assertIn("Available RAM at capture", report)


if __name__ == "__main__":
    unittest.main()
