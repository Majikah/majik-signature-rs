from __future__ import annotations

import unittest

from generate_report import aggregate_chunks, aggregate_results, format_bytes
from run_benchmarks import parse_source_constants


class SourceConstantTests(unittest.TestCase):
    def test_reads_named_sources_and_preserves_windows_forward_slash_paths(self) -> None:
        text = (
            'export const BENCHMARK_FILE_10GB = "D:/Benchmarks/video-10gb.mp4";\n'
            'export const BENCHMARK_FILE_25GB = "";\n'
        )
        sources = parse_source_constants(text)

        self.assertEqual(len(sources), 2)
        self.assertEqual(sources[0]["label"], "10GB")
        self.assertEqual(sources[0]["path"], "D:/Benchmarks/video-10gb.mp4")
        self.assertEqual(sources[1]["path"], "")

    def test_ignores_non_constant_configuration_lines(self) -> None:
        text = 'export const OTHER_SETTING = "ignored";\n'
        self.assertEqual(parse_source_constants(text), [])


class ReportAggregationTests(unittest.TestCase):
    def test_aggregates_repetitions_by_chunk_size(self) -> None:
        def row(throughput: float, duration: float, peak: int) -> dict:
            return {
                "input_label": "10GB",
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
        summary = aggregate_chunks(grouped[("10GB", "hash")])

        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["throughput_mib_per_second"], 110)
        self.assertEqual(summary[0]["duration_ms"], 950)
        self.assertEqual(summary[0]["peak_rss_bytes"], 250)

    def test_formats_binary_byte_units(self) -> None:
        self.assertEqual(format_bytes(1024 * 1024), "1.00 MiB")


if __name__ == "__main__":
    unittest.main()
