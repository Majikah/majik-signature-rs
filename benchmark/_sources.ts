/**
 * Local input files for the Majik Signature core performance lab.
 *
 * Replace the empty strings with absolute paths to real files on your machine.
 * Forward slashes work on Windows too, e.g. "D:/Benchmark Files/video-10gb.mp4".
 *
 * The Python runner reads the named string constants below directly. Keep each
 * value as a plain double-quoted string so it remains easy to parse without a
 * TypeScript runtime. The exported array is also convenient for future TS tools.
 */
export const BENCHMARK_FILE_100MB = "";
export const BENCHMARK_FILE_500MB = "";
export const BENCHMARK_FILE_1GB = "";
export const BENCHMARK_FILE_5GB = "";
export const BENCHMARK_FILE_10GB = "";
export const BENCHMARK_FILE_25GB = "";
export const BENCHMARK_FILE_50GB = "";

export const BENCHMARK_SOURCES = [
  { label: "100 MB", path: BENCHMARK_FILE_100MB },
  { label: "500 MB", path: BENCHMARK_FILE_500MB },
  { label: "1 GB", path: BENCHMARK_FILE_1GB },
  { label: "5 GB", path: BENCHMARK_FILE_5GB },
  { label: "10 GB", path: BENCHMARK_FILE_10GB },
  { label: "25 GB", path: BENCHMARK_FILE_25GB },
  { label: "50 GB", path: BENCHMARK_FILE_50GB },
] as const;
