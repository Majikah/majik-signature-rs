# Majik Signature Core Performance Report

> Generated: 2026-11-30T20:43:29.427382800+00:00  
> Benchmark runner: 0.1.0  
> Raw machine-readable data: `latest.json`

## Executive summary

- **Configured input files:** 3
- **Measured operation records:** 72
- **Operations requested:** read, hash, sign, verify
- **Chunk sizes tested:** 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB, 64 MiB
- **Repetitions per configuration:** 1
- **Successful records:** 72
- **Failed records:** 0
- **Total bytes processed across all operation records:** 162.09 GiB
- **Ephemeral key setup (outside measured operations):** 0.335 s

This report is generated exclusively from the recorded JSON dataset. Names, formats, sizes, hardware details, charts and comparison sections are derived from the actual run.

## System and hardware profile

- **Profile captured:** 2026-11-30T20:40:50.650614100+00:00
- **Host:** DESKTOP-ZELIJAH
- **Operating system:** Windows
- **OS version:** 11 (26300)
- **Kernel:** 26300
- **Architecture:** x86_64
- **Rust compiler:** rustc 1.99.0 (b940084d7 2026-09-28)

### CPU

| Attribute | Recorded value |
|---|---|
| Model / brand | AMD Ryzen 7 3700X 8-Core Processor |
| Vendor ID | AuthenticAMD |
| Physical cores | 8 |
| Logical threads | 16 |
| Reported frequency | 3593 MHz |

### RAM and swap

| Metric | Amount |
|---|---:|
| Installed RAM | 63.94 GiB |
| Available RAM at capture | 14.70 GiB |
| Used RAM at capture | 49.24 GiB |
| Free RAM at capture | 14.70 GiB |
| Total swap | 24.00 GiB |
| Used swap | 15.84 GiB |
| Free swap | 8.16 GiB |

Available/used memory is a system snapshot captured before benchmark operations. It is not a per-operation memory trace; per-process RSS and CPU are measured separately for each operation.

### GPU devices

| GPU | Vendor | Driver | Dedicated total | Dedicated free | Dedicated used | Shared memory | Detection source |
|---|---|---|---:|---:|---:|---:|---|
| NVIDIA GeForce RTX 2060 | NVIDIA | 610.88 | 6.00 GiB | 3.99 GiB | 1.83 GiB | n/a | nvidia-smi |

GPU data is best-effort platform metadata. Some systems expose only a GPU name/vendor; VRAM and driver fields may be unavailable. A missing GPU entry does not prove the machine has no GPU.

## Actual input files

| Configured name | Actual file | Detected format | Detection method | Actual size |
|---|---|---|---|---:|
| 5GB File | COMP_MajikSignature_Trailer.mov | mp4 | Content signature | 4.87 GiB |
| 2GB File | Majikah_MajikSignature_HeroTrailer_v2_4k.mov | mp4 | Content signature | 1.73 GiB |
| 150 MB | COMP_MajikSignature_Reel_1_UniversalFileSigning.mov | mp4 | Content signature | 154.95 MiB |

### Source paths

- **5GB File:** `\\?\D:\[DUMP]\COMP_MajikSignature_Trailer.mov`
- **2GB File:** `\\?\C:\PROJECT FILES\Majikah\Marketing and Promo\Majik Signature\Hero Trailer\Majikah_MajikSignature_HeroTrailer_v2_4k.mov`
- **150 MB:** `\\?\C:\PROJECT FILES\Majikah\Marketing and Promo\Majik Signature\Reels\1_TrailerCuts\COMP_MajikSignature_Reel_1_UniversalFileSigning.mov`

The configured name is a display label only. The actual file name, byte size and effective format are determined and recorded by the runner. An explicitly configured format takes precedence; otherwise the runner probes the file header and then falls back to the extension.

## Throughput and resource comparison

Throughput is calculated from actual bytes processed divided by operation wall-clock duration. The read stage is a sequential file-read baseline; hash includes file reading and incremental SHA-256; sign and verify each include reader hashing plus the corresponding hybrid cryptographic operation.

### 150 MB — hash

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.126 s | 1,226.51 MiB/s | 15.69 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 0.121 s | 1,275.75 MiB/s | 15.88 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 0.124 s | 1,251.78 MiB/s | 16.63 MiB | 0.001 s | PASS | 1 |
| 4 MiB | 0.129 s | 1,202.50 MiB/s | 19.12 MiB | 0.004 s | PASS | 1 |
| 16 MiB | 0.142 s | 1,089.64 MiB/s | 17.27 MiB | 0.017 s | PASS | 1 |
| 64 MiB | 0.175 s | 886.92 MiB/s | 17.63 MiB | 0.069 s | PASS | 1 |

**Highest measured throughput:** 256 KiB at 1,275.75 MiB/s (0.121 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — hash throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1429
    bar [1226.509, 1275.750, 1251.776, 1202.499, 1089.640, 886.924]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — hash peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 22
    bar [15.691, 15.875, 16.629, 19.121, 17.270, 17.629]
```

### 150 MB — read

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.236 s | 657.05 MiB/s | 15.70 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 0.036 s | 4,290.89 MiB/s | 15.90 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 0.040 s | 3,853.80 MiB/s | 16.63 MiB | 0.000 s | PASS | 1 |
| 4 MiB | 0.047 s | 3,299.98 MiB/s | 18.16 MiB | 0.002 s | PASS | 1 |
| 16 MiB | 0.055 s | 2,823.73 MiB/s | 17.76 MiB | 0.007 s | PASS | 1 |
| 64 MiB | 0.058 s | 2,666.10 MiB/s | 18.61 MiB | 0.027 s | PASS | 1 |

**Highest measured throughput:** 256 KiB at 4,290.89 MiB/s (0.036 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — read throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 4806
    bar [657.046, 4290.894, 3853.799, 3299.984, 2823.731, 2666.095]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — read peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 21
    bar [15.699, 15.898, 16.629, 18.156, 17.762, 18.613]
```

### 150 MB — sign

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.128 s | 1,207.76 MiB/s | 15.68 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 0.122 s | 1,270.32 MiB/s | 15.88 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 0.121 s | 1,280.72 MiB/s | 16.63 MiB | 0.001 s | PASS | 1 |
| 4 MiB | 0.132 s | 1,170.48 MiB/s | 17.41 MiB | 0.004 s | PASS | 1 |
| 16 MiB | 0.142 s | 1,093.53 MiB/s | 16.62 MiB | 0.017 s | PASS | 1 |
| 64 MiB | 0.189 s | 819.43 MiB/s | 16.99 MiB | 0.073 s | PASS | 1 |

**Highest measured throughput:** 1 MiB at 1,280.72 MiB/s (0.121 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — sign throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1435
    bar [1207.755, 1270.321, 1280.722, 1170.476, 1093.532, 819.431]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — sign peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 20
    bar [15.684, 15.875, 16.629, 17.406, 16.621, 16.992]
```

### 150 MB — verify

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.129 s | 1,202.91 MiB/s | 15.69 MiB | 0.000 s | VERIFIED | 1 |
| 256 KiB | 0.121 s | 1,280.52 MiB/s | 15.88 MiB | 0.000 s | VERIFIED | 1 |
| 1 MiB | 0.121 s | 1,280.71 MiB/s | 16.63 MiB | 0.001 s | VERIFIED | 1 |
| 4 MiB | 0.130 s | 1,196.17 MiB/s | 17.50 MiB | 0.004 s | VERIFIED | 1 |
| 16 MiB | 0.144 s | 1,077.60 MiB/s | 16.91 MiB | 0.017 s | VERIFIED | 1 |
| 64 MiB | 0.181 s | 858.14 MiB/s | 17.15 MiB | 0.073 s | VERIFIED | 1 |

**Highest measured throughput:** 1 MiB at 1,280.71 MiB/s (0.121 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — verify throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1435
    bar [1202.908, 1280.519, 1280.711, 1196.168, 1077.600, 858.139]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — verify peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 20
    bar [15.688, 15.883, 16.633, 17.504, 16.914, 17.152]
```

### 2GB File — hash

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.494 s | 1,188.93 MiB/s | 15.87 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 1.488 s | 1,194.02 MiB/s | 15.86 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 1.454 s | 1,221.47 MiB/s | 16.60 MiB | 0.001 s | PASS | 1 |
| 4 MiB | 1.615 s | 1,099.59 MiB/s | 19.57 MiB | 0.004 s | PASS | 1 |
| 16 MiB | 1.618 s | 1,097.56 MiB/s | 31.57 MiB | 0.016 s | PASS | 1 |
| 64 MiB | 1.601 s | 1,109.42 MiB/s | 79.60 MiB | 0.060 s | PASS | 1 |

**Highest measured throughput:** 1 MiB at 1,221.47 MiB/s (1.454 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — hash throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1369
    bar [1188.933, 1194.025, 1221.472, 1099.585, 1097.556, 1109.422]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — hash peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 90
    bar [15.871, 15.859, 16.602, 19.574, 31.574, 79.602]
```

### 2GB File — read

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 22.154 s | 80.17 MiB/s | 15.79 MiB | 0.001 s | PASS | 1 |
| 256 KiB | 0.496 s | 3,584.36 MiB/s | 15.84 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 0.494 s | 3,599.09 MiB/s | 16.59 MiB | 0.000 s | PASS | 1 |
| 4 MiB | 0.540 s | 3,286.97 MiB/s | 19.57 MiB | 0.002 s | PASS | 1 |
| 16 MiB | 0.638 s | 2,782.80 MiB/s | 31.57 MiB | 0.007 s | PASS | 1 |
| 64 MiB | 0.612 s | 2,902.90 MiB/s | 79.60 MiB | 0.024 s | PASS | 1 |

**Highest measured throughput:** 1 MiB at 3,599.09 MiB/s (0.494 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — read throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 4031
    bar [80.175, 3584.364, 3599.092, 3286.969, 2782.799, 2902.901]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — read peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 90
    bar [15.785, 15.840, 16.590, 19.574, 31.574, 79.602]
```

### 2GB File — sign

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.502 s | 1,182.74 MiB/s | 15.88 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 1.461 s | 1,215.43 MiB/s | 15.85 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 1.466 s | 1,211.91 MiB/s | 16.57 MiB | 0.001 s | PASS | 1 |
| 4 MiB | 1.579 s | 1,125.25 MiB/s | 19.57 MiB | 0.004 s | PASS | 1 |
| 16 MiB | 1.610 s | 1,103.51 MiB/s | 31.57 MiB | 0.015 s | PASS | 1 |
| 64 MiB | 1.598 s | 1,111.35 MiB/s | 79.60 MiB | 0.059 s | PASS | 1 |

**Highest measured throughput:** 256 KiB at 1,215.43 MiB/s (1.461 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — sign throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1362
    bar [1182.739, 1215.433, 1211.913, 1125.247, 1103.511, 1111.355]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — sign peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 90
    bar [15.883, 15.852, 16.574, 19.574, 31.574, 79.602]
```

### 2GB File — verify

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.507 s | 1,178.82 MiB/s | 15.90 MiB | 0.000 s | VERIFIED | 1 |
| 256 KiB | 1.493 s | 1,189.48 MiB/s | 15.87 MiB | 0.000 s | VERIFIED | 1 |
| 1 MiB | 1.455 s | 1,220.93 MiB/s | 16.58 MiB | 0.001 s | VERIFIED | 1 |
| 4 MiB | 1.581 s | 1,123.65 MiB/s | 19.58 MiB | 0.004 s | VERIFIED | 1 |
| 16 MiB | 1.610 s | 1,103.46 MiB/s | 31.61 MiB | 0.016 s | VERIFIED | 1 |
| 64 MiB | 1.595 s | 1,113.40 MiB/s | 79.64 MiB | 0.061 s | VERIFIED | 1 |

**Highest measured throughput:** 1 MiB at 1,220.93 MiB/s (1.455 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — verify throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1368
    bar [1178.815, 1189.480, 1220.933, 1123.645, 1103.456, 1113.397]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — verify peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 90
    bar [15.898, 15.867, 16.578, 19.578, 31.605, 79.641]
```

### 5GB File — hash

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 4.206 s | 1,184.99 MiB/s | 15.59 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 4.079 s | 1,221.90 MiB/s | 15.75 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 4.033 s | 1,236.03 MiB/s | 16.34 MiB | 0.001 s | PASS | 1 |
| 4 MiB | 4.217 s | 1,182.04 MiB/s | 19.30 MiB | 0.004 s | PASS | 1 |
| 16 MiB | 3.936 s | 1,266.51 MiB/s | 31.38 MiB | 0.013 s | PASS | 1 |
| 64 MiB | 4.207 s | 1,184.80 MiB/s | 79.38 MiB | 0.058 s | PASS | 1 |

**Highest measured throughput:** 16 MiB at 1,266.51 MiB/s (3.936 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — hash throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1419
    bar [1184.994, 1221.905, 1236.034, 1182.043, 1266.508, 1184.797]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — hash peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.590, 15.746, 16.344, 19.301, 31.383, 79.383]
```

### 5GB File — read

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 14.693 s | 339.25 MiB/s | 15.62 MiB | 0.001 s | PASS | 1 |
| 256 KiB | 1.265 s | 3,939.48 MiB/s | 15.75 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 1.286 s | 3,877.40 MiB/s | 16.34 MiB | 0.000 s | PASS | 1 |
| 4 MiB | 1.475 s | 3,379.56 MiB/s | 19.30 MiB | 0.002 s | PASS | 1 |
| 16 MiB | 1.372 s | 3,631.81 MiB/s | 31.34 MiB | 0.005 s | PASS | 1 |
| 64 MiB | 1.404 s | 3,550.93 MiB/s | 79.38 MiB | 0.020 s | PASS | 1 |

**Highest measured throughput:** 256 KiB at 3,939.48 MiB/s (1.265 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — read throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 4413
    bar [339.250, 3939.482, 3877.396, 3379.555, 3631.805, 3550.927]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — read peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.617, 15.746, 16.340, 19.301, 31.340, 79.383]
```

### 5GB File — sign

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 4.241 s | 1,175.44 MiB/s | 15.63 MiB | 0.000 s | PASS | 1 |
| 256 KiB | 4.090 s | 1,218.83 MiB/s | 15.75 MiB | 0.000 s | PASS | 1 |
| 1 MiB | 4.030 s | 1,236.84 MiB/s | 16.34 MiB | 0.001 s | PASS | 1 |
| 4 MiB | 4.349 s | 1,146.24 MiB/s | 19.28 MiB | 0.004 s | PASS | 1 |
| 16 MiB | 3.945 s | 1,263.48 MiB/s | 31.39 MiB | 0.013 s | PASS | 1 |
| 64 MiB | 4.115 s | 1,211.38 MiB/s | 79.38 MiB | 0.055 s | PASS | 1 |

**Highest measured throughput:** 16 MiB at 1,263.48 MiB/s (3.945 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — sign throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1416
    bar [1175.439, 1218.829, 1236.840, 1146.237, 1263.481, 1211.375]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — sign peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.629, 15.746, 16.344, 19.281, 31.387, 79.383]
```

### 5GB File — verify

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 4.164 s | 1,197.17 MiB/s | 15.84 MiB | 0.000 s | VERIFIED | 1 |
| 256 KiB | 4.048 s | 1,231.23 MiB/s | 15.77 MiB | 0.000 s | VERIFIED | 1 |
| 1 MiB | 4.077 s | 1,222.48 MiB/s | 16.38 MiB | 0.001 s | VERIFIED | 1 |
| 4 MiB | 3.935 s | 1,266.71 MiB/s | 19.31 MiB | 0.004 s | VERIFIED | 1 |
| 16 MiB | 3.946 s | 1,263.11 MiB/s | 31.39 MiB | 0.013 s | VERIFIED | 1 |
| 64 MiB | 4.190 s | 1,189.71 MiB/s | 79.39 MiB | 0.056 s | VERIFIED | 1 |

**Highest measured throughput:** 4 MiB at 1,266.71 MiB/s (3.935 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — verify throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1419
    bar [1197.174, 1231.229, 1222.476, 1266.714, 1263.107, 1189.708]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — verify peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.836, 15.766, 16.375, 19.312, 31.387, 79.387]
```

## Metric definitions and interpretation

| Metric | Definition |
|---|---|
| Duration | Wall-clock time around the measured operation; resource-sampler startup is excluded. |
| Throughput | Actual bytes processed divided by operation duration. Reported in MiB/s and preserved as bytes/s in JSON. |
| P50/P95 chunk latency | Percentiles of callback-to-callback elapsed intervals for reader hashing/signing/verification; for raw reads, elapsed time of individual read calls. |
| Peak RSS | Highest process resident-set measurement sampled during the operation. |
| Average RSS | Mean of the initial process measurement and subsequent sampled resident-set values. |
| Process CPU | Process CPU percentage reported by the operating-system metrics library; samples are taken every 200 ms. |

## Measurement boundaries and caveats

- The hardware/system profile is captured once at the start of each benchmark run. GPU discovery uses available vendor/OS utilities and unavailable values remain null or are documented in gpu_detection_notes.
- The ephemeral benchmark key is generated once before measured operations. Key generation and derivation are reported separately and excluded from per-operation timings.
- The read operation measures sequential File::read calls. Hash measures file reading plus incremental SHA-256. Sign and verify each include reader hashing plus the corresponding hybrid cryptographic operation.
- Progress-callback latency for hash, sign, and verify is callback-to-callback elapsed time; it is not an isolated measurement of storage latency or SHA-256 CPU time.
- The operating system controls filesystem caching. The runner does not flush caches or claim cold-cache measurements; operation order is read, hash, sign, verify.
- File format metadata is resolved before timing: explicit format override, then recognized file-content signature, then file extension, then unknown.
- This core runner does not measure format-aware embedded-container rewriting, output-file writes, Tauri IPC, WebView work, antivirus scanning, or desktop application overhead.
- Resource metrics are process-level samples taken every 200 ms. Very short operations may have few samples; the initial resident-set measurement is retained as the baseline.
- Format detection is a metadata probe performed before timed benchmark operations. It reads up to 64 KiB from the beginning of each file and does not alter the source.
- System-profile CPU, RAM and GPU details are captured once before the run; process RSS/CPU metrics are sampled separately during each measured operation.
- Filesystem cache state is OS-managed and is not forcibly cleared. The operation order can make later passes warmer than earlier passes.
- The core reader benchmark measures raw-content APIs. It does not establish performance for format-specific embedded-container rewriting, archive processing, file output writing, desktop file staging, Tauri IPC, WebView work, or Magika/YARA scanning.
- A sign or verify duration is not a pure cryptographic-only duration because it includes a full reader hashing pass. The independent hash run is a comparison baseline, not a precise subtractive decomposition.
- Memory sampling is interval-based. Very short operations may complete between samples, so sample count and sampling interval should be considered when interpreting peak values.

## Reproducibility

- Benchmark schema version: 2
- Git commit (when supplied by the execution environment): not recorded
- API scope: MajikSignature raw reader-based core APIs
- Resource sampling interval: 200 ms

Re-run the same input files, chunk sizes, repetition count, and machine/storage configuration when comparing code revisions. Keep the generated JSON alongside the Markdown report for full per-run analysis.
