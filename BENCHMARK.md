# Majik Signature Core Performance Report

> Generated: 2026-12-01T14:11:55.374465500+00:00  
> Benchmark runner: 0.1.0  
> Raw machine-readable data: `latest.json`

## Executive summary

- **Configured input files:** 3
- **Measured operation records:** 360
- **Operations requested:** read, hash, sign, verify
- **Chunk sizes tested:** 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB, 64 MiB
- **Repetitions per configuration:** 5
- **Successful records:** 360
- **Failed records:** 0
- **Total bytes processed across all operation records:** 810.44 GiB
- **Ephemeral key setup (outside measured operations):** 0.255 s

This report is generated exclusively from the recorded JSON dataset. Names, formats, sizes, hardware details, charts and comparison sections are derived from the actual run.

## System and hardware profile

- **Profile captured:** 2026-12-01T14:02:51.511888+00:00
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
| Available RAM at capture | 30.88 GiB |
| Used RAM at capture | 33.06 GiB |
| Free RAM at capture | 30.88 GiB |
| Total swap | 23.00 GiB |
| Used swap | 0.00 B |
| Free swap | 23.00 GiB |

Available/used memory is a system snapshot captured before benchmark operations. It is not a per-operation memory trace; per-process RSS and CPU are measured separately for each operation.

### GPU devices

| GPU | Vendor | Driver | Dedicated total | Dedicated free | Dedicated used | Shared memory | Detection source |
|---|---|---|---:|---:|---:|---:|---|
| NVIDIA GeForce RTX 2060 | NVIDIA | 610.88 | 6.00 GiB | 4.13 GiB | 1.68 GiB | n/a | nvidia-smi |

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
| 64 KiB | 0.112 s | 1,380.93 MiB/s | 15.26 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 0.109 s | 1,426.66 MiB/s | 15.39 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 0.109 s | 1,417.48 MiB/s | 16.15 MiB | 0.001 s | PASS | 5 |
| 4 MiB | 0.111 s | 1,391.23 MiB/s | 19.18 MiB | 0.003 s | PASS | 5 |
| 16 MiB | 0.125 s | 1,235.94 MiB/s | 31.20 MiB | 0.015 s | PASS | 5 |
| 64 MiB | 0.148 s | 1,045.47 MiB/s | 79.20 MiB | 0.058 s | PASS | 5 |

**Highest measured throughput:** 256 KiB at 1,426.66 MiB/s (0.109 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — hash throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1598
    bar [1380.929, 1426.658, 1417.476, 1391.232, 1235.936, 1045.469]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — hash peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.262, 15.395, 16.152, 19.176, 31.195, 79.203]
```

### 150 MB — read

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.034 s | 4,528.04 MiB/s | 15.20 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 0.031 s | 4,999.53 MiB/s | 15.45 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 0.032 s | 4,917.37 MiB/s | 16.16 MiB | 0.000 s | PASS | 5 |
| 4 MiB | 0.033 s | 4,633.44 MiB/s | 19.18 MiB | 0.001 s | PASS | 5 |
| 16 MiB | 0.043 s | 3,576.31 MiB/s | 31.20 MiB | 0.006 s | PASS | 5 |
| 64 MiB | 0.046 s | 3,337.09 MiB/s | 79.20 MiB | 0.023 s | PASS | 5 |

**Highest measured throughput:** 256 KiB at 4,999.53 MiB/s (0.031 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — read throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 5600
    bar [4528.040, 4999.531, 4917.373, 4633.439, 3576.311, 3337.091]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — read peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.203, 15.453, 16.156, 19.184, 31.195, 79.199]
```

### 150 MB — sign

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.113 s | 1,366.25 MiB/s | 15.23 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 0.110 s | 1,409.06 MiB/s | 15.40 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 0.111 s | 1,401.02 MiB/s | 16.16 MiB | 0.001 s | PASS | 5 |
| 4 MiB | 0.113 s | 1,374.75 MiB/s | 19.18 MiB | 0.003 s | PASS | 5 |
| 16 MiB | 0.126 s | 1,230.10 MiB/s | 31.20 MiB | 0.015 s | PASS | 5 |
| 64 MiB | 0.150 s | 1,034.47 MiB/s | 79.21 MiB | 0.059 s | PASS | 5 |

**Highest measured throughput:** 256 KiB at 1,409.06 MiB/s (0.110 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — sign throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1579
    bar [1366.254, 1409.057, 1401.024, 1374.747, 1230.102, 1034.469]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — sign peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.234, 15.402, 16.156, 19.176, 31.203, 79.211]
```

### 150 MB — verify

- **File:** COMP_MajikSignature_Reel_1_UniversalFileSigning.mov
- **Actual size:** 154.95 MiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.113 s | 1,369.19 MiB/s | 15.24 MiB | 0.000 s | VERIFIED | 5 |
| 256 KiB | 0.110 s | 1,414.70 MiB/s | 15.43 MiB | 0.000 s | VERIFIED | 5 |
| 1 MiB | 0.109 s | 1,418.39 MiB/s | 16.18 MiB | 0.001 s | VERIFIED | 5 |
| 4 MiB | 0.112 s | 1,383.34 MiB/s | 19.21 MiB | 0.003 s | VERIFIED | 5 |
| 16 MiB | 0.127 s | 1,216.40 MiB/s | 31.23 MiB | 0.015 s | VERIFIED | 5 |
| 64 MiB | 0.149 s | 1,041.25 MiB/s | 79.24 MiB | 0.059 s | VERIFIED | 5 |

**Highest measured throughput:** 1 MiB at 1,418.39 MiB/s (0.109 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "150 MB — verify throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1589
    bar [1369.186, 1414.696, 1418.394, 1383.335, 1216.398, 1041.253]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "150 MB — verify peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.242, 15.426, 16.180, 19.211, 31.234, 79.238]
```

### 2GB File — hash

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.305 s | 1,361.19 MiB/s | 15.44 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 1.271 s | 1,397.36 MiB/s | 15.34 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 1.268 s | 1,400.35 MiB/s | 16.08 MiB | 0.001 s | PASS | 5 |
| 4 MiB | 1.278 s | 1,389.81 MiB/s | 19.08 MiB | 0.003 s | PASS | 5 |
| 16 MiB | 1.375 s | 1,291.79 MiB/s | 31.09 MiB | 0.013 s | PASS | 5 |
| 64 MiB | 1.400 s | 1,268.71 MiB/s | 79.11 MiB | 0.051 s | PASS | 5 |

**Highest measured throughput:** 1 MiB at 1,400.35 MiB/s (1.268 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — hash throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1569
    bar [1361.192, 1397.356, 1400.351, 1389.810, 1291.791, 1268.709]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — hash peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.441, 15.340, 16.082, 19.082, 31.094, 79.113]
```

### 2GB File — read

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 0.380 s | 4,668.31 MiB/s | 15.46 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 0.351 s | 5,053.31 MiB/s | 15.46 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 0.345 s | 5,147.02 MiB/s | 16.21 MiB | 0.000 s | PASS | 5 |
| 4 MiB | 0.356 s | 4,990.72 MiB/s | 19.09 MiB | 0.001 s | PASS | 5 |
| 16 MiB | 0.470 s | 3,779.14 MiB/s | 31.09 MiB | 0.005 s | PASS | 5 |
| 64 MiB | 0.476 s | 3,730.38 MiB/s | 79.12 MiB | 0.018 s | PASS | 5 |

**Highest measured throughput:** 1 MiB at 5,147.02 MiB/s (0.345 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — read throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 5765
    bar [4668.306, 5053.306, 5147.022, 4990.719, 3779.139, 3730.381]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — read peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.465, 15.465, 16.207, 19.090, 31.090, 79.117]
```

### 2GB File — sign

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.305 s | 1,360.94 MiB/s | 15.45 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 1.305 s | 1,360.99 MiB/s | 15.45 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 1.264 s | 1,405.42 MiB/s | 16.08 MiB | 0.001 s | PASS | 5 |
| 4 MiB | 1.276 s | 1,392.03 MiB/s | 19.07 MiB | 0.003 s | PASS | 5 |
| 16 MiB | 1.377 s | 1,289.86 MiB/s | 31.09 MiB | 0.013 s | PASS | 5 |
| 64 MiB | 1.404 s | 1,265.11 MiB/s | 79.11 MiB | 0.051 s | PASS | 5 |

**Highest measured throughput:** 1 MiB at 1,405.42 MiB/s (1.264 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — sign throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1575
    bar [1360.944, 1360.993, 1405.420, 1392.026, 1289.860, 1265.112]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — sign peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.445, 15.449, 16.078, 19.074, 31.094, 79.105]
```

### 2GB File — verify

- **File:** Majikah_MajikSignature_HeroTrailer_v2_4k.mov
- **Actual size:** 1.73 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.300 s | 1,366.58 MiB/s | 15.46 MiB | 0.000 s | VERIFIED | 5 |
| 256 KiB | 1.270 s | 1,398.76 MiB/s | 15.48 MiB | 0.000 s | VERIFIED | 5 |
| 1 MiB | 1.265 s | 1,404.22 MiB/s | 16.09 MiB | 0.001 s | VERIFIED | 5 |
| 4 MiB | 1.278 s | 1,390.34 MiB/s | 19.11 MiB | 0.003 s | VERIFIED | 5 |
| 16 MiB | 1.382 s | 1,285.41 MiB/s | 31.13 MiB | 0.013 s | VERIFIED | 5 |
| 64 MiB | 1.394 s | 1,273.81 MiB/s | 79.15 MiB | 0.050 s | VERIFIED | 5 |

**Highest measured throughput:** 1 MiB at 1,404.22 MiB/s (1.265 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "2GB File — verify throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1573
    bar [1366.577, 1398.756, 1404.221, 1390.341, 1285.410, 1273.811]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "2GB File — verify peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.461, 15.484, 16.094, 19.109, 31.129, 79.148]
```

### 5GB File — hash

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 3.668 s | 1,358.78 MiB/s | 15.95 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 3.452 s | 1,444.18 MiB/s | 15.30 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 3.479 s | 1,432.86 MiB/s | 15.91 MiB | 0.001 s | PASS | 5 |
| 4 MiB | 3.486 s | 1,429.95 MiB/s | 18.85 MiB | 0.003 s | PASS | 5 |
| 16 MiB | 3.793 s | 1,314.13 MiB/s | 30.91 MiB | 0.013 s | PASS | 5 |
| 64 MiB | 3.834 s | 1,300.07 MiB/s | 78.92 MiB | 0.051 s | PASS | 5 |

**Highest measured throughput:** 256 KiB at 1,444.18 MiB/s (3.452 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — hash throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1618
    bar [1358.783, 1444.177, 1432.856, 1429.946, 1314.133, 1300.068]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — hash peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.949, 15.301, 15.910, 18.848, 30.914, 78.918]
```

### 5GB File — read

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 1.029 s | 4,843.66 MiB/s | 15.96 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 0.884 s | 5,636.97 MiB/s | 15.26 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 0.908 s | 5,487.96 MiB/s | 15.91 MiB | 0.000 s | PASS | 5 |
| 4 MiB | 0.915 s | 5,448.52 MiB/s | 18.91 MiB | 0.001 s | PASS | 5 |
| 16 MiB | 1.277 s | 3,903.82 MiB/s | 30.87 MiB | 0.005 s | PASS | 5 |
| 64 MiB | 1.244 s | 4,007.31 MiB/s | 78.93 MiB | 0.017 s | PASS | 5 |

**Highest measured throughput:** 256 KiB at 5,636.97 MiB/s (0.884 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — read throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 6314
    bar [4843.656, 5636.969, 5487.959, 5448.522, 3903.817, 4007.308]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — read peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.957, 15.262, 15.910, 18.910, 30.867, 78.930]
```

### 5GB File — sign

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 3.548 s | 1,404.87 MiB/s | 16.00 MiB | 0.000 s | PASS | 5 |
| 256 KiB | 3.458 s | 1,441.54 MiB/s | 15.30 MiB | 0.000 s | PASS | 5 |
| 1 MiB | 3.474 s | 1,434.95 MiB/s | 15.91 MiB | 0.001 s | PASS | 5 |
| 4 MiB | 3.492 s | 1,427.32 MiB/s | 18.85 MiB | 0.003 s | PASS | 5 |
| 16 MiB | 3.799 s | 1,312.00 MiB/s | 30.92 MiB | 0.013 s | PASS | 5 |
| 64 MiB | 3.816 s | 1,306.32 MiB/s | 78.93 MiB | 0.051 s | PASS | 5 |

**Highest measured throughput:** 256 KiB at 1,441.54 MiB/s (3.458 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — sign throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1615
    bar [1404.869, 1441.538, 1434.954, 1427.319, 1312.004, 1306.317]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — sign peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.996, 15.301, 15.910, 18.848, 30.918, 78.926]
```

### 5GB File — verify

- **File:** COMP_MajikSignature_Trailer.mov
- **Actual size:** 4.87 GiB
- **Format:** mp4 (Content signature)

| Chunk size | Median duration | Median throughput | Peak RSS | P95 chunk latency | Result | Runs |
|---:|---:|---:|---:|---:|---|---:|
| 64 KiB | 3.644 s | 1,367.96 MiB/s | 15.92 MiB | 0.000 s | VERIFIED | 5 |
| 256 KiB | 3.460 s | 1,440.60 MiB/s | 15.31 MiB | 0.000 s | VERIFIED | 5 |
| 1 MiB | 3.467 s | 1,437.74 MiB/s | 15.95 MiB | 0.001 s | VERIFIED | 5 |
| 4 MiB | 3.495 s | 1,426.15 MiB/s | 18.88 MiB | 0.003 s | VERIFIED | 5 |
| 16 MiB | 3.810 s | 1,308.23 MiB/s | 30.95 MiB | 0.013 s | VERIFIED | 5 |
| 64 MiB | 3.831 s | 1,300.98 MiB/s | 78.96 MiB | 0.051 s | VERIFIED | 5 |

**Highest measured throughput:** 256 KiB at 1,440.60 MiB/s (3.460 s median duration).

**Throughput by chunk size**

```mermaid
xychart-beta
    title "5GB File — verify throughput"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB/s" 0 --> 1614
    bar [1367.962, 1440.598, 1437.737, 1426.148, 1308.228, 1300.983]
```

**Peak process resident memory by chunk size**

```mermaid
xychart-beta
    title "5GB File — verify peak RSS"
    x-axis ["64 KiB", "256 KiB", "1 MiB", "4 MiB", "16 MiB", "64 MiB"]
    y-axis "MiB" 0 --> 89
    bar [15.922, 15.312, 15.949, 18.875, 30.949, 78.965]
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
