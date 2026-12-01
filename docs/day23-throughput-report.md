# Day 23: DLP Raw Processing Throughput Report

## 1. Objective

Measure the raw processing throughput of the DLP engine across six payload sizes, ranging from 100 to 50,000 words.

The benchmark measures how many megabytes of text the engine can process per second using `DLPEngine.redact()`.

## 2. Methodology

- Generated synthetic business text at six payload sizes.
- Inserted PII references approximately once per 200 words.
- Used a deterministic random seed for reproducibility.
- Loaded the DLP engine once and performed a warm-up request before measurement.
- Measured processing time using Python's `time.perf_counter()`.
- Calculated throughput using UTF-8 text size divided by elapsed processing time.

**Formula:**

Throughput (MB/s) = Text size (MB) / Processing time (seconds)

## 3. Actual Benchmark Results

| Words | Size (MB) | Time (seconds) | Throughput (MB/s) | Entities detected |
|---:|---:|---:|---:|---:|
| 100 | 0.000733 | 0.058425 | 0.012552 | 1 |
| 1,000 | 0.007323 | 0.185811 | 0.039412 | 5 |
| 5,000 | 0.037397 | 0.916538 | 0.040803 | 25 |
| 10,000 | 0.074419 | 1.862081 | 0.039966 | 50 |
| 25,000 | 0.185235 | 4.239738 | 0.043690 | 113 |
| 50,000 | 0.370676 | 8.837948 | 0.041941 | 185 |

## 4. Scaling Analysis

The measured throughput ratio was:

- Smallest tier: 0.012552 MB/s
- Largest tier: 0.041941 MB/s
- Throughput ratio: 3.341
- Scaling acceptable: True

The 100-word payload has relatively high fixed processing overhead.

From 1,000 to 50,000 words, throughput remains approximately between 0.039 and 0.044 MB/s.

This indicates relatively stable throughput across the larger tested payloads, with no evidence of significant throughput degradation in that range.

The benchmark does not prove perfectly linear scaling, but its results are encouraging.

## 5. Capacity Planning

At the measured 50,000-word throughput of approximately 0.041941 MB/s:

- A 50,000-word payload of approximately 0.371 MB took 8.84 seconds.
- A 250,000-word payload could take approximately 44 seconds if throughput remains similar.

The second figure is an extrapolation, not a measured result. Actual processing time may vary with text content, PII density, and system resources.

This is an important consideration for large document processing compared with ordinary chat prompts.

## 6. Relationship to Day 8

Day 8 introduced a pre-filter to reduce processing overhead for clean text.

This benchmark measures payload processing with injected PII, exercising the detection and redaction path rather than measuring only clean-text performance.

The benchmark does not directly compare the clean-text fast path against the full detection path.

## 7. Conclusion

The DLP engine successfully processed all six benchmark payload sizes.

Throughput remained relatively stable between 1,000 and 50,000 words. The smallest payload showed higher fixed overhead.

These results provide a useful baseline for future performance comparisons and capacity planning.

**Benchmark artifact:** `logs/throughput_report.json`
