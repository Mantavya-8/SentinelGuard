# Performance report

Measured on Windows 11 build 26300, Python 3.14.6 and an Intel Core i5-1135G7 on 28 November 2026. Each trial used a fresh temporary SQLite database, 200 synthetic hostnames and a mix of Windows successful login and log-clear records. No external service was used.

| Accepted | End-to-end ingest | Time in detection and correlation | Throughput | Dashboard aggregates | Event search | Database after close | Peak traced Python allocation |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 6.92 s | 1.52 s | 1,445 events/s | 5.88 ms | 0.95 ms | 8,040,448 bytes | 649,099 bytes |
| 100,000 | 76.90 s | 13.42 s | 1,300 events/s | 39.61 ms | 4.05 ms | 78,450,688 bytes | 26,763 bytes |

The database queries were timed directly. These timings exclude HTML rendering and network latency. Memory measures incremental allocations traced by Python, excluding process RSS and SQLite native allocations. The 100,000-record trial ran after the smaller trial and reused rule and regex caches. Real peak memory and throughput vary with payload size, threshold density, concurrent users, disk and other host load.

Reproduce with `python -m scripts.benchmark`.
