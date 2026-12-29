- Compare two Linux analysis benchmarks locally to flag changes in latency,
  memory use and analysis results. The optional check needs Python 3 and new
  reports from the same workload and measurement setup.
- Measure worker memory on Linux kernels without per-thread `children` files.
  The fallback uses parent IDs from `/proc`. Choose latency mode to keep
  memory collection outside pending requests.
- Linux analysis benchmarks reject comparisons between builds with desktop
  profiling enabled and builds with only capture and performance enabled.
