# Local performance measurements

On Unix, use Go 1.24 or newer and Node.js 22 with npm. From the repository root run

```sh
npm --prefix js/detect ci
./scripts/perf.sh
```

The script rebuilds the ESM detector and runs the four workloads in sequence.
Use an idle machine and repeat on the same hardware and filesystem when comparing revisions.
Keep race instrumentation off for timing. Run `go test -race ./...` separately.
The measurements use synthetic data and require no external host or credentials.

## Reading the output

- **Paste detection.** Go and Node scan the same six UTF-8 inputs of roughly 100 KB.
  Each case reports its first scan separately, skips five more scans, then measures
  100 synchronous calls. Go reuses one process across cases. Each Node case starts
  a fresh process and imports the built ESM module before timing. This excludes
  process startup, module import, input transfer and rendering. Every call checks
  the match count outside the timer. The strict target is under 50 ms, so the
  reported count includes measurements equal to 50 ms. Compare first scans
  separately against the same target. Node timings do not cover a browser UI.
- **Host API.** Tiers of 1, 4 and 16 workers each share a fixed budget of
  400 requests. Each worker starts another request when the previous one returns.
  Each tier has a fresh loopback HTTP server, one reusable grant and a temporary
  encrypted local store. Timings include client and server work, verification,
  decryption, audit persistence and lock contention in a single scope. Setup,
  grant creation and token signing are excluded. The local store rewrites a growing
  snapshot on each success. Keep request counts fixed when comparing tiers.
  Throughput counts validated successes per wall second. Latencies cover all
  attempts, including any errors or wrong values, which also fail the test.
  This measures a shared local scope, with no external database or network hop.
- **CLI startup.** Each of 100 fresh processes runs the already built
  `shushkey --help` binary. Elapsed time includes process launch, help generation
  with output discarded and exit. The OS page cache stays enabled.
- **Streaming redaction.** Each operation feeds 10 MiB of deterministic bytes
  with one synthetic match per 64 KiB through a fresh writer to a discard sink.
  The matcher holds three values and is built outside timing. Compare the three
  runs for each write size (1, 4, 32 and 64 KiB). Go reports decimal MB/s,
  allocated bytes and allocation count per full stream. Allocated bytes measure
  cumulative allocation. Peak resident memory is outside this measurement.

Latency summaries use the midpoint median, nearest-rank P95 and maximum.
The script reports timing misses without failing on host-dependent timings.
The separate unit tests retain their existing limits.

To repeat one workload after building the detector, use e.g.

```sh
SHUSHKEY_PERF=1 go test -count=1 -v -run '^TestPerformance$/^resolve$' ./integration
go test -run '^$' -bench '^BenchmarkStream10MB$' -benchmem -count=3 ./redact
```
