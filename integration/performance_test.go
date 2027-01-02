//go:build unix

package integration_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DonYum/shushkey/detect"
	"github.com/DonYum/shushkey/internal/testutil"
)

// Run explicitly so normal tests need neither Node nor a built detector.
func TestPerformance(t *testing.T) {
	if os.Getenv("SHUSHKEY_PERF") != "1" {
		t.Skip("run scripts/perf.sh for local measurements")
	}
	for _, p := range testutil.LargePastes() {
		t.Run(p.Name, func(t *testing.T) {
			const count, warmup = 100, 5
			samples := make([]time.Duration, count+1)
			for i := 0; i <= count+warmup; i++ {
				start := time.Now()
				matches := detect.Scan(p.Input)
				elapsed := time.Since(start)
				if len(matches) != p.Want {
					t.Fatal("unexpected Go match count")
				}
				if i == 0 {
					samples[0] = elapsed
				} else if i > warmup {
					samples[i-warmup] = elapsed
				}
			}
			t.Logf("bytes=%d", len(p.Input))
			t.Logf("Go first=%v", samples[0])
			reportLatency(t, "Go", samples[1:], 50*time.Millisecond)

			input, err := json.Marshal(map[string]any{
				"input": p.Input, "want": p.Want, "count": count, "warmup": warmup,
			})
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "node", "../js/detect/scripts/measure-scan.mjs")
			cmd.Stdin = bytes.NewReader(input)
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			var js []time.Duration
			if err = json.Unmarshal(out, &js); err != nil || len(js) != count+1 {
				t.Fatal("invalid Node measurements")
			}
			t.Logf("Node first=%v", js[0])
			reportLatency(t, "Node", js[1:], 50*time.Millisecond)
		})
	}
	for _, workers := range []int{1, 4, 16} {
		t.Run(fmt.Sprintf("resolve/workers=%d", workers), func(t *testing.T) {
			measureResolve(t, workers)
		})
	}
	t.Run("cli", func(t *testing.T) {
		bin := build(t)
		samples := make([]time.Duration, 100)
		for i := range samples {
			cmd := exec.CommandContext(t.Context(), bin, "--help")
			cmd.Env = []string{"LANG=C"}
			start := time.Now()
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			samples[i] = time.Since(start)
		}
		reportLatency(t, "CLI", samples, 0)
	})
}

func reportLatency(t *testing.T, name string, samples []time.Duration, limit time.Duration) {
	t.Helper()
	slices.Sort(samples)
	n := len(samples)
	median := (samples[(n-1)/2] + samples[n/2]) / 2
	extra := ""
	if limit > 0 {
		i, _ := slices.BinarySearch(samples, limit)
		extra = fmt.Sprintf(" >=%s=%d", limit, n-i)
	}
	t.Logf("%s n=%d median=%v p95=%v max=%v%s", name, n, median, samples[(95*n-1)/100], samples[n-1], extra)
}

func measureResolve(t *testing.T, workers int) {
	// Each tier starts with the same single grant and audit history.
	f := newHost(t)
	client := f.agent("worker", "task")
	transport := &http.Transport{MaxIdleConnsPerHost: workers}
	defer transport.CloseIdleConnections()
	client.HTTP = &http.Client{Transport: transport, Timeout: 10 * time.Second}
	const requests = 400
	samples := make([]time.Duration, requests)
	failures := make([]int, workers)
	var next atomic.Int64
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(workers)
	done.Add(workers)
	for w := range workers {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			for {
				i := next.Add(1) - 1
				if i >= requests {
					return
				}
				begin := time.Now()
				result, err := client.Resolve(t.Context(), "T1", "")
				samples[i] = time.Since(begin)
				if err != nil || string(result.Value) != first {
					failures[w]++
				}
				clear(result.Value)
			}
		}()
	}
	ready.Wait()
	begin := time.Now()
	close(start)
	done.Wait()
	elapsed := time.Since(begin)
	failed := 0
	for _, n := range failures {
		failed += n
	}
	reportLatency(t, "Resolve", samples, 0)
	t.Logf("success/s=%.1f errors=%d/%d (%.2f%%)", float64(requests-failed)/elapsed.Seconds(), failed, requests, 100*float64(failed)/requests)
	if failed != 0 {
		t.Fail()
	}
}
