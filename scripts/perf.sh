#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

go version
node --version
npm --prefix js/detect run build
SHUSHKEY_PERF=1 go test -count=1 -v -run '^TestPerformance$' ./integration
go test -run '^$' -bench '^BenchmarkStream10MB$' -benchmem -count=3 ./redact
