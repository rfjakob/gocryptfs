#!/bin/bash
#
# Run the fipsbench matrix: {current tree, GOFIPS140=v1.0.0} x
# fips140={off,on,only} x cpu={1,all}, raw output into $OUT.
# Compare runs with e.g. benchstat $OUT/bench-latest-off.txt $OUT/bench-latest-only.txt
#
# The test binaries are built first and run directly, so that GODEBUG only
# affects the benchmark and not the go command.

set -eu
cd "$(dirname "$0")"

OUT=${OUT:-$(mktemp -d)}
COUNT=${COUNT:-5}
BENCHTIME=${BENCHTIME:-1s}
ALL=$(nproc)
MODULES=${MODULES:-"latest v1.0.0"}

mkdir -p "$OUT"
echo "Writing results to $OUT"

{
	go version
	grep -m1 'model name' /proc/cpuinfo
	echo -n "flags:"
	for f in aes pclmulqdq sha_ni avx avx2 vaes vpclmulqdq $(grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep '^avx512' | sort -u); do
		grep -m1 '^flags' /proc/cpuinfo | grep -qw "$f" && echo -n " $f"
	done
	echo
	echo "nproc: $ALL"
} | tee "$OUT/env.txt"

for mod in $MODULES; do
	bin="$OUT/fipsbench-$mod.test"
	if [[ $mod == latest ]]; then
		go test -c -o "$bin" .
	else
		GOFIPS140=$mod go test -c -o "$bin" .
	fi
	for mode in off on only; do
		echo "== module=$mod fips140=$mode"
		GODEBUG=fips140=$mode "$bin" -test.run 'TestFIPSStatus' -test.v | grep -v '^=== RUN' > "$OUT/status-$mod-$mode.txt"
		GODEBUG=fips140=$mode "$bin" -test.run '^$' -test.bench . \
			-test.benchtime "$BENCHTIME" -test.count "$COUNT" -test.cpu "1,$ALL" \
			| tee "$OUT/bench-$mod-$mode.txt"
	done
done
