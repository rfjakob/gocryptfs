# Task: benchmark FIPS-compatible content encryption candidates for gocryptfs

## Context

I want a FIPS 140-3 compatible content encryption mode for gocryptfs that works
with Go's validated module (`GODEBUG=fips140=only`). The current mode,
AES-256-GCM with 128-bit IVs via `cipher.NewGCMWithNonceSize(…, 16)`, fails
under `fips140=only`. Under `fips140=on` its Seal is recorded as non-approved,
because IG C.H requires the module to generate GCM IVs itself. `cipher.NewCTR`
and `cipher.NewCBCEncrypter` with an AES block are allowed under `fips140=only`
and recorded as approved, even with a caller-supplied IV.

Before deciding on a format, I want throughput numbers. **Benchmarks only. Do
not change the on-disk format or any production code paths.**

## Candidates (all on 4096-byte plaintext blocks, AES-256)

**A. Baseline: current gocryptfs GCM**
- `NewGCMWithNonceSize(aes, 16)`, random 16-byte IV, AD = be64(blockNo) ‖
  fileID(16).
- Use the Go stdlib implementation, and stupidgcm/OpenSSL too if it's easy
  (`gocryptfs -speed` already covers this; reuse `internal/speed` where it makes
  sense).

**B. AES-256-CTR + HMAC-SHA-256, encrypt-then-MAC**
- K_enc = hkdf.Expand(sha256.New, MK, "gocryptfs ctr-hmac enc v1", 32)
- K_mac = hkdf.Expand(sha256.New, MK, "gocryptfs ctr-hmac mac v1", 32)
- IV = 16 bytes from crypto/rand
- C = AES-CTR(K_enc, IV, P) (Go's `NewCTR` increments the full 128-bit counter)
- T = HMAC-SHA-256(K_mac, be64(blockNo) ‖ fileID ‖ IV ‖ C), truncated to 16
  bytes
- Layout: IV ‖ C ‖ T (32 bytes overhead, same as today)
- Decrypt: recompute the MAC and compare with `hmac.Equal` **before** running
  CTR. Reject on mismatch.
- Reuse the HMAC instance with `Reset()` and preallocate buffers so the hot path
  has zero allocs.

**C. Same as B but HMAC-SHA-512**, tag truncated to 16 bytes. I expect it to be
faster on CPUs without SHA-NI.

**D. Per-block-key GCM**
- K_block = hkdf.Expand(sha256.New, MK, "gocryptfs block v1" ‖ fileID ‖
  be64(blockNo), 32)
- Then `aes.NewCipher(K_block)` and `cipher.NewGCMWithRandomNonce`
- Benchmark two variants: (D1) derive on every operation, (D2) a small LRU cache
  of derived AEADs keyed by (fileID, blockNo), measured on a sequential-write
  pattern.

## What to measure

- Encrypt and decrypt separately: MB/s (plaintext), ns/op, allocs/op. Use
  `testing.B` with `b.SetBytes(4096)`.
- Single core (`-cpu 1`) and all cores.
- Run every candidate under `GODEBUG=fips140=off`, `fips140=on` and
  `fips140=only`. Expect A to fail under `only`; confirm B, C and D run without
  errors or panics there.
- Also build once with `GOFIPS140=v1.0.0` (or the latest frozen module version
  available) and repeat the B/C/D runs, so the numbers reflect the validated
  module and not just the current tree.
- Record the Go version, CPU model and relevant flags from /proc/cpuinfo: aes,
  pclmulqdq, sha_ni, avx2, avx512*. If you can, run on one machine with SHA-NI
  and one without, or tell me which one you had.

## Correctness checks (small tests next to the benchmarks)

- Round trip for B, C, D.
- A flipped bit in IV, C, T, blockNo or fileID makes B/C fail authentication.
- B/C decrypt never runs CTR on unauthenticated data.

## Deliverables

1. The benchmark and test code, kept out of production paths (e.g. under
   `internal/speed` or a new `internal/fipsbench`).
2. A results table: candidate × {enc, dec} × {1 core, all cores} × fips140
   setting.
3. A short summary: the relative cost of B/C versus the A baseline, whether
   SHA-512 beats SHA-256 on this CPU, and how much the D2 cache helps.

## Running

Results are in [RESULTS.md](RESULTS.md).

Run `./run.bash` (environment variables: `OUT`, `COUNT`, `BENCHTIME`,
`MODULES`). With the defaults it takes about 20 minutes. For a rough picture in
about a minute, use `COUNT=1 BENCHTIME=0.2s`.

## Implementation notes

What this package does, and where it differs from the plan above:

- **Layout.** `candidates.go` has the candidates behind a small `Candidate`
  interface. `candidates_test.go` has the correctness tests and `bench_test.go`
  the benchmarks. `run.bash` builds the test binaries first, then runs them with
  `GODEBUG=fips140=…`, so the setting applies to the benchmark and not to the
  `go` command. It runs the current tree and a `GOFIPS140=v1.0.0` build
  (v1.0.0-c2097c7c is the certified module shipped with Go 1.27).
- **Benchmarks** use `b.RunParallel` with one candidate instance, fileID and
  output buffer per goroutine, all set up before the timer starts. `-cpu 1`
  therefore measures one core and `-cpu N` measures the combined throughput of N
  cores. The reported MB/s is plaintext throughput.
- **IV generation counts toward the cost.** Every encryption, including the A
  baseline, draws a fresh IV from `crypto/rand`. (`internal/speed` reuses a
  fixed IV, so its numbers are a bit higher.)
- **A** is benchmarked with Go's stdlib GCM and with stupidgcm (OpenSSL). Under
  `fips140=only`, `NewGCMWithNonceSize(…, 16)` fails with "use of GCM with
  arbitrary IVs is not allowed in FIPS 140-only mode", so the A-GoGCM benchmark
  is skipped in that mode. stupidgcm does not use the Go module, so it keeps
  running in every mode and its numbers are for information only.
- **B/C: one allocation per block.** The HMAC instance is reused with `Reset()`
  and all buffers are preallocated, but `cipher.NewCTR` allocates a new stream
  (about 512 B) for every IV. The public `crypto/cipher` API has no way to reuse
  a stream with a new IV. A hand-written CTR on top of `cipher.Block` would
  avoid the allocation, but it would be outside the module and no longer an
  approved service. So B/C come out at 1 alloc/op, not 0.
- **B/C keys.** The KDF is HKDF-SHA-256 for both B and C; only the MAC hash
  differs.
- **D has no AD.** The per-block key already binds fileID and blockNo, so
  `Seal`/`Open` get `nil` associated data. `NewGCMWithRandomNonce` puts a
  12-byte nonce in front of the ciphertext, so the overhead is 28 bytes, not 32.
- **D2 cache:** a linear-scan LRU of 16 entries keyed by (fileID, blockNo). A
  hit costs no allocations; a miss costs 13. With a plain sequential write,
  every block is touched exactly once, so the cache never hits. The benchmarks
  therefore run D2 with three access patterns:
  - `seq`: each block once.
  - `rmw4`: each block four times in a row, like 1 KiB sequential writes that
    each do a read-modify-write of one block.
  - `hot`: the same block over and over, as an upper bound.
- **Correctness tests** (they pass under fips140=off, on and only, and with the
  v1.0.0 module):
  - Round trip for several lengths.
  - Bit flips in IV, C, T, every bit of blockNo and of fileID, and truncation.
    All of these must fail with `ErrAuth`.
  - For B/C, a hook on `cipher.NewCTR` confirms that CTR never runs and `dst` is
    left untouched when authentication fails, and that a valid block runs CTR
    exactly once.
  - A known-answer check of the CTR keystream.
  - LRU behaviour.
  - `TestFIPSStatus`, which reports which candidates work in the current mode
    and fails if B/C/D break under `only`.
