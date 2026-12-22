# fipsbench results

Measured 2026-12-22 with `run.bash` (`COUNT=5 BENCHTIME=1s`). Raw output,
including `TestFIPSStatus` for every mode, is in `results/`.

## Machine

- Go 1.27.3 linux/amd64. The `v1.0.0` module is v1.0.0-c2097c7c (certified),
  built with `GOFIPS140=v1.0.0`. "latest" is the module in the Go 1.27.3 tree.
- Intel Core i5-3470 (Ivy Bridge), 4 cores, no SMT.
- CPU flags: aes, pclmulqdq, avx. **No sha_ni, no avx2, no avx512.**
- Only this one machine was available, so there is no comparison with a
  SHA-NI CPU.

## Summary

- **fips140=only:** A (Go GCM with 128-bit IV) fails as expected:
  `crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only
  mode`. B, C, D1 and D2 run without errors or panics in every mode, with both
  modules. All correctness tests pass in every mode.
- **B and C are 5–7× slower than A.** At 1 core with the latest module, A
  encrypts at 1,084 MB/s. B (HMAC-SHA-256) reaches 0.14× of that (155 MB/s) and
  C (HMAC-SHA-512) 0.20× (224 MB/s). With the v1.0.0 module, B reaches 0.17×
  and C 0.25×. Encrypt and decrypt cost the same. The time goes almost entirely
  into the hash: for a 4 KiB block, HMAC-SHA-256 takes about 25 µs and AES-CTR
  about 1.7 µs.
- **SHA-512 beats SHA-256 on this CPU** by 1.45× (latest module) to 1.5×
  (v1.0.0). This is expected without SHA-NI. On a SHA-NI CPU, SHA-256 would
  probably win, but that was not measured.
- **D1 (per-block key derivation) runs at about 0.5× of A at 1 core.** Each
  block costs one HKDF, one AES key schedule and one GCM setup: about 3.2 µs and
  13 allocations (2 KiB). At 4 cores under fips140=only, encryption drops to
  0.34× of A. Allocation pressure is one possible cause; this was not
  investigated.
- **The D2 cache only helps when a block is touched more than once.** With
  plain sequential access (`seq`), every block is new, so D2 performs like D1
  or slightly worse. With four touches per block (`rmw4`, e.g. 1 KiB writes) it
  reaches 0.72–0.83× of A. With one block over and over (`hot`) it reaches A's
  speed (1.0× with fips140=off, about 0.9× for encryption with on or only).
  So the cache gains nothing on large sequential I/O. On small or repeated I/O
  it is 1.5× (`rmw4`) to 1.9× (`hot`) faster than D1.
- **fips140=on/only costs about 10% on encryption and almost nothing on
  decryption.** That is consistent with drawing the random IV from the FIPS
  DRBG: `crypto/rand.Read` of 16 bytes takes about 0.5 µs under fips140=only.
- **Current tree vs v1.0.0:** on this CPU, the hashes are slower in the latest
  module than in v1.0.0. A primitive microbenchmark under fips140=only gave:
  SHA-256 4 KiB 163 vs 204 MB/s, SHA-512 225 vs 327 MB/s, AES-CTR the same
  (2,400 MB/s). That makes B/C 15–20% faster with the certified module. This
  might be a regression for CPUs without AVX2 in recent Go and is worth a look
  upstream.
- **Allocations:** A, and D2 on a cache hit, use 0 allocations per block. B and
  C use 1: `cipher.NewCTR` allocates a 512 B stream for every IV, and the
  public API cannot avoid that. D1, and D2 on a miss, use 13.

## Noise

At 1 core, the median spread between the 5 repetitions is 1.5%. The largest
1-core spread is 20%, for A-OpenSSLGCM decrypt with fips140=only. The 4-core
numbers are much noisier, with up to 70% spread (for example C encrypt with
fips140=on). Use them only for coarse comparisons.

## Throughput, MB/s of plaintext, module = latest

Median of 5. "1c" is `-cpu 1`, "4c" is `-cpu 4` (sum over 4 goroutines). "—":
the candidate fails in this mode. A-OpenSSLGCM does not use the Go module, so
its fips140 setting only affects `crypto/rand`.

| candidate | op | off 1c | off 4c | on 1c | on 4c | only 1c | only 4c |
|---|---|---|---|---|---|---|---|
| A-OpenSSLGCM/seq | enc | 788 | 2,785 | 707 | 2,488 | 712 | 2,448 |
| A-OpenSSLGCM/seq | dec | 837 | 2,925 | 839 | 2,950 | 808 | 2,837 |
| A-GoGCM/seq | enc | 1,084 | 3,964 | 969 | 3,529 | — | — |
| A-GoGCM/seq | dec | 1,110 | 4,046 | 1,106 | 4,065 | — | — |
| B-CTR-HMAC-SHA256/seq | enc | 155 | 566 | 147 | 530 | 150 | 430 |
| B-CTR-HMAC-SHA256/seq | dec | 153 | 563 | 155 | 577 | 154 | 544 |
| C-CTR-HMAC-SHA512/seq | enc | 224 | 827 | 214 | 769 | 219 | 749 |
| C-CTR-HMAC-SHA512/seq | dec | 224 | 814 | 225 | 811 | 218 | 803 |
| D1-PerBlockGCM/seq | enc | 590 | 1,993 | 545 | 1,734 | 517 | 1,331 |
| D1-PerBlockGCM/seq | dec | 583 | 1,953 | 596 | 2,073 | 575 | 1,770 |
| D2-PerBlockGCM-LRU/seq | enc | 584 | 2,051 | 536 | 1,631 | 508 | 1,408 |
| D2-PerBlockGCM-LRU/seq | dec | 575 | 1,950 | 576 | 1,935 | 563 | 1,841 |
| D2-PerBlockGCM-LRU/rmw4 | enc | 893 | 3,277 | 805 | 2,676 | 780 | 2,624 |
| D2-PerBlockGCM-LRU/rmw4 | dec | 905 | 3,259 | 891 | 3,311 | 864 | 3,037 |
| D2-PerBlockGCM-LRU/hot | enc | 1,096 | 4,076 | 980 | 3,549 | 964 | 3,386 |
| D2-PerBlockGCM-LRU/hot | dec | 1,112 | 4,157 | 1,109 | 4,129 | 1,098 | 4,048 |

## Throughput, MB/s of plaintext, module = v1.0.0 (GOFIPS140=v1.0.0)

| candidate | op | off 1c | off 4c | on 1c | on 4c | only 1c | only 4c |
|---|---|---|---|---|---|---|---|
| A-OpenSSLGCM/seq | enc | 794 | 2,830 | 681 | 2,321 | 689 | 2,193 |
| A-OpenSSLGCM/seq | dec | 826 | 2,913 | 814 | 2,133 | 814 | 2,836 |
| A-GoGCM/seq | enc | 1,059 | 3,960 | 943 | 3,406 | — | — |
| A-GoGCM/seq | dec | 1,100 | 4,076 | 1,098 | 3,992 | — | — |
| B-CTR-HMAC-SHA256/seq | enc | 179 | 670 | 176 | 645 | 174 | 611 |
| B-CTR-HMAC-SHA256/seq | dec | 181 | 679 | 180 | 633 | 178 | 639 |
| C-CTR-HMAC-SHA512/seq | enc | 271 | 1,009 | 261 | 968 | 252 | 975 |
| C-CTR-HMAC-SHA512/seq | dec | 270 | 1,006 | 267 | 995 | 266 | 956 |
| D1-PerBlockGCM/seq | enc | 594 | 2,063 | 526 | 1,874 | 532 | 1,869 |
| D1-PerBlockGCM/seq | dec | 594 | 1,863 | 583 | 1,969 | 565 | 2,066 |
| D2-PerBlockGCM-LRU/seq | enc | 583 | 2,044 | 532 | 1,798 | 535 | 1,884 |
| D2-PerBlockGCM-LRU/seq | dec | 556 | 1,755 | 575 | 2,001 | 582 | 2,076 |
| D2-PerBlockGCM-LRU/rmw4 | enc | 887 | 3,257 | 785 | 2,785 | 806 | 2,898 |
| D2-PerBlockGCM-LRU/rmw4 | dec | 885 | 2,982 | 883 | 3,149 | 888 | 3,081 |
| D2-PerBlockGCM-LRU/hot | enc | 1,091 | 4,083 | 963 | 3,589 | 975 | 3,508 |
| D2-PerBlockGCM-LRU/hot | dec | 1,104 | 3,986 | 1,094 | 3,868 | 1,114 | 4,017 |

## ns/op and allocations, 1 core, module = latest

| candidate | op | ns/op off | ns/op on | ns/op only | allocs/op | B/op |
|---|---|---|---|---|---|---|
| A-OpenSSLGCM/seq | enc | 5,195 | 5,793 | 5,755 | 0 | 0 |
| A-OpenSSLGCM/seq | dec | 4,895 | 4,880 | 5,071 | 0 | 0 |
| A-GoGCM/seq | enc | 3,778 | 4,227 | — | 0 | 0 |
| A-GoGCM/seq | dec | 3,690 | 3,704 | — | 0 | 0 |
| B-CTR-HMAC-SHA256/seq | enc | 26,481 | 27,833 | 27,267 | 1 | 512 |
| B-CTR-HMAC-SHA256/seq | dec | 26,734 | 26,502 | 26,647 | 1 | 512 |
| C-CTR-HMAC-SHA512/seq | enc | 18,295 | 19,104 | 18,693 | 1 | 512 |
| C-CTR-HMAC-SHA512/seq | dec | 18,309 | 18,233 | 18,799 | 1 | 512 |
| D1-PerBlockGCM/seq | enc | 6,947 | 7,518 | 7,923 | 13 | 2,049 |
| D1-PerBlockGCM/seq | dec | 7,025 | 6,876 | 7,128 | 13 | 2,049 |
| D2-PerBlockGCM-LRU/seq | enc | 7,013 | 7,636 | 8,063 | 13 | 2,049 |
| D2-PerBlockGCM-LRU/seq | dec | 7,125 | 7,110 | 7,276 | 13 | 2,049 |
| D2-PerBlockGCM-LRU/rmw4 | enc | 4,588 | 5,086 | 5,248 | 3 | 512 |
| D2-PerBlockGCM-LRU/rmw4 | dec | 4,528 | 4,596 | 4,741 | 3 | 512 |
| D2-PerBlockGCM-LRU/hot | enc | 3,737 | 4,182 | 4,251 | 0 | 0 |
| D2-PerBlockGCM-LRU/hot | dec | 3,683 | 3,694 | 3,730 | 0 | 0 |

## Relative to A-GoGCM with fips140=off (latest module)

| candidate | op | mode | 1c | 4c |
|---|---|---|---|---|
| A-OpenSSLGCM/seq | enc | off | 0.73× | 0.70× |
| A-OpenSSLGCM/seq | enc | on | 0.65× | 0.63× |
| A-OpenSSLGCM/seq | enc | only | 0.66× | 0.62× |
| A-OpenSSLGCM/seq | dec | off | 0.75× | 0.72× |
| A-OpenSSLGCM/seq | dec | on | 0.76× | 0.73× |
| A-OpenSSLGCM/seq | dec | only | 0.73× | 0.70× |
| B-CTR-HMAC-SHA256/seq | enc | off | 0.14× | 0.14× |
| B-CTR-HMAC-SHA256/seq | enc | on | 0.14× | 0.13× |
| B-CTR-HMAC-SHA256/seq | enc | only | 0.14× | 0.11× |
| B-CTR-HMAC-SHA256/seq | dec | off | 0.14× | 0.14× |
| B-CTR-HMAC-SHA256/seq | dec | on | 0.14× | 0.14× |
| B-CTR-HMAC-SHA256/seq | dec | only | 0.14× | 0.13× |
| C-CTR-HMAC-SHA512/seq | enc | off | 0.21× | 0.21× |
| C-CTR-HMAC-SHA512/seq | enc | on | 0.20× | 0.19× |
| C-CTR-HMAC-SHA512/seq | enc | only | 0.20× | 0.19× |
| C-CTR-HMAC-SHA512/seq | dec | off | 0.20× | 0.20× |
| C-CTR-HMAC-SHA512/seq | dec | on | 0.20× | 0.20× |
| C-CTR-HMAC-SHA512/seq | dec | only | 0.20× | 0.20× |
| D1-PerBlockGCM/seq | enc | off | 0.54× | 0.50× |
| D1-PerBlockGCM/seq | enc | on | 0.50× | 0.44× |
| D1-PerBlockGCM/seq | enc | only | 0.48× | 0.34× |
| D1-PerBlockGCM/seq | dec | off | 0.53× | 0.48× |
| D1-PerBlockGCM/seq | dec | on | 0.54× | 0.51× |
| D1-PerBlockGCM/seq | dec | only | 0.52× | 0.44× |
| D2-PerBlockGCM-LRU/seq | enc | off | 0.54× | 0.52× |
| D2-PerBlockGCM-LRU/seq | enc | on | 0.49× | 0.41× |
| D2-PerBlockGCM-LRU/seq | enc | only | 0.47× | 0.36× |
| D2-PerBlockGCM-LRU/seq | dec | off | 0.52× | 0.48× |
| D2-PerBlockGCM-LRU/seq | dec | on | 0.52× | 0.48× |
| D2-PerBlockGCM-LRU/seq | dec | only | 0.51× | 0.45× |
| D2-PerBlockGCM-LRU/rmw4 | enc | off | 0.82× | 0.83× |
| D2-PerBlockGCM-LRU/rmw4 | enc | on | 0.74× | 0.68× |
| D2-PerBlockGCM-LRU/rmw4 | enc | only | 0.72× | 0.66× |
| D2-PerBlockGCM-LRU/rmw4 | dec | off | 0.81× | 0.81× |
| D2-PerBlockGCM-LRU/rmw4 | dec | on | 0.80× | 0.82× |
| D2-PerBlockGCM-LRU/rmw4 | dec | only | 0.78× | 0.75× |
| D2-PerBlockGCM-LRU/hot | enc | off | 1.01× | 1.03× |
| D2-PerBlockGCM-LRU/hot | enc | on | 0.90× | 0.90× |
| D2-PerBlockGCM-LRU/hot | enc | only | 0.89× | 0.85× |
| D2-PerBlockGCM-LRU/hot | dec | off | 1.00× | 1.03× |
| D2-PerBlockGCM-LRU/hot | dec | on | 1.00× | 1.02× |
| D2-PerBlockGCM-LRU/hot | dec | only | 0.99× | 1.00× |
