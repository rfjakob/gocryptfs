package fipsbench

import (
	"bytes"
	"crypto/cipher"
	"crypto/fips140"
	"errors"
	"fmt"
	"testing"
)

type candidateDef struct {
	name string
	new  func([]byte) (Candidate, error)
	// fipsOnlyOK: must work under GODEBUG=fips140=only.
	fipsOnlyOK bool
}

var allCandidates = []candidateDef{
	{"A-GoGCM", NewGoGCM, false},
	{"A-OpenSSLGCM", NewOpenSSLGCM, false}, // not the Go module; whatever happens is informational
	{"B-CTR-HMAC-SHA256", NewCTRHMACSHA256, true},
	{"C-CTR-HMAC-SHA512", NewCTRHMACSHA512, true},
	{"D1-PerBlockGCM", NewPerBlockGCM, true},
	{"D2-PerBlockGCM-LRU", NewPerBlockGCMCached, true},
}

var newFIPSCandidates = allCandidates[2:]

func randBytes(n int) []byte {
	b := make([]byte, n)
	randRead(b)
	return b
}

// tryNew constructs a candidate and does one round trip, turning panics into
// errors.
func tryNew(f func([]byte) (Candidate, error), mk []byte) (c Candidate, err error) {
	defer func() {
		if r := recover(); r != nil {
			c, err = nil, fmt.Errorf("panic: %v", r)
		}
	}()
	c, err = f(mk)
	if err != nil {
		return nil, err
	}
	fid := randBytes(FileIDLen)
	p := randBytes(BlockSize)
	ct := c.Encrypt(nil, p, 7, fid)
	out, err := c.Decrypt(nil, ct, 7, fid)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(out, p) {
		return nil, errors.New("round trip mismatch")
	}
	return c, nil
}

// TestFIPSStatus documents which candidates work in the current fips140 mode
// and fails if one of the new candidates does not work under fips140=only.
func TestFIPSStatus(t *testing.T) {
	t.Logf("fips140: enabled=%v enforced=%v version=%q", fips140.Enabled(), fips140.Enforced(), fips140.Version())
	for _, c := range allCandidates {
		_, err := tryNew(c.new, randBytes(32))
		t.Logf("%-20s err=%v", c.name, err)
		if err != nil && (c.fipsOnlyOK || !fips140.Enforced()) && !(c.name == "A-OpenSSLGCM" && err.Error() == "built without openssl") {
			t.Errorf("%s: unexpected error: %v", c.name, err)
		}
		if c.name == "A-GoGCM" && fips140.Enforced() && err == nil {
			t.Errorf("%s: expected failure under fips140=only", c.name)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for _, c := range newFIPSCandidates {
		t.Run(c.name, func(t *testing.T) {
			cand, err := c.new(randBytes(32))
			if err != nil {
				t.Fatal(err)
			}
			fid := randBytes(FileIDLen)
			for _, n := range []int{0, 1, 15, 16, 17, 4095, BlockSize} {
				p := randBytes(n)
				prefix := []byte("prefix")
				ct := cand.Encrypt(append([]byte{}, prefix...), p, 42, fid)
				if !bytes.HasPrefix(ct, prefix) || len(ct) != len(prefix)+n+cand.Overhead() {
					t.Fatalf("n=%d: bad ciphertext length %d", n, len(ct))
				}
				out, err := cand.Decrypt([]byte("x"), ct[len(prefix):], 42, fid)
				if err != nil {
					t.Fatalf("n=%d: %v", n, err)
				}
				if !bytes.Equal(out, append([]byte("x"), p...)) {
					t.Fatalf("n=%d: round trip mismatch", n)
				}
			}
			// Two encryptions of the same block must differ (random IV).
			p := randBytes(BlockSize)
			if bytes.Equal(cand.Encrypt(nil, p, 1, fid), cand.Encrypt(nil, p, 1, fid)) {
				t.Fatal("deterministic encryption")
			}
		})
	}
}

// TestTamper flips one bit in each of IV, C, T, blockNo and fileID and
// expects authentication to fail. Also checks that CTR is never instantiated
// on the failure path and that dst is left untouched.
func TestTamper(t *testing.T) {
	for _, c := range newFIPSCandidates {
		t.Run(c.name, func(t *testing.T) {
			cand, err := c.new(randBytes(32))
			if err != nil {
				t.Fatal(err)
			}
			var ctrCalls int
			if ch, ok := cand.(*CTRHMAC); ok {
				ch.newCTR = func(b cipher.Block, iv []byte) cipher.Stream {
					ctrCalls++
					return cipher.NewCTR(b, iv)
				}
			}
			fid := randBytes(FileIDLen)
			const blockNo = 0x0102030405060708
			p := randBytes(BlockSize)
			ct := cand.Encrypt(nil, p, blockNo, fid)
			ivEnd := 16
			if _, ok := cand.(*CTRHMAC); !ok {
				ivEnd = 12
			}
			regions := map[string]int{
				"IV":  0,
				"IV2": ivEnd - 1,
				"C":   ivEnd,
				"C2":  len(ct) - 17,
				"T":   len(ct) - 16,
				"T2":  len(ct) - 1,
			}
			for name, pos := range regions {
				for bit := 0; bit < 8; bit += 7 {
					bad := bytes.Clone(ct)
					bad[pos] ^= 1 << bit
					ctrCalls = 0
					dst := []byte("unchanged")
					out, err := cand.Decrypt(dst, bad, blockNo, fid)
					if !errors.Is(err, ErrAuth) || out != nil {
						t.Errorf("%s bit %d: err=%v", name, bit, err)
					}
					if ctrCalls != 0 {
						t.Errorf("%s bit %d: CTR ran on unauthenticated data", name, bit)
					}
					if string(dst) != "unchanged" {
						t.Errorf("%s: dst modified", name)
					}
				}
			}
			for bit := 0; bit < 64; bit++ {
				if _, err := cand.Decrypt(nil, ct, blockNo^(1<<bit), fid); !errors.Is(err, ErrAuth) {
					t.Errorf("blockNo bit %d: err=%v", bit, err)
				}
			}
			for bit := 0; bit < 128; bit++ {
				bad := bytes.Clone(fid)
				bad[bit/8] ^= 1 << (bit % 8)
				if _, err := cand.Decrypt(nil, ct, blockNo, bad); !errors.Is(err, ErrAuth) {
					t.Errorf("fileID bit %d: err=%v", bit, err)
				}
			}
			for _, n := range []int{0, 1, 27, 31} {
				if _, err := cand.Decrypt(nil, ct[:n], blockNo, fid); err == nil {
					t.Errorf("truncated to %d: no error", n)
				}
			}
			// Sanity: the untampered ciphertext runs CTR exactly once.
			ctrCalls = 0
			if _, err := cand.Decrypt(nil, ct, blockNo, fid); err != nil {
				t.Fatal(err)
			}
			if _, ok := cand.(*CTRHMAC); ok && ctrCalls != 1 {
				t.Errorf("valid decrypt: ctrCalls=%d", ctrCalls)
			}
		})
	}
}

// TestCTRMatchesSpec cross-checks B/C against an independent computation.
func TestCTRMatchesSpec(t *testing.T) {
	for _, c := range newFIPSCandidates[:2] {
		cand, _ := c.new(randBytes(32))
		ch := cand.(*CTRHMAC)
		fid := randBytes(FileIDLen)
		ct := ch.Encrypt(nil, make([]byte, BlockSize), 5, fid)
		// CTR keystream of zero plaintext == AES-CTR(K_enc, IV, 0)
		ks := make([]byte, BlockSize)
		cipher.NewCTR(ch.block, ct[:16]).XORKeyStream(ks, ks)
		if !bytes.Equal(ks, ct[16:16+BlockSize]) {
			t.Errorf("%s: keystream mismatch", c.name)
		}
	}
}

func TestLRU(t *testing.T) {
	cand, err := NewPerBlockGCMCached(randBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	p := cand.(*PerBlockGCM)
	fid := randBytes(FileIDLen)
	pt := randBytes(100)
	for i := uint64(0); i < DefaultLRUSize; i++ {
		p.Encrypt(nil, pt, i, fid)
	}
	if p.Misses != DefaultLRUSize {
		t.Fatalf("misses=%d", p.Misses)
	}
	for i := uint64(0); i < DefaultLRUSize; i++ {
		p.Encrypt(nil, pt, i, fid)
	}
	if p.Misses != DefaultLRUSize {
		t.Fatalf("expected all hits, misses=%d", p.Misses)
	}
	p.Encrypt(nil, pt, 1000, fid) // evicts block 0
	p.Encrypt(nil, pt, 0, fid)
	if p.Misses != DefaultLRUSize+2 {
		t.Fatalf("misses=%d", p.Misses)
	}
	// Different fileID, same blockNo must not hit.
	p.Encrypt(nil, pt, 0, randBytes(FileIDLen))
	if p.Misses != DefaultLRUSize+3 {
		t.Fatalf("misses=%d", p.Misses)
	}
	// Cached and uncached derivations are interoperable.
	d1, _ := NewPerBlockGCM(p.mk)
	ct := p.Encrypt(nil, pt, 3, fid)
	if _, err := d1.Decrypt(nil, ct, 3, fid); err != nil {
		t.Fatal(err)
	}
}
