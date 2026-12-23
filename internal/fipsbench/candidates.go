// Package fipsbench contains benchmark-only implementations of candidate
// FIPS 140-3 compatible content encryption modes for gocryptfs.
//
// Nothing in here is used by gocryptfs itself and nothing in here defines an
// on-disk format. The code exists so that "go test -bench" can compare the
// candidates against the current AES-256-GCM (128-bit IV) content encryption.
// See run.bash and RESULTS.md.
package fipsbench

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"log"

	"github.com/rfjakob/gocryptfs/v2/internal/stupidgcm"
)

const (
	// BlockSize is the gocryptfs plaintext block size.
	BlockSize = 4096
	// FileIDLen is the length of the per-file random ID.
	FileIDLen = 16
	ivLen     = 16
	tagLen    = 16
	adLen     = 8 + FileIDLen
)

// ErrAuth is returned when a ciphertext block fails authentication.
var ErrAuth = errors.New("fipsbench: message authentication failed")

// Candidate encrypts and decrypts single gocryptfs content blocks.
// Implementations keep scratch state and are NOT safe for concurrent use;
// create one instance per goroutine.
type Candidate interface {
	// Encrypt appends the encrypted block (including IV and tag) to dst.
	Encrypt(dst, plain []byte, blockNo uint64, fileID []byte) []byte
	// Decrypt authenticates and decrypts ciphertext and appends the
	// plaintext to dst.
	Decrypt(dst, ciphertext []byte, blockNo uint64, fileID []byte) ([]byte, error)
	// Overhead is the number of bytes Encrypt adds to the plaintext.
	Overhead() int
}

// sliceForAppend extends in by n bytes, reallocating only if needed.
// Returns the whole slice and the newly appended part.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}

func putAD(ad []byte, blockNo uint64, fileID []byte) []byte {
	if len(fileID) != FileIDLen {
		log.Panic("fipsbench: wrong fileID length")
	}
	binary.BigEndian.PutUint64(ad[:8], blockNo)
	copy(ad[8:], fileID)
	return ad[:adLen]
}

func randRead(b []byte) {
	if _, err := rand.Read(b); err != nil {
		log.Panic(err)
	}
}

// ---------------------------------------------------------------------------
// A: current gocryptfs content encryption, AES-256-GCM with 128-bit random IV.

type gcm16 struct {
	aead cipher.AEAD
	ad   [adLen]byte
}

// NewGoGCM returns candidate A using the Go standard library GCM.
// Expected to fail with an error under GODEBUG=fips140=only.
func NewGoGCM(masterKey []byte) (Candidate, error) {
	key, err := hkdf.Key(sha256.New, masterKey, nil, "AES-GCM file content encryption", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithNonceSize(block, ivLen)
	if err != nil {
		return nil, err
	}
	return &gcm16{aead: aead}, nil
}

// NewOpenSSLGCM returns candidate A using stupidgcm (OpenSSL via cgo).
// This is not the Go FIPS module.
func NewOpenSSLGCM(masterKey []byte) (Candidate, error) {
	if stupidgcm.BuiltWithoutOpenssl {
		return nil, errors.New("built without openssl")
	}
	key, err := hkdf.Key(sha256.New, masterKey, nil, "AES-GCM file content encryption", 32)
	if err != nil {
		return nil, err
	}
	return &gcm16{aead: stupidgcm.NewAES256GCM(key)}, nil
}

func (g *gcm16) Overhead() int { return ivLen + g.aead.Overhead() }

func (g *gcm16) Encrypt(dst, plain []byte, blockNo uint64, fileID []byte) []byte {
	ret, out := sliceForAppend(dst, ivLen)
	randRead(out)
	return g.aead.Seal(ret, out, plain, putAD(g.ad[:], blockNo, fileID))
}

func (g *gcm16) Decrypt(dst, ciphertext []byte, blockNo uint64, fileID []byte) ([]byte, error) {
	if len(ciphertext) < g.Overhead() {
		return nil, ErrAuth
	}
	return g.aead.Open(dst, ciphertext[:ivLen], ciphertext[ivLen:], putAD(g.ad[:], blockNo, fileID))
}

// ---------------------------------------------------------------------------
// B/C: AES-256-CTR + HMAC-SHA-256/512, encrypt-then-MAC.
//
// Layout: IV(16) ‖ C ‖ T(16), T = HMAC(K_mac, be64(blockNo) ‖ fileID ‖ IV ‖ C)[:16]

// CTRHMAC is candidate B (SHA-256) or C (SHA-512).
type CTRHMAC struct {
	block cipher.Block
	mac   hash.Hash
	ad    [adLen]byte
	sum   [64]byte // big enough for SHA-512
	// newCTR is cipher.NewCTR. Tests replace it to observe when CTR runs.
	newCTR func(cipher.Block, []byte) cipher.Stream
}

// NewCTRHMACSHA256 returns candidate B.
func NewCTRHMACSHA256(masterKey []byte) (Candidate, error) {
	return newCTRHMAC(masterKey, sha256.New)
}

// NewCTRHMACSHA512 returns candidate C. Note: the KDF stays HKDF-SHA-256,
// only the MAC changes.
func NewCTRHMACSHA512(masterKey []byte) (Candidate, error) {
	return newCTRHMAC(masterKey, sha512.New)
}

func newCTRHMAC(masterKey []byte, h func() hash.Hash) (*CTRHMAC, error) {
	kEnc, err := hkdf.Expand(sha256.New, masterKey, "gocryptfs ctr-hmac enc v1", 32)
	if err != nil {
		return nil, err
	}
	kMac, err := hkdf.Expand(sha256.New, masterKey, "gocryptfs ctr-hmac mac v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kEnc)
	if err != nil {
		return nil, err
	}
	return &CTRHMAC{
		block:  block,
		mac:    hmac.New(h, kMac),
		newCTR: cipher.NewCTR,
	}, nil
}

func (c *CTRHMAC) Overhead() int { return ivLen + tagLen }

// tag computes the full-length MAC into c.sum and returns its first tagLen bytes.
func (c *CTRHMAC) tag(blockNo uint64, fileID, iv, ct []byte) []byte {
	c.mac.Reset()
	c.mac.Write(putAD(c.ad[:], blockNo, fileID))
	c.mac.Write(iv)
	c.mac.Write(ct)
	return c.mac.Sum(c.sum[:0])[:tagLen]
}

func (c *CTRHMAC) Encrypt(dst, plain []byte, blockNo uint64, fileID []byte) []byte {
	ret, out := sliceForAppend(dst, ivLen+len(plain)+tagLen)
	iv := out[:ivLen]
	ct := out[ivLen : ivLen+len(plain)]
	randRead(iv)
	c.newCTR(c.block, iv).XORKeyStream(ct, plain)
	copy(out[ivLen+len(plain):], c.tag(blockNo, fileID, iv, ct))
	return ret
}

// Decrypt verifies the tag before running CTR. On failure, dst is unchanged
// and no keystream is generated.
func (c *CTRHMAC) Decrypt(dst, ciphertext []byte, blockNo uint64, fileID []byte) ([]byte, error) {
	if len(ciphertext) < ivLen+tagLen {
		return nil, ErrAuth
	}
	iv := ciphertext[:ivLen]
	ct := ciphertext[ivLen : len(ciphertext)-tagLen]
	t := ciphertext[len(ciphertext)-tagLen:]
	if !hmac.Equal(c.tag(blockNo, fileID, iv, ct), t) {
		return nil, ErrAuth
	}
	ret, out := sliceForAppend(dst, len(ct))
	c.newCTR(c.block, iv).XORKeyStream(out, ct)
	return ret, nil
}

// ---------------------------------------------------------------------------
// D: per-block-key GCM with random 96-bit nonce.
//
// K_block = HKDF-Expand-SHA256(MK, "gocryptfs block v1" ‖ fileID ‖ be64(blockNo), 32)
// Layout: nonce(12) ‖ C ‖ tag(16) (cipher.NewGCMWithRandomNonce), 28 bytes overhead.
// No associated data: the key already binds fileID and blockNo.

const perBlockInfoPrefix = "gocryptfs block v1"

// PerBlockGCM is candidate D1 (cache == nil) or D2 (with LRU cache).
type PerBlockGCM struct {
	mk    []byte
	info  []byte
	cache *aeadLRU
	// Misses counts key derivations, for tests and benchmark reporting.
	Misses uint64
}

// NewPerBlockGCM returns candidate D1: derive the key on every operation.
func NewPerBlockGCM(masterKey []byte) (Candidate, error) {
	return newPerBlockGCM(masterKey, 0)
}

// DefaultLRUSize is the cache size used by NewPerBlockGCMCached.
const DefaultLRUSize = 16

// NewPerBlockGCMCached returns candidate D2: like D1 with a small LRU cache
// of derived AEADs keyed by (fileID, blockNo).
func NewPerBlockGCMCached(masterKey []byte) (Candidate, error) {
	return newPerBlockGCM(masterKey, DefaultLRUSize)
}

func newPerBlockGCM(masterKey []byte, cacheSize int) (*PerBlockGCM, error) {
	p := &PerBlockGCM{
		mk:   append([]byte(nil), masterKey...),
		info: make([]byte, 0, len(perBlockInfoPrefix)+adLen),
	}
	if cacheSize > 0 {
		p.cache = newAEADLRU(cacheSize)
	}
	// Probe once so that the constructor reports errors (e.g. FIPS
	// enforcement) instead of the hot path.
	if _, err := p.derive(0, make([]byte, FileIDLen)); err != nil {
		return nil, err
	}
	p.Misses = 0
	return p, nil
}

func (p *PerBlockGCM) Overhead() int { return 12 + 16 }

func (p *PerBlockGCM) derive(blockNo uint64, fileID []byte) (cipher.AEAD, error) {
	var k lruKey
	if p.cache != nil {
		copy(k.fileID[:], fileID)
		k.blockNo = blockNo
		if a := p.cache.get(k); a != nil {
			return a, nil
		}
	}
	p.Misses++
	p.info = append(p.info[:0], perBlockInfoPrefix...)
	p.info = append(p.info, fileID...)
	p.info = binary.BigEndian.AppendUint64(p.info, blockNo)
	key, err := hkdf.Expand(sha256.New, p.mk, string(p.info), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	if p.cache != nil {
		p.cache.put(k, aead)
	}
	return aead, nil
}

func (p *PerBlockGCM) Encrypt(dst, plain []byte, blockNo uint64, fileID []byte) []byte {
	if len(fileID) != FileIDLen {
		log.Panic("fipsbench: wrong fileID length")
	}
	aead, err := p.derive(blockNo, fileID)
	if err != nil {
		log.Panic(err)
	}
	return aead.Seal(dst, nil, plain, nil)
}

func (p *PerBlockGCM) Decrypt(dst, ciphertext []byte, blockNo uint64, fileID []byte) ([]byte, error) {
	if len(fileID) != FileIDLen {
		log.Panic("fipsbench: wrong fileID length")
	}
	aead, err := p.derive(blockNo, fileID)
	if err != nil {
		return nil, err
	}
	out, err := aead.Open(dst, nil, ciphertext, nil)
	if err != nil {
		return nil, ErrAuth
	}
	return out, nil
}

// aeadLRU is a tiny fixed-size LRU cache. Linear scan is fine at this size
// and keeps hits allocation-free.
type lruKey struct {
	fileID  [FileIDLen]byte
	blockNo uint64
}

type lruEntry struct {
	key  lruKey
	aead cipher.AEAD
	used uint64
}

type aeadLRU struct {
	entries []lruEntry
	clock   uint64
}

func newAEADLRU(n int) *aeadLRU {
	return &aeadLRU{entries: make([]lruEntry, 0, n)}
}

func (l *aeadLRU) get(k lruKey) cipher.AEAD {
	for i := range l.entries {
		if l.entries[i].key == k {
			l.clock++
			l.entries[i].used = l.clock
			return l.entries[i].aead
		}
	}
	return nil
}

func (l *aeadLRU) put(k lruKey, a cipher.AEAD) {
	l.clock++
	if len(l.entries) < cap(l.entries) {
		l.entries = append(l.entries, lruEntry{k, a, l.clock})
		return
	}
	oldest := 0
	for i := range l.entries {
		if l.entries[i].used < l.entries[oldest].used {
			oldest = i
		}
	}
	l.entries[oldest] = lruEntry{k, a, l.clock}
}
