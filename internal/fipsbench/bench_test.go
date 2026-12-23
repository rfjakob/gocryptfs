package fipsbench

import (
	"log"
	"runtime"
	"testing"
)

/*
Benchmarks run with b.RunParallel so that "-cpu 1" measures one core and
"-cpu N" measures aggregate throughput of N goroutines. Every goroutine gets
its own candidate instance (B/C/D keep scratch state), its own fileID and
walks block numbers sequentially. Reported MB/s is plaintext throughput.

Access patterns (only matter for D2, the cached variant):

	seq   every block is touched once:        0 0 0 0 ... -> 0, 1, 2, ...
	rmw4  every block is touched 4x in a row: 0 0 0 0 1 1 1 1 2 ...
	      (e.g. 1 KiB sequential writes, each a read-modify-write of one block)
	hot   the same block over and over (upper bound for the cache)

Run everything via run.bash.
*/

// Number of distinct pre-encrypted blocks each goroutine cycles through in
// decrypt benchmarks. Much larger than DefaultLRUSize so "seq" never hits.
const decBlocks = 256

type pattern struct {
	name    string
	repeats uint64 // 0 = hot
}

var (
	patSeq  = pattern{"seq", 1}
	patRMW4 = pattern{"rmw4", 4}
	patHot  = pattern{"hot", 0}
)

func (p pattern) blockNo(i uint64) uint64 {
	if p.repeats == 0 {
		return 0
	}
	return i / p.repeats
}

var benchCases = []struct {
	def      candidateDef
	patterns []pattern
}{
	{allCandidates[0], []pattern{patSeq}},
	{allCandidates[1], []pattern{patSeq}},
	{allCandidates[2], []pattern{patSeq}},
	{allCandidates[3], []pattern{patSeq}},
	{allCandidates[4], []pattern{patSeq}},
	{allCandidates[5], []pattern{patSeq, patRMW4, patHot}},
}

func BenchmarkEncrypt(b *testing.B) {
	for _, bc := range benchCases {
		for _, pat := range bc.patterns {
			b.Run(bc.def.name+"/"+pat.name, func(b *testing.B) { benchEncrypt(b, bc.def, pat) })
		}
	}
}

func BenchmarkDecrypt(b *testing.B) {
	for _, bc := range benchCases {
		for _, pat := range bc.patterns {
			b.Run(bc.def.name+"/"+pat.name, func(b *testing.B) { benchDecrypt(b, bc.def, pat) })
		}
	}
}

func skipIfBroken(b *testing.B, def candidateDef, mk []byte) {
	if _, err := tryNew(def.new, mk); err != nil {
		b.Skipf("%s unavailable: %v", def.name, err)
	}
}

// workerState is per-goroutine benchmark state, prepared before the timer starts.
type workerState struct {
	c     Candidate
	fid   []byte
	plain []byte
	cts   [][]byte
	dst   []byte
}

// prepare builds one workerState per RunParallel goroutine
// (GOMAXPROCS with the default parallelism of 1) and hands them out via a channel.
func prepare(b *testing.B, def candidateDef, forDecrypt bool) chan *workerState {
	mk := randBytes(32)
	skipIfBroken(b, def, mk)
	n := runtime.GOMAXPROCS(0)
	ch := make(chan *workerState, n)
	for range n {
		c, err := def.new(mk)
		if err != nil {
			b.Fatal(err)
		}
		w := &workerState{
			fid:   randBytes(FileIDLen),
			plain: randBytes(BlockSize),
			dst:   make([]byte, 0, BlockSize+64),
		}
		if forDecrypt {
			w.cts = make([][]byte, decBlocks)
			for i := range w.cts {
				w.cts[i] = c.Encrypt(nil, randBytes(BlockSize), uint64(i), w.fid)
			}
			// Fresh instance: pre-encryption must not warm the D2 cache.
			c, _ = def.new(mk)
		}
		w.c = c
		ch <- w
	}
	return ch
}

func benchEncrypt(b *testing.B, def candidateDef, pat pattern) {
	states := prepare(b, def, false)
	b.SetBytes(BlockSize)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		w := <-states
		var i uint64
		for pb.Next() {
			w.dst = w.c.Encrypt(w.dst[:0], w.plain, pat.blockNo(i), w.fid)
			i++
		}
	})
}

func benchDecrypt(b *testing.B, def candidateDef, pat pattern) {
	states := prepare(b, def, true)
	b.SetBytes(BlockSize)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		w := <-states
		var i uint64
		var err error
		for pb.Next() {
			n := pat.blockNo(i) % decBlocks
			w.dst, err = w.c.Decrypt(w.dst[:0], w.cts[n], n, w.fid)
			if err != nil {
				log.Panic(err)
			}
			i++
		}
	})
}
