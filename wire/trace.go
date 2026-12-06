package wire

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"sync"
	"time"
)

var traceState struct {
	sync.Mutex
	ms     int64
	random [10]byte
}

var traceRandom io.Reader = rand.Reader

// NewTraceID returns a lowercase, time-ordered UUIDv7 or an entropy error.
func NewTraceID() (string, error) {
	traceState.Lock()
	defer traceState.Unlock()
	now := time.Now().UnixMilli()
	if now > traceState.ms {
		var random [10]byte
		if _, err := io.ReadFull(traceRandom, random[:]); err != nil {
			return "", err
		}
		traceState.ms = now
		traceState.random = random
		traceState.random[0] &= 0x0f
		traceState.random[2] &= 0x3f
	} else {
		// Increment the 74 random bits in UUID byte order, preserving version and variant bits.
		for i := 9; i >= 0; i-- {
			limit := byte(255)
			if i == 0 {
				limit = 15
			}
			if i == 2 {
				limit = 63
			}
			if traceState.random[i] < limit {
				traceState.random[i]++
				break
			}
			traceState.random[i] = 0
			if i == 0 {
				traceState.ms++
			}
		}
	}
	var id [16]byte
	ms := uint64(traceState.ms)
	for i := 5; i >= 0; i-- {
		id[i] = byte(ms)
		ms >>= 8
	}
	copy(id[6:], traceState.random[:])
	id[6] |= 0x70
	id[8] |= 0x80
	var out [36]byte
	hex.Encode(out[0:8], id[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], id[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], id[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], id[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], id[10:16])
	return string(out[:]), nil
}
