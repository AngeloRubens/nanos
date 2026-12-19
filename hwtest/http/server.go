package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Serve a repeatable, nontrivial payload so a hardware run can verify bytes,
// not merely TCP setup. The content is generated once and is identical across
// architectures and runs.
//
// /payload serves the 8 MiB block once. /big?n=K serves the same block K
// times in a row (1 <= K <= 32, default 8), so a transfer is large without
// more memory; its SHA-256 is announced in the X-Content-SHA256 header and
// must be compared by the client with a value computed independently.
const payloadSize = 8 << 20
const expectedSHA256 = "22f8ee665812708352f0e5c1f7a8204cbb5c052545902c253b991683fade83f3"
const maxRepeat = 32

var payload []byte
var payloadSHA string

var bigMu sync.Mutex
var bigSHA = map[int]string{}

var reqs, bytesOut, writeErrs uint64
var upReqs, upBytes, upErrs uint64

func bigSum(n int) string {
	bigMu.Lock()
	defer bigMu.Unlock()
	if s, ok := bigSHA[n]; ok {
		return s
	}
	h := sha256.New()
	for i := 0; i < n; i++ {
		h.Write(payload)
	}
	s := hex.EncodeToString(h.Sum(nil))
	bigSHA[n] = s
	return s
}

func main() {
	payload = make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*31 + i/251 + 17) & 0xff)
	}
	sum := sha256.Sum256(payload)
	payloadSHA = hex.EncodeToString(sum[:])
	if payloadSHA != expectedSHA256 {
		log.Fatalf("generated payload checksum mismatch: %s", payloadSHA)
	}

	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	serve := func(w http.ResponseWriter, r *http.Request, n int, sha string) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n*len(payload)))
		w.Header().Set("ETag", "\""+sha+"\"")
		w.Header().Set("X-Content-SHA256", sha)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		atomic.AddUint64(&reqs, 1)
		for i := 0; i < n; i++ {
			m, err := w.Write(payload)
			atomic.AddUint64(&bytesOut, uint64(m))
			if err != nil {
				atomic.AddUint64(&writeErrs, 1)
				return
			}
		}
	}
	http.HandleFunc("/payload", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, 1, payloadSHA)
	})
	http.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		n := 8
		if v := r.URL.Query().Get("n"); v != "" {
			k, err := strconv.Atoi(v)
			if err != nil || k < 1 || k > maxRepeat {
				http.Error(w, "bad n", http.StatusBadRequest)
				return
			}
			n = k
		}
		serve(w, r, n, bigSum(n))
	})
	// POST /upload: read the whole body, answer with its SHA-256 and length as
	// "<hex> <bytes>\n". The client compares with the digest of what it sent.
	// This exercises the guest receive path with full TCP segments.
	http.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		atomic.AddUint64(&upBytes, uint64(n))
		if err != nil {
			atomic.AddUint64(&upErrs, 1)
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		atomic.AddUint64(&upReqs, 1)
		fmt.Fprintf(w, "%s %d\n", hex.EncodeToString(h.Sum(nil)), n)
	})
	// Periodic counters on the console (only when something changed).
	go func() {
		var last, lastUp uint64
		for {
			time.Sleep(10 * time.Second)
			r := atomic.LoadUint64(&reqs)
			u := atomic.LoadUint64(&upReqs)
			if r != last || u != lastUp {
				last = r
				lastUp = u
				fmt.Printf("HTTP-STAT requests=%d bytes_out=%d write_errors=%d uploads=%d bytes_in=%d upload_errors=%d\n",
					r, atomic.LoadUint64(&bytesOut), atomic.LoadUint64(&writeErrs),
					u, atomic.LoadUint64(&upBytes), atomic.LoadUint64(&upErrs))
			}
		}
	}()
	addr := ":8080"
	fmt.Printf("HTTP payload ready addr=%s bytes=%d sha256=%s\n", addr, len(payload), payloadSHA)
	log.Fatal(http.ListenAndServe(addr, nil))
}
