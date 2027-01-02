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

var reqs, bytesOut, writeErrs, bytesIn, readErrs uint64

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
	// Upload integrity: the digest and length of the request body.
	http.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := sha256.New()
		var n int64
		var err error
		// ?rate=B reads the body at about B bytes per second, so that the
		// kernel keeps received buffers in the socket queue.
		if rate, _ := strconv.Atoi(r.URL.Query().Get("rate")); rate > 0 {
			buf := make([]byte, 16<<10)
			start := time.Now()
			for err == nil {
				var m int
				m, err = r.Body.Read(buf)
				h.Write(buf[:m])
				n += int64(m)
				time.Sleep(time.Until(start.Add(time.Duration(float64(n) / float64(rate) * float64(time.Second)))))
			}
			if err == io.EOF {
				err = nil
			}
		} else {
			n, err = io.Copy(h, r.Body)
		}
		atomic.AddUint64(&reqs, 1)
		atomic.AddUint64(&bytesIn, uint64(n))
		if err != nil {
			atomic.AddUint64(&readErrs, 1)
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "%s %d\n", hex.EncodeToString(h.Sum(nil)), n)
	})
	started := time.Now()
	http.HandleFunc("/uptime", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d\n", int(time.Since(started).Seconds()))
	})
	// Periodic counters on the console (only when something changed).
	go func() {
		var last uint64
		for {
			time.Sleep(10 * time.Second)
			r := atomic.LoadUint64(&reqs)
			if r != last {
				last = r
				fmt.Printf("HTTP-STAT requests=%d bytes_out=%d write_errors=%d bytes_in=%d read_errors=%d\n",
					r, atomic.LoadUint64(&bytesOut), atomic.LoadUint64(&writeErrs),
					atomic.LoadUint64(&bytesIn), atomic.LoadUint64(&readErrs))
			}
		}
	}()
	addr := ":8080"
	fmt.Printf("HTTP payload ready addr=%s bytes=%d sha256=%s\n", addr, len(payload), payloadSHA)
	log.Fatal(http.ListenAndServe(addr, nil))
}
