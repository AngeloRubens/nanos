package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strconv"
)

// Serve a repeatable, nontrivial payload so a hardware run can verify bytes,
// not merely TCP setup. The content is generated once and is identical across
// architectures and runs.
const payloadSize = 8 << 20
const expectedSHA256 = "22f8ee665812708352f0e5c1f7a8204cbb5c052545902c253b991683fade83f3"

var payload []byte
var payloadSHA string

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
	http.HandleFunc("/payload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.Header().Set("ETag", "\""+payloadSHA+"\"")
		w.Header().Set("X-Content-SHA256", payloadSHA)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		if _, err := w.Write(payload); err != nil {
			log.Printf("payload write failed: %v", err)
			return
		}
		log.Printf("served payload bytes=%d sha256=%s", len(payload), payloadSHA)
	})
	addr := ":8080"
	fmt.Printf("HTTP payload ready addr=%s bytes=%d sha256=%s\n", addr, len(payload), payloadSHA)
	log.Fatal(http.ListenAndServe(addr, nil))
}
