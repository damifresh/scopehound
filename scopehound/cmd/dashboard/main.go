// dashboard is SCOPEHOUND's static UI server.
//
// It serves the embedded index.html and proxies the four endpoints the
// dashboard needs to the control plane (the scanner, port 8082):
//
//	GET  /healthz
//	POST /api/replay       -> scanner POST /run
//	GET  /api/status       -> scanner GET /run/<current>
//	GET  /api/verify       -> scanner GET /ledger/verify
//	get  /api/ledger       -> scanner GET /ledger
//	get  /api/report       -> scanner GET /report
package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/zyrelyx2026/scopehound/ledger"
)

//go:embed web
var webFS embed.FS

const version = "0.1.0"

func main() {
	port := "8080"
	if p := os.Getenv("PORT"); p != "" {
		port = p
	}
	scannerURL := envOr("SCANNER_URL", "http://127.0.0.1:8082")
	client := &http.Client{}

	fs, err := webFS.ReadFile("web/index.html")
	if err != nil {
		fatal("embed index: %v", err)
	}
	idx := string(fs)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(idx))
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "service": "scopehound-dashboard",
			"version": version, "scanner": scannerURL,
		})
	})

	mux.HandleFunc("/api/replay", func(w http.ResponseWriter, r *http.Request) {
		proxy(w, scannerURL+"/run", "POST", client)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		proxy(w, scannerURL+"/status", "GET", client)
	})
	mux.HandleFunc("/api/verify", func(w http.ResponseWriter, r *http.Request) {
		proxy(w, scannerURL+"/ledger/verify", "GET", client)
	})
	mux.HandleFunc("/api/ledger", func(w http.ResponseWriter, r *http.Request) {
		proxy(w, scannerURL+"/ledger", "GET", client)
	})
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		proxy(w, scannerURL+"/report", "GET", client)
	})

	fmt.Fprintf(os.Stderr, "dashboard on :%s -> %s\n", port, scannerURL)
	if err := http.ListenAndServe(fmt.Sprintf(":%s", port), mux); err != nil {
		fatal("serve: %v", err)
	}
}

func proxy(w http.ResponseWriter, url, method string, client *http.Client) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "scanner unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	_, _ = io.Copy(w, resp.Body)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "dashboard: "+format+"\n", a...)
	os.Exit(1)
}

var _ = ledger.KindMeta // keep import stable for future dashboard ledger UI
