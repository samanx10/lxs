package falsedoor_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	falsedoor "github.com/samanx10/falsedoor/sdk/go"
	"github.com/samanx10/falsedoor/sdk/go/falsedoortest"
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out: " + what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestLongPathsAreCutNotLost(t *testing.T) {
	m, agent := start(t, falsedoor.Config{Assets: []falsedoor.Asset{{Pattern: "/api/payments/*", Name: "Payments", Critical: true}}},
		falsedoortest.Options{Watchlist: []string{"198.51.100.9"}})
	h := m.Handler(appHandler)
	do(h, "GET", "/API/Payments/1", "198.51.100.9:1", nil)
	for i := range 300 {
		do(h, "GET", "/"+strings.Repeat("%C3%A9", 1500)+string(rune('a'+i%26))+strings.Repeat("x", i), "198.51.100.9:1", nil)
	}
	eventually(t, "signals", func() bool { return len(agent.Signals()) >= 200 })
	named := false
	for _, s := range agent.Signals() {
		if len(s.Path) > 2048 || strings.ContainsRune(s.Path, '\uFFFD') {
			t.Fatalf("path of %d bytes, or cut inside a character", len(s.Path))
		}
		if s.Asset == "Payments" && s.Critical != nil && *s.Critical {
			named = true
		}
	}
	if !named {
		t.Fatal("/API/Payments/1 was not matched to its asset")
	}
}

func TestUndeclaredProxyIsNotBlocked(t *testing.T) {
	var log logBuffer
	m, _ := start(t, falsedoor.Config{Logger: slog.New(slog.NewTextHandler(&log, nil))},
		falsedoortest.Options{Blocklist: []string{"10.0.0.2", "203.0.113.7"}})
	h := m.Handler(appHandler)
	xff := map[string]string{"X-Forwarded-For": "198.51.100.1"}
	if w := do(h, "GET", "/", "10.0.0.2:1", xff); w.Code != 200 {
		t.Fatalf("visitor behind the proxy: %d", w.Code)
	}
	if !strings.Contains(log.String(), "NOT blocking 10.0.0.2") {
		t.Fatalf("no warning: %s", log.String())
	}
	if w := do(h, "GET", "/", "10.0.0.2:1", nil); w.Code != 403 {
		t.Fatalf("direct private client: %d", w.Code)
	}
	if w := do(h, "GET", "/", "203.0.113.7:1", xff); w.Code != 403 {
		t.Fatalf("a public client dodged its block with X-Forwarded-For: %d", w.Code)
	}
}

func TestWatchlistIPv6Prefix(t *testing.T) {
	m, agent := start(t, falsedoor.Config{}, falsedoortest.Options{Watchlist: []string{"2001:db8:1:2::/64", "::/0"}})
	h := m.Handler(appHandler)
	do(h, "GET", "/other", "[2001:db8:1:3::1]:1", nil)
	do(h, "GET", "/seen", "[2001:db8:1:2:9::1]:1", nil)
	eventually(t, "signal", func() bool { return len(agent.Signals()) > 0 })
	time.Sleep(60 * time.Millisecond)
	if s := agent.Signals(); len(s) != 1 || s[0].Path != "/seen" {
		b, _ := json.Marshal(s)
		t.Fatalf("signals: %s", b)
	}
}

func TestWatchedClientsCanStreamAndHijack(t *testing.T) {
	m, agent := start(t, falsedoor.Config{}, falsedoortest.Options{Watchlist: []string{"127.0.0.1"}})
	srv := httptest.NewServer(m.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			_, _ = io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
		c.Close()
	})))
	defer srv.Close()
	for path, want := range map[string]int{"/stream": 200, "/ws": 101} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}
	eventually(t, "both signals", func() bool { return len(agent.Signals()) == 2 })
	for _, s := range agent.Signals() {
		if want := map[string]int{"/stream": 200, "/ws": 101}[s.Path]; s.Status != want {
			t.Fatalf("%s reported status %d", s.Path, s.Status)
		}
	}
	// A writer without the extras must not claim them.
	h := m.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := w.(http.Hijacker); ok {
			t.Error("claims Hijacker on a writer that has none")
		}
	}))
	do(h, "GET", "/plain", "127.0.0.1:1", nil)
}
