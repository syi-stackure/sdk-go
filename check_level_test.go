package stackure

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFailedCheckIsLoudOnlyWhenItLasts(t *testing.T) {
	var lines bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&lines, nil)))
	t.Cleanup(func() {
		slog.SetDefault(before)
		answer = nil
		checksFailingSince.Store(nil)
	})
	auth := Auth()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	mcp := MCP()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	gone, leave := context.WithCancel(context.Background())
	leave()
	const passing, lasting = 59 * time.Second, 61 * time.Second
	for _, tc := range []struct {
		name    string
		status  int
		failing time.Duration
		ctx     context.Context
		level   string
		marked  bool
	}{
		{"refused app", 403, 0, nil, "ERROR", false},
		{"unknown app", 400, 0, nil, "ERROR", false},
		{"first 5xx", 500, 0, nil, "INFO", true},
		{"first 429", 429, 0, nil, "INFO", true},
		{"5xx for under a minute", 500, passing, nil, "INFO", true},
		{"5xx for over a minute", 500, lasting, nil, "ERROR", true},
		{"429 for over a minute", 429, lasting, nil, "ERROR", true},
		{"caller gone", 500, 0, gone, "INFO", false},
		{"caller gone in an outage", 500, lasting, gone, "INFO", true},
		{"answered", 200, lasting, nil, "", false},
	} {
		for name, handler := range map[string]http.Handler{"Auth": auth, "MCP": mcp} {
			answer = func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, authenticated+"}")
			}
			lines.Reset()
			checksFailingSince.Store(nil)
			if tc.failing > 0 {
				since := time.Now().Add(-tc.failing)
				checksFailingSince.Store(&since)
			}
			r := appRequest("GET", "https://app.example.com/mcp", "Authorization", "Bearer "+testToken)
			if tc.ctx != nil {
				r = r.WithContext(tc.ctx)
			}
			serve(handler, r)
			got := lines.String()
			if (tc.level == "") != (got == "") || !strings.Contains(got, tc.level) || (checksFailingSince.Load() != nil) != tc.marked {
				t.Errorf("%s, %s: logged %q, marked %v, want level %q, marked %v", name, tc.name, got, checksFailingSince.Load() != nil, tc.level, tc.marked)
			}
		}
	}

	since := time.Now().Add(-lasting)
	checksFailingSince.Store(&since)
	serve(auth, appRequest("GET", "https://app.example.com/", "Cookie", ""))
	if checksFailingSince.Load() == nil {
		t.Error("a visitor without a session, who asks Stackure nothing, ended the outage")
	}

	for _, tc := range []struct{ err, level string }{{"validation", "ERROR"}, {"timeout", "INFO"}, {"network", "INFO"}} {
		lines.Reset()
		checksFailingSince.Store(nil)
		logCheckError(appRequest("GET", "/"), newErr(tc.err, 0, "failed"))
		if !strings.Contains(lines.String(), tc.level) {
			t.Errorf("%s: logged %q, want level %s", tc.err, lines.String(), tc.level)
		}
	}
}

func TestChecksFailAndRecoverAtOnce(t *testing.T) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() {
		slog.SetDefault(before)
		checksFailingSince.Store(nil)
	})
	var checks sync.WaitGroup
	for range 50 {
		checks.Go(func() { logCheckError(appRequest("GET", "/"), newErr("timeout", 0, "late")) })
		checks.Go(func() { checksFailingSince.Store(nil) })
	}
	checks.Wait()
}
