package stackure

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type levelStep struct {
	name    string
	seconds time.Duration
	does    int
	level   string
}

const noSession, callerGone, neverAnswered, hungUp = 0, 1, 2, 3

func logSteps(t *testing.T) *bytes.Buffer {
	var lines bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&lines, nil)))
	t.Cleanup(func() {
		slog.SetDefault(before)
		answer = nil
		outage.since, outage.lastFailure, outage.answered = time.Time{}, time.Time{}, false
	})
	return &lines
}

func TestFailedCallIsAnErrorOnlyWhenItIsRefusedOrLasts(t *testing.T) {
	lines := logSteps(t)
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	var does atomic.Int64
	answer = func(w http.ResponseWriter, r *http.Request) {
		switch status := int(does.Load()); status {
		case neverAnswered:
			<-r.Context().Done()
		case hungUp:
			panic(http.ErrAbortHandler)
		default:
			w.WriteHeader(max(status, 200))
			_, _ = io.WriteString(w, authenticated+"}")
		}
	}
	checks := []levelStep{
		{"refused app", 0, 403, "ERROR"},
		{"unknown app", 0, 400, "ERROR"},
		{"over the rate limit", 0, 429, "ERROR"},
		{"first 5xx, a refusal long before", 601, 500, "INFO"},
		{"answered in an outage", 30, 200, ""},
		{"5xx for under a minute", 20, 500, "INFO"},
		{"5xx for over a minute, others answered", 15, 500, "ERROR"},
		{"caller gone in an outage", 0, callerGone, "INFO"},
		{"refused in an outage", 0, 403, "ERROR"},
		{"5xx after a refusal", 0, 500, "ERROR"},
		{"answered", 0, 200, ""},
		{"5xx ten minutes after the last, answered between", 601, 500, "INFO"},
		{"visitor without a session", 0, noSession, ""},
		{"5xx ten minutes after the last, none answered", 601, 500, "ERROR"},
		{"answered again", 0, 200, ""},
		{"first of one every 90 seconds", 601, 500, "INFO"},
		{"answered after the first", 0, 200, ""},
		{"second of one every 90 seconds", 90, 500, "ERROR"},
		{"answered after the second", 0, 200, ""},
		{"third of one every 90 seconds", 90, 500, "ERROR"},
		{"answered after the third", 0, 200, ""},
		{"first of one an hour", 3600, 500, "INFO"},
		{"answered in the first hour", 0, 200, ""},
		{"second of one an hour", 3600, 500, "INFO"},
		{"answered in the second hour", 0, 200, ""},
		{"third of one an hour", 3600, 500, "INFO"},
		{"answered in the third hour", 0, 200, ""},
		{"timeout", 601, neverAnswered, "INFO"},
		{"network failure", 0, hungUp, "INFO"},
		{"answered at last", 0, 200, ""},
	}
	signOuts := []levelStep{
		{"first 5xx", 601, 500, "INFO"},
		{"refused", 0, 403, "ERROR"},
		{"signed out", 0, 200, ""},
		{"5xx for over a minute, a sign-out between", 61, 500, "ERROR"},
	}
	for _, kind := range []struct {
		name    string
		handler http.Handler
		steps   []levelStep
	}{{"auth", Auth()(next), checks}, {"mcp", MCP()(next), checks}, {"logout", http.HandlerFunc(Logout), signOuts}} {
		for _, step := range kind.steps {
			if step.does == noSession && kind.name == "mcp" {
				continue
			}
			if !outage.since.IsZero() {
				outage.since, outage.lastFailure = outage.since.Add(-step.seconds*time.Second), outage.lastFailure.Add(-step.seconds*time.Second)
			}
			does.Store(int64(step.does))
			method, cookie := "GET", "__Host-"+sessionCookie+"="+testToken
			if kind.name == "logout" {
				method = "POST"
			}
			if step.does == noSession {
				cookie = ""
			}
			r := appRequest(method, "https://app.example.com/", "Cookie", cookie, "Sec-Fetch-Site", "same-origin")
			if step.does == callerGone {
				ctx, leave := context.WithCancel(r.Context())
				leave()
				r = r.WithContext(ctx)
			}
			lines.Reset()
			serve(kind.handler, r)
			if got := lines.String(); (step.level == "") != (got == "") || !strings.Contains(got, step.level) {
				t.Errorf("%s, %s: logged %q, want level %q", kind.name, step.name, got, step.level)
			}
		}
	}
}

func TestLevelsOfWhatAStrangerCanCauseAndOfDeletionsLeft(t *testing.T) {
	lines := logSteps(t)
	answer = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }
	serve(Auth()(http.NotFoundHandler()), appRequest("GET", "http://localhost:3000/", "Cookie", codeCookie+"="+strings.Repeat("a", 64)))
	if got := lines.String(); !strings.Contains(got, `"level":"INFO","msg":"stackure: localhost sign-in failed"`) {
		t.Errorf("localhost sign-in logged %q, want level INFO", got)
	}
	lines.Reset()
	notDeleted(errors.New("failed"))
	if got := lines.String(); !strings.Contains(got, `"level":"ERROR"`) {
		t.Errorf("an organization not deleted logged %q, want level ERROR", got)
	}
	lines.Reset()
	logFailedCall(appRequest("GET", "/"), "stackure: verification error", newErr("validation", 0, "failed"))
	if got := lines.String(); !strings.Contains(got, `"level":"ERROR"`) {
		t.Errorf("an app ID that is not set logged %q, want level ERROR", got)
	}
}

func TestChecksFailAndRecoverAtOnce(t *testing.T) {
	logSteps(t)
	slog.SetDefault(slog.New(slog.DiscardHandler))
	var checks sync.WaitGroup
	for range 50 {
		checks.Go(func() { noteFailedCheck() })
		checks.Go(noteAnsweredCheck)
	}
	checks.Wait()
}
