package stackure

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func answerWith(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, n int32)) *atomic.Int32 {
	t.Helper()
	var requests atomic.Int32
	answer = func(w http.ResponseWriter, r *http.Request) { handler(w, r, requests.Add(1)) }
	t.Cleanup(func() { answer = nil })
	return &requests
}

func hang(r *http.Request) { <-r.Context().Done() }

func checkSession(t *testing.T) error {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-" + sessionCookie, Value: testToken})
	start := time.Now()
	session, err := ValidateSession(req)
	if took := time.Since(start); took > requestTimeout+300*time.Millisecond {
		t.Fatalf("took %s", took)
	}
	if err == nil && !session.Authenticated {
		t.Fatalf("got %+v, want authenticated", session)
	}
	return err
}

func wantTimeout(t *testing.T, err error) {
	t.Helper()
	var se *StackureError
	if !errors.As(err, &se) || se.Code != "timeout" {
		t.Fatalf("got error %v, want a timeout", err)
	}
}

func TestSessionCheckIsAnsweredBySecondTryWhenFirstHangs(t *testing.T) {
	requests := answerWith(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		if n == 1 {
			hang(r)
			return
		}
		_, _ = w.Write([]byte(authenticated + "}"))
	})
	if err := checkSession(t); err != nil || requests.Load() != 2 {
		t.Fatalf("got error %v after %d requests, want an answer after 2", err, requests.Load())
	}
}

func TestSessionCheckIsAnsweredBySecondTryWhenFirstBodyNeverEnds(t *testing.T) {
	answerWith(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		if n == 1 {
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			hang(r)
			return
		}
		_, _ = w.Write([]byte(authenticated + "}"))
	})
	if err := checkSession(t); err != nil {
		t.Fatal(err)
	}
}

func TestSessionCheckIsAnsweredOnNewConnectionWhenPooledOnesAreSilent(t *testing.T) {
	var connections sync.Map
	var silence atomic.Bool
	answerWith(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		if r.ProtoMajor != 2 {
			t.Errorf("got %s, want HTTP/2", r.Proto)
		}
		if !silence.Load() {
			connections.Store(r.RemoteAddr, true)
		} else if _, silent := connections.Load(r.RemoteAddr); silent {
			hang(r)
			return
		}
		_, _ = w.Write([]byte(authenticated + "}"))
	})
	hangOnce := func(call func()) {
		connections.Clear()
		silence.Store(false)
		if err := checkSession(t); err != nil {
			t.Fatal(err)
		}
		silence.Store(true)
		call()
		start := time.Now()
		if err := checkSession(t); err != nil {
			t.Fatal(err)
		}
		if _, err := SendMagicLink("user@example.com"); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > requestTimeout/4 {
			t.Fatalf("calls after the hung one took %s", took)
		}
	}
	hangOnce(func() {
		if err := checkSession(t); err != nil {
			t.Fatal(err)
		}
	})
	hangOnce(func() {
		_, err := SendMagicLink("user@example.com")
		wantTimeout(t, err)
	})
}

func TestSessionCheckNeverAnsweredTimesOut(t *testing.T) {
	requests := answerWith(t, func(_ http.ResponseWriter, r *http.Request, _ int32) { hang(r) })
	wantTimeout(t, checkSession(t))
	if requests.Load() != 2 {
		t.Fatalf("got %d requests, want 2", requests.Load())
	}
}

func TestMagicLinkNeverAnsweredIsSentOnce(t *testing.T) {
	requests := answerWith(t, func(_ http.ResponseWriter, r *http.Request, _ int32) { hang(r) })
	_, err := SendMagicLink("user@example.com")
	wantTimeout(t, err)
	if requests.Load() != 1 {
		t.Fatalf("got %d requests, want 1", requests.Load())
	}
}

type wrappedTransport struct{ http.RoundTripper }

func TestSessionCheckIsAnsweredOnNewConnectionWhenAppWrapsDefaultTransport(t *testing.T) {
	plain, client := http.DefaultTransport, httpClient.Load()
	shared := *client
	shared.Transport = nil
	httpClient.Store(&shared)
	http.DefaultTransport = wrappedTransport{plain}
	t.Cleanup(func() {
		http.DefaultTransport = plain
		httpClient.Store(client)
	})
	var connections sync.Map
	var silence atomic.Bool
	answerWith(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
		if !silence.Load() {
			connections.Store(r.RemoteAddr, true)
		} else if _, silent := connections.Load(r.RemoteAddr); silent {
			hang(r)
			return
		}
		_, _ = w.Write([]byte(authenticated + "}"))
	})
	for range 2 {
		if err := checkSession(t); err != nil {
			t.Fatal(err)
		}
		silence.Store(true)
	}
	if httpClient.Load() != &shared {
		t.Fatal("later calls no longer go through the app's transport")
	}
}

type deadPool struct{}

func (deadPool) RoundTrip(r *http.Request) (*http.Response, error) {
	hang(r)
	return nil, r.Context().Err()
}

func TestSessionCheckIsAnsweredOnNewConnectionWhenAppSetsItsOwnHTTP2Pool(t *testing.T) {
	plain, client, initial := http.DefaultTransport, httpClient.Load(), defaultTransport
	t.Cleanup(func() {
		http.DefaultTransport, defaultTransport = plain, initial
		httpClient.Store(client)
	})
	own := plain.(*http.Transport).Clone()
	own.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{
		"h2": func(string, *tls.Conn) http.RoundTripper { return deadPool{} },
	}
	defaultTransport = own
	for _, transport := range []http.RoundTripper{own, wrappedTransport{own}} {
		http.DefaultTransport = transport
		shared := *client
		shared.Transport = nil
		httpClient.Store(&shared)
		requests := answerWith(t, func(w http.ResponseWriter, r *http.Request, _ int32) {
			if r.ProtoMajor != 2 {
				t.Errorf("got %s, want HTTP/2", r.Proto)
			}
			_, _ = w.Write([]byte(authenticated + "}"))
		})
		if err := checkSession(t); err != nil || requests.Load() != 1 {
			t.Fatalf("got error %v after %d requests, want an answer to the second try", err, requests.Load())
		}
	}
}
