package stackure

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func signedKnock(secret string, at time.Time) string { return signedFor(testToken, secret, at) }

func signedFor(app, secret string, at time.Time) string {
	key := sha256.Sum256([]byte(secret))
	mac := hmac.New(sha256.New, []byte(hex.EncodeToString(key[:])))
	fmt.Fprintf(mac, "%d.%s", at.Unix(), app)
	return hex.EncodeToString(mac.Sum(nil))
}

func knock(secrets ...string) string {
	now := time.Now()
	s := fmt.Sprintf("t=%d", now.Unix())
	for _, secret := range secrets {
		s += ",v1=" + signedKnock(secret, now)
	}
	return s
}

// Holds these organizations until they are acknowledged, as Stackure does
func queueClosed(t *testing.T, ids ...string) (left *[]string, calls *int) {
	left, calls = &ids, new(int)
	answer = func(w http.ResponseWriter, r *http.Request) {
		*calls++
		var in struct {
			Ack []string `json:"ack"`
			Max int      `json:"max_events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		*left = slices.DeleteFunc(*left, func(id string) bool { return slices.Contains(in.Ack, id) })
		var events []string
		for _, id := range *left {
			if in.Max > 0 {
				events = append(events, `{"id":"`+id+`","type":"org.closed","data":{"account_id":"`+id+`"}}`)
			}
		}
		_, _ = io.WriteString(w, `{"events":[`+strings.Join(events, ",")+`]}`)
	}
	t.Cleanup(func() {
		answer = nil
		orgClosed.Store(nil)
		unhandled.Store(false)
	})
	return left, calls
}

func TestKnockDeletesClosedOrganizationsBeforeAnswering(t *testing.T) {
	csrf := http.NewCrossOriginProtection()
	for name, protect := range map[string]func(http.Handler) http.Handler{
		"Auth": Auth(), "MCP": MCP(),
		"Auth inside a CSRF check":  func(h http.Handler) http.Handler { return csrf.Handler(Auth()(h)) },
		"Auth outside a CSRF check": func(h http.Handler) http.Handler { return Auth()(csrf.Handler(h)) },
	} {
		left, calls := queueClosed(t, "bad", "good", "last")
		var deleted []string
		fails := true
		f := orgClosedFunc(func(_ context.Context, id string) error {
			deleted = append(deleted, id)
			if id == "bad" && fails {
				return errors.New("not deleted")
			}
			return nil
		})
		orgClosed.Store(&f)
		send := func(signature string) int {
			r := appRequest("POST", "https://app.example.com/", "Stackure-Signature", signature)
			r.Header.Del("Cookie")
			return serve(protect(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s: a knock reached the app", name) })), r).StatusCode
		}

		if got := send(knock("secret")); got != 503 || !slices.Equal(*left, []string{"bad"}) {
			t.Errorf("%s: a failing delete must answer 503, stay queued and keep no other waiting: %d, left %v", name, got, *left)
		}
		fails = false
		if got := send(knock("next", "secret")); got != 204 || len(*left) != 0 {
			t.Errorf("%s: sent again, signed with both secrets of a change, it must finish: %d, left %v", name, got, *left)
		}
		if got := send(knock("secret")); got != 204 || strings.Join(deleted, ",") != "bad,good,last,bad" {
			t.Errorf("%s: a replay must delete nothing more: %d, deleted %v", name, got, deleted)
		}

		*calls = 0
		old, soon := time.Now().Add(-6*time.Minute), time.Now().Add(6*time.Minute)
		good := knock("secret")
		for _, bad := range []string{
			knock("wrong"), knock(), "x", "t=,v1=", good + "0", "t=1" + good[2:], strings.Replace(good, "v1=", "v0=", 1),
			fmt.Sprintf("t=%d,v1=%s", old.Unix(), signedKnock("secret", old)),
			fmt.Sprintf("t=%d,v1=%s", soon.Unix(), signedKnock("secret", soon)),
		} {
			if got := send(bad); got != 401 {
				t.Errorf("%s: %q answered %d", name, bad, got)
			}
		}
		if *calls != 0 {
			t.Errorf("%s: a bad signature must cost no call to Stackure, made %d", name, *calls)
		}

		orgClosed.Store(nil)
		if got := send(good); got != 503 || *calls != 0 {
			t.Errorf("%s: an app with no delete function must say it isn't done: %d", name, got)
		}
	}
}

func TestKnockDuringADrainRunsAnother(t *testing.T) {
	left, _ := queueClosed(t, "first")
	f := orgClosedFunc(func(context.Context, string) error { return nil })
	orgClosed.Store(&f)
	draining <- struct{}{}
	done := make(chan int)
	go func() {
		done <- serve(Auth()(http.NotFoundHandler()), appRequest("POST", "/", "Stackure-Signature", knock("secret"))).StatusCode
	}()
	select {
	case <-done:
		t.Error("answered before the drain that was running ended")
	case <-time.After(50 * time.Millisecond):
	}
	<-draining
	if got := <-done; got != 204 || len(*left) != 0 {
		t.Errorf("got %d, left %v", got, *left)
	}
}

func TestSignatureMatchesStackures(t *testing.T) {
	// The platform's test holds the same value
	if got := signedKnock("secret", time.Unix(1767225600, 0)); got != "2c2fed32b8ea9694f1d558733eb48c771ea9f6eea37e12910db2188118ae3c3c" {
		t.Error(got)
	}
}

func sendKnock(ctx context.Context) int {
	r := appRequest("POST", "/", "Stackure-Signature", knock("secret"))
	return serve(Auth()(http.NotFoundHandler()), r.WithContext(ctx)).StatusCode
}

func TestAnswerWaitsForASlowDeleteWhichOutlivesItsSender(t *testing.T) {
	left, _ := queueClosed(t, "slow")
	started, finish := make(chan struct{}), make(chan struct{})
	f := orgClosedFunc(func(ctx context.Context, _ string) error {
		close(started)
		<-finish
		return ctx.Err()
	})
	orgClosed.Store(&f)
	ctx, hangUp := context.WithCancel(t.Context())
	answered := make(chan int, 1)
	go func() { answered <- sendKnock(ctx) }()
	<-started
	hangUp()
	select {
	case got := <-answered:
		t.Errorf("answered %d before the delete was done", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(finish)
	if got := <-answered; got != 204 || len(*left) != 0 {
		t.Errorf("the delete must finish: %d, left %v", got, *left)
	}
}

func TestDeleteThatNeverReturnsHoldsUpNoOther(t *testing.T) {
	left, _ := queueClosed(t, "never", "good")
	take, taken := answer, make(chan struct{}, 9)
	answer = func(w http.ResponseWriter, r *http.Request) { take(w, r); taken <- struct{}{} }
	var said strings.Builder
	log.SetOutput(&said)
	was := deleteWait
	deleteWait = 50 * time.Millisecond
	t.Cleanup(func() { log.SetOutput(os.Stderr); deleteWait = was })
	finish := make(chan struct{})
	deleted := make(chan string, 9)
	f := orgClosedFunc(func(_ context.Context, id string) error {
		deleted <- id
		if id == "never" {
			<-finish
		}
		return nil
	})
	orgClosed.Store(&f)
	for range 2 {
		said.Reset()
		if got := sendKnock(t.Context()); got != 503 || !slices.Equal(*left, []string{"never"}) {
			t.Errorf("got %d, left %v", got, *left)
		}
		if strings.Count(said.String(), "not deleted yet") != 1 || !strings.Contains(said.String(), "organization never still runs") {
			t.Errorf("said %q", said.String())
		}
	}
	if len(deleted) != 2 {
		t.Errorf("a delete that still runs was started again: %d calls", len(deleted))
	}
	close(finish)
	for range 4 { // take, acknowledge the good one, take, acknowledge the late one
		<-taken
	}
	if len(*left) != 0 {
		t.Errorf("a late end must be acknowledged, left %v", *left)
	}
}

func TestKnocksWhoseSendersHangUpLeaveNothingWaiting(t *testing.T) {
	queueClosed(t)
	f := orgClosedFunc(func(context.Context, string) error { return nil })
	orgClosed.Store(&f)
	draining <- struct{}{}
	defer func() { <-draining }()
	ctx, hangUp := context.WithCancel(t.Context())
	answered := make(chan int)
	for range 20 {
		go func() { answered <- sendKnock(ctx) }()
	}
	hangUp()
	for range 20 {
		if got := <-answered; got != 503 {
			t.Errorf("got %d", got)
		}
	}
}

func TestAppIDInCapitalsChecksTheSameSignature(t *testing.T) {
	const app = "abcdef11-1111-4111-8111-111111111111"
	t.Setenv("STACKURE_APP_ID", strings.ToUpper(app))
	loadEnvironment = sync.OnceValue(readEnvironment)
	t.Cleanup(func() { loadEnvironment = sync.OnceValue(readEnvironment) })
	now := time.Now()
	if !signedNow(fmt.Sprintf("t=%d,v1=%s", now.Unix(), signedFor(app, "secret", now))) {
		t.Error("refused")
	}
}
