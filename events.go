package stackure

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type orgClosedFunc func(ctx context.Context, accountID string) error

// As long as Stackure holds an event for the app that took it
var deleteWait = 5 * time.Minute

var (
	orgClosed atomic.Pointer[orgClosedFunc]
	draining  = make(chan struct{}, 1)
	deleting  sync.Map
	unhandled atomic.Bool
)

type appEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		AccountID string `json:"account_id"`
	} `json:"data"`
}

type appEvents struct {
	Events []appEvent `json:"events"`
	More   bool       `json:"more"`
}

func OnOrgClosed(fn func(ctx context.Context, accountID string) error) {
	f := orgClosedFunc(fn)
	orgClosed.Store(&f)
	drainEvents()
}

func noteEvents(waiting int) {
	if waiting > 0 && handled() {
		drainEvents()
	}
}

func handled() bool {
	if orgClosed.Load() == nil {
		if unhandled.CompareAndSwap(false, true) {
			log.Print("stackure: closed organizations are waiting for this app to delete their data. Register stackure.OnOrgClosed to delete it.")
		}
		return false
	}
	return true
}

func drainEvents() {
	if orgClosed.Load() == nil {
		return
	}
	select {
	case draining <- struct{}{}:
		go drain()
	default:
	}
}

func drain() bool {
	defer func() { <-draining }()
	return processEvents(context.Background(), *orgClosed.Load())
}

// A knock is Stackure saying that events wait. A drain already running may have missed them, so it runs another, unless
// the sender hangs up first. Once started, the drain carries on without the sender.
func answerKnock(w http.ResponseWriter, r *http.Request) bool {
	signature := r.Header.Get("Stackure-Signature")
	if r.Method != http.MethodPost || signature == "" {
		return false
	}
	if !signedNow(signature) {
		deny(w, http.StatusUnauthorized, "invalid signature")
		return true
	}
	if handled() {
		select {
		case draining <- struct{}{}:
			if drain() {
				w.WriteHeader(http.StatusNoContent)
				return true
			}
		case <-r.Context().Done():
		}
	}
	deny(w, http.StatusServiceUnavailable, "closed organizations not deleted yet")
	return true
}

func signedNow(signature string) bool {
	id, idErr := appID()
	secret, secretErr := appSecret()
	sent, signatures, _ := strings.Cut(signature, ",")
	at, isTime := strings.CutPrefix(sent, "t=")
	seconds, err := strconv.ParseInt(at, 10, 64)
	if idErr != nil || secretErr != nil || !isTime || err != nil || time.Since(time.Unix(seconds, 0)).Abs() > maxKnockAge {
		return false
	}
	mac := hmac.New(sha256.New, fmt.Appendf(nil, "%x", sha256.Sum256([]byte(secret))))
	_, _ = io.WriteString(mac, at+"."+id)
	want := []byte("v1=" + hex.EncodeToString(mac.Sum(nil)))
	for one := range strings.SplitSeq(signatures, ",") {
		if hmac.Equal([]byte(one), want) {
			return true
		}
	}
	return false
}

// One organization that fails or never ends keeps no other waiting: the rest are deleted and acknowledged.
func processEvents(ctx context.Context, fn orgClosedFunc) bool {
	var ack []string
	done := true
	for {
		res, err := takeEvents(ctx, ack, maxEvents)
		if err != nil {
			return notDeleted(err)
		}
		ack = nil
		page := true
		for _, e := range res.Events {
			if e.Type != "org.closed" {
				continue
			}
			if err := deleteOrg(ctx, fn, e); err != nil {
				page = notDeleted(err)
				continue
			}
			ack = append(ack, e.ID)
		}
		done = done && page
		if res.More && (page || len(ack) > 0) {
			continue
		}
		if len(ack) > 0 {
			if _, err := takeEvents(ctx, ack, 0); err != nil {
				return notDeleted(err)
			}
		}
		return done
	}
}

func notDeleted(err error) bool {
	slog.Error("stackure: closed organizations not deleted yet", "error", err)
	return false
}

// A delete still running after deleteWait is left to finish on its own, and to be acknowledged then. Meanwhile it isn't
// started again.
func deleteOrg(ctx context.Context, fn orgClosedFunc, e appEvent) error {
	id := e.Data.AccountID
	if _, runs := deleting.LoadOrStore(id, true); runs {
		return fmt.Errorf("deleting organization %s still runs", id)
	}
	ended := make(chan error, 1)
	go func() {
		err := runOrgClosed(ctx, fn, id)
		deleting.Delete(id)
		ended <- err
	}()
	late := time.NewTimer(deleteWait)
	defer late.Stop()
	select {
	case err := <-ended:
		return err
	case <-late.C:
	}
	go func() {
		err := <-ended
		if err == nil {
			_, err = takeEvents(ctx, []string{e.ID}, 0)
		}
		if err != nil {
			notDeleted(err)
		}
	}()
	return fmt.Errorf("deleting organization %s still runs after %s", id, deleteWait)
}

func runOrgClosed(ctx context.Context, fn orgClosedFunc, accountID string) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("deleting organization %s panicked: %v", accountID, p)
		}
	}()
	if err = fn(ctx, accountID); err != nil {
		err = fmt.Errorf("deleting organization %s: %w", accountID, err)
	}
	return err
}

func takeEvents(ctx context.Context, ack []string, max int) (*appEvents, error) {
	id, err := appID()
	if err != nil {
		return nil, err
	}
	st, b, err := request(ctx, http.MethodPost, eventsPath, callOpts{body: map[string]any{"app_id": id, "ack": ack, "max_events": max}})
	if err != nil {
		return nil, err
	}
	out := &appEvents{}
	if err := handleResponse(st, b, out); err != nil {
		return nil, err
	}
	return out, nil
}
