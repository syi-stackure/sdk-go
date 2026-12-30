package stackure

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

var checksFailingSince atomic.Pointer[time.Time]

type contextKey struct{}

var userContextKey = contextKey{}

func UserFromContext(ctx context.Context) *User {
	user, _ := ctx.Value(userContextKey).(*User)
	return user
}

func isHTTPS(r *http.Request) bool {
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	proto = strings.ToLower(strings.TrimSpace(proto))
	return r.TLS != nil || proto == "https" || proto == "wss"
}

func Verify(r *http.Request) *VerifyResult {
	result, _ := check(r, nil)
	return result
}

func check(r *http.Request, dev *devSignIn) (*VerifyResult, bool) {
	session, err := validate(sessionToken(r), r, dev)
	if err != nil {
		return &VerifyResult{Error: verifyFailed(r, err)}, false
	}

	if !session.Authenticated || session.User == nil {
		return &VerifyResult{Error: &VerifyError{
			Code:      401,
			Message:   "Valid authentication required",
			SignInURL: session.SignInURL,
		}}, false
	}

	return &VerifyResult{Authenticated: true, User: session.User}, session.Renewed
}

func ValidateSession(r *http.Request) (*Session, error) {
	v, err := validate(sessionToken(r), r, nil)
	if err != nil {
		return nil, err
	}
	return &v.Session, nil
}

func validate(tok string, r *http.Request, dev *devSignIn) (*validated, error) {
	v, err := validateToken(tok, r, dev)
	if err != nil {
		return nil, err
	}
	noteEvents(v.EventsWaiting)
	return v, nil
}

func logCheckError(r *http.Request, err error) {
	level := slog.LevelInfo
	var se *StackureError
	switch {
	case r.Context().Err() == context.Canceled:
	case errors.As(err, &se) && (se.Code == "validation" || se.StatusCode/100 == 4):
		level = slog.LevelError
	default:
		now := time.Now()
		checksFailingSince.CompareAndSwap(nil, &now)
		if since := checksFailingSince.Load(); since != nil && now.Sub(*since) > maxCheckOutage {
			level = slog.LevelError
		}
	}
	slog.Log(r.Context(), level, "stackure: verification error", "error", err)
}

func verifyFailed(r *http.Request, err error) *VerifyError {
	logCheckError(r, err)
	return &VerifyError{Code: 500, Message: "Authentication verification failed"}
}

func wantsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

func isPageVisit(r *http.Request) bool {
	dest := r.Header.Get("Sec-Fetch-Dest")
	return r.Method == http.MethodGet && wantsHTML(r) && (dest == "" || dest == "document")
}

func failurePage(message string) string {
	return baseURL() + signInPage + "?state=error&message=" + message
}

func handoffForm(r *http.Request, local bool) url.Values {
	if r.Method != http.MethodPost {
		return nil
	}
	if o := r.Header.Get("Origin"); o != origin() && (!local || o != "null") {
		return nil
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxHandoffBody+1))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), r.Body))
	if len(b) > maxHandoffBody {
		return nil
	}
	v, err := url.ParseQuery(string(b))
	if err != nil {
		return nil
	}
	return v
}

func cookieName(r *http.Request, name string) string {
	if isHTTPS(r) {
		return "__Host-" + name
	}
	return name
}

func setCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(r, name),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func adoptToken(w http.ResponseWriter, r *http.Request, form url.Values) bool {
	tok := form.Get(tokenParam)
	if tok == "" || r.Header.Get("Origin") != origin() {
		return false
	}
	s, err := validate(tok, r, nil)
	if err != nil {
		refuse(w, r, verifyFailed(r, err))
		return true
	}
	if !s.Authenticated {
		return false
	}

	setCookie(w, r, sessionCookie, tok, sessionCookieMaxAge)
	http.Redirect(w, r, ownPath(r), http.StatusSeeOther)
	return true
}

func newVerifier() string {
	b := make([]byte, verifierBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newDevSignIn(r *http.Request, verifier string) *devSignIn {
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	sum := sha256.Sum256([]byte(verifier))
	return &devSignIn{
		url:       scheme + "://" + r.Host + ownPath(r),
		challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
	}
}

func stashCode(w http.ResponseWriter, r *http.Request, form url.Values) bool {
	code := form.Get(codeParam)
	if !codeRegex.MatchString(code) {
		return false
	}

	setCookie(w, r, codeCookie, code, codeMaxAge)
	http.Redirect(w, r, ownPath(r), http.StatusSeeOther)
	return true
}

func redeemCode(w http.ResponseWriter, r *http.Request) bool {
	code := cookie(r, codeCookie)
	if code == "" {
		return false
	}
	setCookie(w, r, codeCookie, "", -1)
	setCookie(w, r, verifierCookie, "", -1)

	tok, err := exchangeCode(code, cookie(r, verifierCookie), r)
	if err != nil {
		log.Printf("stackure: localhost sign-in failed: %v", err)
		if wantsHTML(r) {
			http.Redirect(w, r, failurePage("localhostFailed"), http.StatusSeeOther)
		} else {
			deny(w, http.StatusUnauthorized, "localhost sign-in failed, reload to try again")
		}
		return true
	}

	setCookie(w, r, sessionCookie, tok, sessionCookieMaxAge)
	http.Redirect(w, r, ownPath(r), http.StatusSeeOther)
	return true
}

func ownPath(r *http.Request) string {
	p := r.RequestURI
	if !strings.HasPrefix(p, "/") {
		p = r.URL.RequestURI()
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return "/"
	}
	return p
}

func returnPath(p string) string {
	p, query, _ := strings.Cut(p, "?")
	kept := slices.DeleteFunc(strings.Split(query, "&"), func(s string) bool { return strings.HasPrefix(s, tokenParam+"=") })
	if query = strings.Join(kept, "&"); query != "" {
		p += "?" + query
	}
	if !returnRegex.MatchString(p) || len(url.QueryEscape(p)) > maxReturn {
		return ""
	}
	return p
}

func keepReturn(w http.ResponseWriter, r *http.Request) {
	maxAge := returnMaxAge
	to := returnPath(ownPath(r))
	if to == "" {
		maxAge = -1
	}
	setCookie(w, r, returnCookie, url.QueryEscape(to), maxAge)
}

func takeReturn(w http.ResponseWriter, r *http.Request) string {
	kept := cookie(r, returnCookie)
	if kept == "" || !isPageVisit(r) {
		return ""
	}
	setCookie(w, r, returnCookie, "", -1)
	to, _ := url.QueryUnescape(kept)
	if to = returnPath(to); to == returnPath(ownPath(r)) {
		return ""
	}
	return to
}

func Auth() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if answerKnock(w, r) {
				return
			}
			local := isLoopback(r)
			form := handoffForm(r, local)
			if adoptToken(w, r, form) {
				return
			}
			if local && (stashCode(w, r, form) || redeemCode(w, r)) {
				return
			}

			var verifier string
			var dev *devSignIn
			if local {
				verifier = newVerifier()
				dev = newDevSignIn(r, verifier)
			}
			result, renewed := check(r, dev)

			if !result.Authenticated && result.Error != nil {
				if result.Error.Code == 401 && wantsHTML(r) && result.Error.SignInURL != "" {
					if local {
						setCookie(w, r, verifierCookie, verifier, verifierMaxAge)
					} else if isPageVisit(r) {
						keepReturn(w, r)
					}
					http.Redirect(w, r, result.Error.SignInURL, http.StatusFound)
					return
				}

				refuse(w, r, result.Error)
				return
			}

			if renewed {
				setCookie(w, r, sessionCookie, sessionToken(r), sessionCookieMaxAge)
			}
			if to := takeReturn(w, r); to != "" {
				w.Header().Set("Location", to)
				w.WriteHeader(http.StatusSeeOther)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userContextKey, result.User)))
		})
	}
}

func refuse(w http.ResponseWriter, r *http.Request, e *VerifyError) {
	if e.Code == 500 && wantsHTML(r) {
		http.Redirect(w, r, failurePage("appUnavailable"), http.StatusSeeOther)
		return
	}

	label := "Error"
	if e.Code == 401 {
		label = "Unauthorized"
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":       label,
		"message":     e.Message,
		"sign_in_url": e.SignInURL,
	})
}

func deny(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, `{"error":"`+msg+`"}`)
}

func MCP() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if answerKnock(w, r) {
				return
			}
			session, err := validateMCP(r)
			if err != nil {
				logCheckError(r, err)
				deny(w, http.StatusServiceUnavailable, "unavailable")
				return
			}
			noteEvents(session.EventsWaiting)

			if !session.Authenticated || session.User == nil {
				challenge := session.WWWAuthenticate
				if challenge == "" {
					challenge = "Bearer"
				}
				w.Header().Set("WWW-Authenticate", challenge)
				deny(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userContextKey, session.User)))
		})
	}
}

func sameOriginPost(r *http.Request) bool {
	h := r.Header
	site := h.Values("Sec-Fetch-Site")
	if r.Method != http.MethodPost || len(site) > 1 || len(h.Values("Origin")) > 1 || len(h.Values("Host")) > 1 {
		return false
	}
	if len(site) == 1 {
		return site[0] == "same-origin"
	}
	u, err := url.Parse(h.Get("Origin"))
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) && (u.Scheme == "https" || !isHTTPS(r))
}

func Logout(w http.ResponseWriter, r *http.Request) {
	if !sameOriginPost(r) {
		http.Redirect(w, r, baseURL()+signOutPage, http.StatusSeeOther)
		return
	}
	dest := baseURL() + homePage
	if tok := sessionToken(r); uuidRegex.MatchString(tok) {
		st, b, err := request(context.WithoutCancel(r.Context()), http.MethodPost, signOutPath, callOpts{bearer: tok, noBody: true, ua: r.UserAgent(), ip: clientIP(r)})
		if err != nil || st/100 != 2 {
			if err == nil {
				err = handleResponse(st, b, nil)
			}
			log.Printf("stackure: sign-out error: %v", err)
			dest = baseURL() + signOutPage
		}
	}
	setCookie(w, r, sessionCookie, "", -1)
	http.Redirect(w, r, dest, http.StatusSeeOther)
}
