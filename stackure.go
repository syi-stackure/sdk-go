package stackure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	httpClient          atomic.Pointer[http.Client]
	defaultTransport, _ = http.DefaultTransport.(*http.Transport)
)

var outage struct {
	sync.Mutex
	since, lastFailure time.Time
	answered           bool
}

func noteFailedCheck() bool {
	outage.Lock()
	defer outage.Unlock()
	now := time.Now()
	if outage.since.IsZero() || outage.answered && now.Sub(outage.lastFailure) > maxCheckOutage {
		outage.since = now
	}
	outage.lastFailure, outage.answered = now, false
	return now.Sub(outage.since) > maxCheckOutage
}

func noteAnsweredCheck() {
	outage.Lock()
	defer outage.Unlock()
	outage.answered = true
}

func init() {
	httpClient.Store(&http.Client{
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	})
}

func freshTransport(shared *http.Transport) *http.Transport {
	transport := shared.Clone()
	if transport.TLSNextProto["h2"] != nil {
		transport.TLSNextProto = nil
		transport.ForceAttemptHTTP2 = true
	}
	return transport
}

func renewClient(old *http.Client) *http.Client {
	client := *old
	shared, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		transport := &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true}
		if defaultTransport != nil {
			transport = freshTransport(defaultTransport)
		}
		transport.DisableKeepAlives = true
		client.Transport = transport
		return &client
	}
	client.Transport = freshTransport(shared)
	if httpClient.CompareAndSwap(old, &client) && old.Transport != nil {
		old.CloseIdleConnections()
	}
	return httpClient.Load()
}

type User struct {
	UserID         string `json:"user_id"`
	AccountID      string `json:"account_id"`
	UserEmail      string `json:"user_email"`
	UserFirstName  string `json:"user_first_name"`
	UserLastName   string `json:"user_last_name"`
	UserIsAppAdmin bool   `json:"user_is_app_admin"`
	UserTeams      []Team `json:"user_teams"`
}

type Team struct {
	TeamID   string `json:"team_id"`
	TeamName string `json:"team_name"`
}

type DirectoryUser struct {
	UserID        string `json:"user_id"`
	UserEmail     string `json:"user_email"`
	UserFirstName string `json:"user_first_name"`
	UserLastName  string `json:"user_last_name"`
}

type DirectoryOptions struct {
	Query  string
	Cursor string
	Limit  int
	IDs    []string
}

type DirectoryPage[T any] struct {
	Items      []T
	NextCursor string
	Total      *int
}

type MagicLinkResponse struct {
	Message string `json:"message"`
}

type VerifyError struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	SignInURL string `json:"sign_in_url,omitempty"`
}

type VerifyResult struct {
	Authenticated bool
	User          *User
	Error         *VerifyError
}

type Session struct {
	Authenticated bool   `json:"authenticated"`
	User          *User  `json:"user,omitempty"`
	SignInURL     string `json:"sign_in_url,omitempty"`
}

type validated struct {
	Session
	EventsWaiting int  `json:"events_waiting"`
	Renewed       bool `json:"renewed"`
}

type mcpSession struct {
	validated
	WWWAuthenticate string `json:"www_authenticate"`
}

type devSignIn struct {
	url, challenge string
}

type callOpts struct {
	body    any
	query   url.Values
	cookies []*http.Cookie
	ua, ip  string
	bearer  string
	token   string
	noBody  bool
	header  *http.Header
}

func request(ctx context.Context, method, path string, o callOpts) (int, []byte, error) {
	base, err := requiredBaseURL()
	if err != nil {
		return 0, nil, err
	}
	secret, err := appSecret()
	if err != nil && o.bearer == "" {
		return 0, nil, err
	}
	fullURL := base + path
	if len(o.query) > 0 {
		fullURL += "?" + o.query.Encode()
	}
	var br []byte
	if o.body != nil {
		if br, err = json.Marshal(o.body); err != nil {
			return 0, nil, newErr("network", 0, fmt.Sprintf("failed to marshal request body: %v", err))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	fail := func(err error) (int, []byte, error) {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded || (errors.As(err, &netErr) && netErr.Timeout()) {
			return 0, nil, newErr("timeout", 0, fmt.Sprintf("request timed out after %s", requestTimeout))
		}
		return 0, nil, newErr("network", 0, fmt.Sprintf("network request failed: %v", err))
	}
	client := httpClient.Load()
	for attempt := 0; ; attempt++ {
		hasRetry := method == http.MethodGet && attempt < maxRetries
		tryDeadline := deadline
		if hasRetry {
			tryDeadline = time.Now().Add(time.Until(deadline) / time.Duration(maxRetries-attempt+1))
		}
		tryCtx, cancelTry := context.WithDeadline(ctx, tryDeadline)
		defer cancelTry()
		req, err := http.NewRequestWithContext(tryCtx, method, fullURL, bytes.NewReader(br))
		if err != nil {
			return 0, nil, newErr("network", 0, fmt.Sprintf("failed to create request: %v", err))
		}
		if o.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if o.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+o.bearer)
		}
		if secret != "" {
			req.Header.Set("X-App-Secret", secret)
		}
		if o.token != "" {
			req.Header.Set("Authorization", "Bearer "+o.token)
		}
		if o.ua != "" {
			req.Header.Set("User-Agent", o.ua)
		}
		if o.ip != "" {
			req.Header.Set("Stackure-Client-IP", o.ip)
		}
		for _, c := range o.cookies {
			req.AddCookie(c)
		}
		resp, err := client.Do(req)
		var b []byte
		if err == nil {
			if o.header != nil {
				*o.header = resp.Header
			}
			if !o.noBody {
				b, err = io.ReadAll(resp.Body)
			}
			resp.Body.Close()
			if err == nil && resp.StatusCode < 500 {
				return resp.StatusCode, b, nil
			}
		}
		hung := err != nil && tryCtx.Err() == context.DeadlineExceeded
		retry := hasRetry && ctx.Err() == nil && (hung || time.Until(deadline) > retryDelay)
		if hung || retry {
			client = renewClient(client)
		}
		if !retry {
			if err != nil {
				return fail(err)
			}
			return resp.StatusCode, b, nil
		}
		if hung {
			continue
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(retryDelay):
		}
	}
}

func handleResponse(status int, b []byte, out any) error {
	if status < 200 || status >= 300 {
		txt := string(b)
		if txt == "" {
			txt = "unknown error"
		}
		switch status {
		case 401:
			return newErr("auth", 401, txt)
		case 403:
			return newErr("forbidden", 403, txt)
		}
		return newErr("network", status, fmt.Sprintf("api error (%d): %s", status, txt))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return newErr("network", status, "invalid JSON response from server")
	}
	return nil
}

func clientIP(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func cookie(r *http.Request, name string) string {
	if c, err := r.Cookie(cookieName(r, name)); err == nil {
		return c.Value
	}
	return ""
}

func sessionToken(r *http.Request) string {
	return cookie(r, sessionCookie)
}

func isLoopback(r *http.Request) bool {
	return isLoopbackHost(r.Host)
}

func bearerToken(r *http.Request) string {
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if tok = strings.TrimSpace(tok); strings.EqualFold(scheme, "Bearer") && uuidRegex.MatchString(tok) {
		return tok
	}
	return ""
}

func SendMagicLink(email string) (*MagicLinkResponse, error) {
	if err := validateEmail(email); err != nil {
		return nil, err
	}
	id, err := appID()
	if err != nil {
		return nil, err
	}

	st, b, err := request(context.Background(), http.MethodPost, magicLinkPath, callOpts{body: map[string]string{"user_email": email, "app_id": id}})
	if err != nil {
		return nil, err
	}

	out := &MagicLinkResponse{}
	if err := handleResponse(st, b, out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateToken(tok string, r *http.Request, dev *devSignIn) (*validated, error) {
	id, err := appID()
	if err != nil {
		return nil, err
	}

	if !uuidRegex.MatchString(tok) {
		if dev == nil {
			base, err := requiredBaseURL()
			if err != nil {
				return nil, err
			}
			return &validated{Session: Session{SignInURL: base + signInPage + "?app_id=" + id}}, nil
		}
		tok = ""
	}

	q := url.Values{"app_id": {id}}
	if dev != nil {
		q.Set("return", dev.url)
		q.Set("challenge", dev.challenge)
	}
	out := &validated{}
	if err := getWithSession(r, validatePath, q, tok, nil, out); err != nil {
		return nil, err
	}
	if err := completeSession(&out.Session); err != nil {
		return nil, err
	}
	noteAnsweredCheck()
	return out, nil
}

func exchangeCode(code, verifier string, r *http.Request) (string, error) {
	id, err := appID()
	if err != nil {
		return "", err
	}

	body := map[string]string{"app_id": id, "code": code, "verifier": verifier}
	st, b, err := request(r.Context(), http.MethodPost, exchangePath, callOpts{body: body, ua: r.UserAgent(), ip: clientIP(r)})
	if err != nil {
		return "", err
	}

	var out struct {
		SessionToken string `json:"session_token"`
	}
	if err := handleResponse(st, b, &out); err != nil {
		return "", err
	}
	if !uuidRegex.MatchString(out.SessionToken) {
		return "", newErr("network", st, "invalid exchange response")
	}
	return out.SessionToken, nil
}

func DirectoryUsers(r *http.Request, o DirectoryOptions) (*DirectoryPage[DirectoryUser], error) {
	return directory[DirectoryUser](r, directoryUsersPath, o)
}

func DirectoryTeams(r *http.Request, o DirectoryOptions) (*DirectoryPage[Team], error) {
	return directory[Team](r, directoryTeamsPath, o)
}

func directory[T any](r *http.Request, path string, o DirectoryOptions) (*DirectoryPage[T], error) {
	id, err := appID()
	if err != nil {
		return nil, err
	}

	tok := sessionToken(r)
	if !uuidRegex.MatchString(tok) {
		return nil, newErr("auth", 0, "invalid session")
	}

	q := url.Values{"app_id": {id}}
	if o.Query != "" {
		q.Set("q", o.Query)
	}
	if o.Cursor != "" {
		q.Set("cursor", o.Cursor)
	}
	if o.Limit != 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}
	q["id"] = o.IDs
	var h http.Header
	out := &DirectoryPage[T]{}
	if err := getWithSession(r, path, q, tok, &h, &out.Items); err != nil {
		return nil, err
	}
	out.NextCursor = h.Get("X-Next-Cursor")
	if n, err := strconv.Atoi(h.Get("X-Total-Count")); err == nil {
		out.Total = &n
	}
	return out, nil
}

func getWithSession(r *http.Request, path string, q url.Values, tok string, h *http.Header, out any) error {
	o := callOpts{
		query:  q,
		ua:     r.UserAgent(),
		ip:     clientIP(r),
		header: h,
	}
	if tok != "" {
		o.cookies = []*http.Cookie{{Name: platformCookie, Value: tok}}
	}

	st, b, err := request(r.Context(), http.MethodGet, path, o)
	if err != nil {
		return err
	}
	return handleResponse(st, b, out)
}

func validateMCP(r *http.Request) (*mcpSession, error) {
	id, err := appID()
	if err != nil {
		return nil, err
	}

	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}

	path := r.URL.EscapedPath()
	if u, err := url.ParseRequestURI(r.RequestURI); err == nil && strings.HasPrefix(r.RequestURI, "/") {
		path = u.EscapedPath()
	}

	o := callOpts{
		query: url.Values{"app_id": {id}, "mcp": {scheme + "://" + r.Host + path}},
		ua:    r.UserAgent(),
		ip:    clientIP(r),
		token: bearerToken(r),
	}

	st, b, err := request(r.Context(), http.MethodGet, validatePath, o)
	if err != nil {
		return nil, err
	}

	out := &mcpSession{}
	if err := handleResponse(st, b, out); err != nil {
		return nil, err
	}
	if err := completeSession(&out.Session); err != nil {
		return nil, err
	}
	noteAnsweredCheck()
	return out, nil
}

func completeSession(s *Session) error {
	if s.User == nil {
		return nil
	}
	if s.User.UserID == "" || s.User.AccountID == "" || s.User.UserEmail == "" {
		return newErr("network", 0, "unexpected user payload format")
	}
	if s.User.UserTeams == nil {
		s.User.UserTeams = []Team{}
	}
	return nil
}
