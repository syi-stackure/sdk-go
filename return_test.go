package stackure

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const (
	deepPage      = "/app/orders?a=1&b=%3B%2F"
	clearedReturn = "__Host-stackure_return=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
)

func send(t *testing.T, method, target, body string, header map[string]string) *http.Response {
	t.Helper()
	validateBody = authenticated + `}`
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = "app.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Accept", pageAccept)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	http.StripPrefix("/app", Auth()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))).ServeHTTP(rec, req)
	return rec.Result()
}

func signedIn(kept string) map[string]string {
	return map[string]string{"Cookie": "__Host-" + sessionCookie + "=" + testToken + "; __Host-stackure_return=" + kept}
}

func expect(t *testing.T, res *http.Response, status int, location string, cookies ...string) {
	t.Helper()
	if got := res.Header["Set-Cookie"]; res.StatusCode != status || res.Header.Get("Location") != location || !slices.Equal(got, cookies) {
		t.Fatalf("got %d %q %q, want %d %q %q", res.StatusCode, res.Header.Get("Location"), got, status, location, cookies)
	}
}

func TestAuthReturnsToPageThatStartedSignInOnce(t *testing.T) {
	kept := url.QueryEscape(deepPage)
	res := send(t, "GET", "/app/orders?a=1&session_token="+testToken+"&b=%3B%2F", "", nil)
	expect(t, res, http.StatusFound, signInURL(), "__Host-stackure_return="+kept+"; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax")

	res = send(t, "POST", "/app/", "session_token="+testToken, map[string]string{"Origin": origin(), "Content-Type": "application/x-www-form-urlencoded"})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/app/" {
		t.Fatalf("got %d %q, want 303 to /app/", res.StatusCode, res.Header.Get("Location"))
	}

	expect(t, send(t, "GET", "/app/", "", signedIn(kept)), http.StatusSeeOther, deepPage, clearedReturn)
	expect(t, send(t, "GET", deepPage, "", signedIn(kept)), http.StatusOK, "", clearedReturn)
}

func TestAuthReturnsOnlyToPathOfTheApp(t *testing.T) {
	for _, bad := range []string{"//evil.example", `/\evil.example`, "/\t/evil.example", "https://evil.example", "/" + strings.Repeat("a", 2048)} {
		expect(t, send(t, "GET", "/app/", "", signedIn(url.QueryEscape(bad))), http.StatusOK, "", clearedReturn)
	}
	expect(t, send(t, "GET", "/app/", "", signedIn("%")), http.StatusOK, "", clearedReturn)
	dotted := `/./\evil.example`
	expect(t, send(t, "GET", "/app/", "", signedIn(url.QueryEscape(dotted))), http.StatusSeeOther, dotted, clearedReturn)
}

func TestAuthKeepsOnlyPageVisits(t *testing.T) {
	for _, header := range []map[string]string{{"Sec-Fetch-Dest": "empty"}, {"Sec-Fetch-Dest": "iframe"}} {
		expect(t, send(t, "GET", deepPage, "", header), http.StatusFound, signInURL())
	}
	expect(t, send(t, "POST", deepPage, "", nil), http.StatusFound, signInURL())
	if res := send(t, "GET", deepPage, "", map[string]string{"Accept": "application/json"}); len(res.Cookies()) != 0 {
		t.Fatalf("got cookies %v for an API call, want none", res.Cookies())
	}
	expect(t, send(t, "GET", "/app/"+strings.Repeat("a", 2048), "", nil), http.StatusFound, signInURL(), clearedReturn)

	call := signedIn(url.QueryEscape(deepPage))
	call["Accept"] = "application/json"
	expect(t, send(t, "GET", "/app/", "", call), http.StatusOK, "")
}
