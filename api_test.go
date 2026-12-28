package stackure

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

type apiCall struct{ line, authorization, body string }

func answerAPI(t *testing.T, status int, body string, header ...string) *[]apiCall {
	t.Helper()
	var calls []apiCall
	answer = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, apiCall{r.Method + " " + r.URL.RequestURI(), r.Header.Get("Authorization"), string(b)})
		for i := 0; i < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	t.Cleanup(func() { answer = nil })
	return &calls
}

func appRequest(method, target string, header ...string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Cookie", "__Host-stackure_session="+testToken)
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	return r
}

func serve(h http.Handler, r *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result()
}

func TestDirectoryPageKeepsPeopleCursorAndTotal(t *testing.T) {
	answerAPI(t, 200, `[{"user_id":"u1","user_email":"user@example.com"}]`, "X-Next-Cursor", "next", "X-Total-Count", "7")
	page, err := DirectoryUsers(appRequest("GET", "https://app.example.com/"), DirectoryOptions{})
	if err != nil || len(page.Items) != 1 || page.Items[0].UserID != "u1" || page.NextCursor != "next" || page.Total == nil || *page.Total != 7 {
		t.Fatalf("got %+v, %v", page, err)
	}
}

func signOut(r *http.Request) (string, []string) {
	res := serve(http.HandlerFunc(Logout), r)
	return res.Header.Get("Location"), res.Header["Set-Cookie"]
}

const clearedSession = "__Host-stackure_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"

func TestLogoutEndsSessionAndClearsCookie(t *testing.T) {
	calls := answerAPI(t, 204, "")
	to, cookies := signOut(appRequest("POST", "https://app.example.com/logout", "Sec-Fetch-Site", "same-origin"))
	want := []apiCall{{"POST " + signOutPath, "Bearer " + testToken, ""}}
	if !slices.Equal(*calls, want) || to != baseURL()+homePage || !slices.Equal(cookies, []string{clearedSession}) {
		t.Fatalf("got calls %v, to %q, cookies %q", *calls, to, cookies)
	}
}

func TestLogoutFromAnotherSiteOrLinkSignsNobodyOut(t *testing.T) {
	calls := answerAPI(t, 204, "")
	for _, r := range []*http.Request{
		appRequest("POST", "https://app.example.com/logout", "Sec-Fetch-Site", "cross-site"),
		appRequest("POST", "https://app.example.com/logout", "Origin", "https://evil.example"),
		appRequest("GET", "https://app.example.com/logout", "Sec-Fetch-Site", "same-origin"),
	} {
		if to, cookies := signOut(r); len(*calls) != 0 || to != baseURL()+signOutPage || len(cookies) != 0 {
			t.Fatalf("got calls %v, to %q, cookies %q", *calls, to, cookies)
		}
	}
}

func TestLogoutClearsCookieWhenStackureFails(t *testing.T) {
	answerAPI(t, 503, "")
	to, cookies := signOut(appRequest("POST", "https://app.example.com/logout", "Sec-Fetch-Site", "same-origin"))
	if to != baseURL()+signOutPage || !slices.Equal(cookies, []string{clearedSession}) {
		t.Fatalf("got to %q, cookies %q", to, cookies)
	}
}

func callMCP(r *http.Request) (*http.Response, string) {
	var user string
	res := serve(MCP()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		user = UserFromContext(r.Context()).UserEmail
	})), r)
	return res, user
}

func TestMCPLetsGoodTokenInAndAsksAboutEndpointWithoutQuery(t *testing.T) {
	calls := answerAPI(t, 200, authenticated+`}`)
	res, user := callMCP(appRequest("POST", "/mcp?secret=1", "X-Forwarded-Proto", "https", "Authorization", "Bearer "+testToken))
	want := []apiCall{{"GET " + validatePath + "?app_id=" + testToken + "&mcp=https%3A%2F%2Fexample.com%2Fmcp", "Bearer " + testToken, ""}}
	if res.StatusCode != 200 || user != "user@example.com" || !slices.Equal(*calls, want) {
		t.Fatalf("got %d for %q, calls %v", res.StatusCode, user, *calls)
	}
}

func TestMCPTurnsAwayRequestWithoutGoodToken(t *testing.T) {
	calls := answerAPI(t, 200, `{"authenticated":false,"www_authenticate":"Bearer resource_metadata=\"x\""}`)
	for _, authorization := range []string{"", "Bearer bad", "Bearer " + testToken} {
		res, user := callMCP(appRequest("POST", "https://app.example.com/mcp", "Authorization", authorization))
		if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != `Bearer resource_metadata="x"` || user != "" {
			t.Fatalf("%q: got %d %v for %q", authorization, res.StatusCode, res.Header, user)
		}
	}
	if (*calls)[0].authorization != "" || (*calls)[1].authorization != "" {
		t.Fatalf("a session cookie or bad token was sent: %v", *calls)
	}
}

func TestMCPAnswers503WhenCheckFails(t *testing.T) {
	answerAPI(t, 429, "")
	if res, user := callMCP(appRequest("POST", "https://app.example.com/mcp", "Authorization", "Bearer "+testToken)); res.StatusCode != 503 || user != "" {
		t.Fatalf("got %d for %q", res.StatusCode, user)
	}
}

func TestAuthIgnoresPlainSessionCookieOverHTTPS(t *testing.T) {
	calls := answerAPI(t, 200, authenticated+`}`)
	res := serve(Auth()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})), appRequest("GET", "https://app.example.com/", "Cookie", "stackure_session="+testToken))
	if res.StatusCode != 401 || len(*calls) != 0 {
		t.Fatalf("got %d, calls %v", res.StatusCode, *calls)
	}
}

func TestSessionIsReadBesidePlantedAndNonASCIICookies(t *testing.T) {
	calls := answerAPI(t, 204, "")
	planted := "__Host-stackure_session=22222222-2222-4222-8222-222222222222; "
	signOut(appRequest("POST", "/logout", "Sec-Fetch-Site", "same-origin", "X-Forwarded-Proto", "https,http",
		"Cookie", "a=\xe9; \xa0"+planted+"\u00a0"+planted+"__Host-stackure_session="+testToken))
	if len(*calls) != 1 || (*calls)[0].authorization != "Bearer "+testToken {
		t.Fatalf("got calls %v", *calls)
	}
}

func TestClosedOrganizationIsReportedDeletedOnlyAfterSuccess(t *testing.T) {
	acks := make(chan []string, 9)
	answer = func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Ack []string `json:"ack"`
			Max int      `json:"max_events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		out := `{}`
		if in.Max > 0 {
			out = `{"events":[{"id":"1","type":"org.closed","data":{"account_id":"good"}},{"id":"2","type":"org.closed","data":{"account_id":"bad"}}]}`
		}
		_, _ = io.WriteString(w, out)
		acks <- in.Ack
	}
	var deleted []string
	OnOrgClosed(func(_ context.Context, id string) error {
		deleted = append(deleted, id)
		if id == "bad" {
			return errors.New("not deleted")
		}
		return nil
	})
	first, second := <-acks, <-acks
	for draining.Load() {
		time.Sleep(time.Millisecond)
	}
	orgClosed.Store(nil)
	answer = nil
	if len(first) != 0 || strings.Join(second, ",") != "1" || strings.Join(deleted, ",") != "good,bad" || len(acks) != 0 {
		t.Fatalf("got acks %v then %v, deleted %v", first, second, deleted)
	}
}
