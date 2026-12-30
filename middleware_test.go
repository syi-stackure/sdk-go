package stackure

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

const testToken = "11111111-1111-4111-8111-111111111111"

var (
	validateBody string
	answer       http.HandlerFunc
)

func TestMain(m *testing.M) {
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answer != nil {
			answer(w, r)
			return
		}
		_, _ = w.Write([]byte(validateBody))
	}))
	api.EnableHTTP2 = true
	api.Config.ErrorLog = log.New(io.Discard, "", 0)
	api.StartTLS()
	http.DefaultTransport.(*http.Transport).TLSClientConfig = api.Client().Transport.(*http.Transport).TLSClientConfig
	os.Setenv("STACKURE_BASE_URL", api.URL)
	os.Setenv("STACKURE_APP_ID", testToken)
	os.Setenv("STACKURE_APP_SECRET", "secret")
	code := m.Run()
	api.Close()
	os.Exit(code)
}

func authCookies(t *testing.T, body string) []*http.Cookie {
	t.Helper()
	validateBody = body
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-" + sessionCookie, Value: testToken})
	rec := httptest.NewRecorder()
	Auth()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)
	return rec.Result().Cookies()
}

const authenticated = `{"authenticated":true,"user":{"user_id":"u","account_id":"a","user_email":"user@example.com"}`

func TestAuthRenewsSessionCookie(t *testing.T) {
	cookies := authCookies(t, authenticated+`,"renewed":true}`)
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-"+sessionCookie || c.Value != testToken || c.MaxAge != 34560000 || c.Path != "/" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected cookie %v", c)
	}
}

func TestAuthLeavesCookieWhenNotRenewed(t *testing.T) {
	if cookies := authCookies(t, authenticated+`}`); len(cookies) != 0 {
		t.Fatalf("got cookies %v, want none", cookies)
	}
}

func TestUserWithoutItsFieldsIsNotSignedIn(t *testing.T) {
	for _, user := range []string{`{}`, `{"user_id":"u","user_email":"user@example.com"}`} {
		answerAPI(t, 200, `{"authenticated":true,"user":`+user+`}`)
		r := appRequest("GET", "https://app.example.com/")
		if result := Verify(r); result.Authenticated || result.Error == nil || result.Error.Code != 500 {
			t.Errorf("%s: Verify gave %+v, want a failed check", user, result)
		}
		next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s: MCP signed in", user) })
		if code := serve(MCP()(next), r).StatusCode; code != 503 {
			t.Errorf("%s: MCP answered %d, want 503", user, code)
		}
	}
}

func TestAMachineWithNoEmailIsSignedIn(t *testing.T) {
	answerAPI(t, 200, `{"authenticated":true,"user":{"user_id":"m","account_id":"a","user_email":"","user_first_name":"Machine","user_last_name":""}}`)
	r := appRequest("GET", "https://app.example.com/")
	if result := Verify(r); !result.Authenticated || result.User.UserID != "m" {
		t.Errorf("Verify gave %+v, want the machine", result)
	}
	reached := false
	serve(MCP()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })), r)
	if !reached {
		t.Error("MCP signed no machine in")
	}
}
