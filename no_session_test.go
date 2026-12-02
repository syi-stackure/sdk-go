package stackure

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

const pageAccept = "text/html,application/xhtml+xml,*/*;q=0.8"

func signInURL() string {
	return os.Getenv("STACKURE_BASE_URL") + signInPage + "?app_id=" + os.Getenv("STACKURE_APP_ID")
}

func noSessionRequest() *http.Request {
	validateBody = ""
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	req.Header.Set("Accept", pageAccept)
	return req
}

func TestAuthRedirectsPageVisitWithNoSessionToSignIn(t *testing.T) {
	rec := httptest.NewRecorder()
	Auth()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("Auth let a request with no session through")
	})).ServeHTTP(rec, noSessionRequest())
	if rec.Code != http.StatusFound {
		t.Fatalf("got status %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Header().Get("Location"); got != signInURL() {
		t.Fatalf("got Location %q, want %q", got, signInURL())
	}
}

func TestVerifyAnswers401WithSignInURLWhenNoSession(t *testing.T) {
	result := Verify(noSessionRequest())
	if result.Authenticated || result.Error == nil {
		t.Fatalf("got %+v, want an unauthenticated result with an error", result)
	}
	if result.Error.Code != 401 || result.Error.SignInURL != signInURL() {
		t.Fatalf("got error %+v, want 401 with sign-in URL %q", result.Error, signInURL())
	}
}

func TestValidateSessionAnswersSignedOutWhenNoSession(t *testing.T) {
	session, err := ValidateSession(noSessionRequest())
	if err != nil {
		t.Fatalf("got error %v", err)
	}
	if session.Authenticated || session.SignInURL != signInURL() {
		t.Fatalf("got %+v, want signed out with sign-in URL %q", session, signInURL())
	}
}
