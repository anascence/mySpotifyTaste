package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

func TestFrontendCallbackURLPutsTokenInFragment(t *testing.T) {
	handler := NewAuthHandler(newTestService(), "https://app.example/auth/callback?from=spotify")
	user := &User{ID: "u1", DisplayName: "Test User"}

	got := handler.frontendCallbackURL("jwt-token", user)
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	if parsed.Query().Get("from") != "spotify" {
		t.Fatalf("existing query parameter lost: %s", got)
	}
	if parsed.Query().Get("token") != "" {
		t.Fatalf("token must not be in the query string: %s", got)
	}
	if parsed.Host != "app.example" {
		t.Fatalf("host = %q, want app.example", parsed.Host)
	}

	fragment, err := url.ParseQuery(parsed.Fragment)
	if err != nil {
		t.Fatalf("parse fragment: %v", err)
	}
	if fragment.Get("token") != "jwt-token" {
		t.Fatalf("fragment token = %q, want jwt-token (url: %s)", fragment.Get("token"), got)
	}
	if fragment.Get("user") == "" {
		t.Fatalf("user parameter missing from fragment: %s", got)
	}
}

func TestFrontendCallbackURLKeepsFragment(t *testing.T) {
	handler := NewAuthHandler(newTestService(), "https://app.example/#/auth/callback")

	got := handler.frontendCallbackURL("jwt-token", &User{ID: "u1"})
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	route, query, found := strings.Cut(parsed.Fragment, "?")
	if !found || route != "/auth/callback" {
		t.Fatalf("hash route lost, fragment = %q (url: %s)", parsed.Fragment, got)
	}
	fragment, err := url.ParseQuery(query)
	if err != nil {
		t.Fatalf("parse fragment query: %v", err)
	}
	if fragment.Get("token") != "jwt-token" {
		t.Fatalf("fragment token = %q, want jwt-token (url: %s)", fragment.Get("token"), got)
	}
}

func TestLoginSetsStateCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewAuthHandler(newTestService(), "http://localhost:3000/auth/callback")
	router := gin.New()
	router.GET("/login", handler.Login)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/login", nil))

	var body struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}

	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != stateCookieName {
		t.Fatalf("want one %s cookie, got %v", stateCookieName, cookies)
	}
	cookie := cookies[0]
	if cookie.Value != body.State {
		t.Fatalf("cookie value = %q, want state %q", cookie.Value, body.State)
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie flags: HttpOnly=%v SameSite=%v", cookie.HttpOnly, cookie.SameSite)
	}
}

func TestLoginKeepsRecentStatesInCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewAuthHandler(newTestService(), "http://localhost:3000/auth/callback")
	router := gin.New()
	router.GET("/login", handler.Login)

	var states []string
	var cookieValue string
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest(http.MethodGet, "/login", nil)
		if cookieValue != "" {
			request.AddCookie(&http.Cookie{Name: stateCookieName, Value: cookieValue})
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)

		var body struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		cookies := recorder.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("want one cookie, got %v", cookies)
		}
		states = append(states, body.State)
		cookieValue = cookies[0].Value
	}

	for _, state := range states {
		if !containsState(splitStates(cookieValue), state) {
			t.Fatalf("cookie %q should contain state %q from an earlier login", cookieValue, state)
		}
	}
}

func TestLoginSetsSecureCookieBehindTLSProxy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewAuthHandler(newTestService(), "https://app.example/auth/callback")
	router := gin.New()
	router.GET("/login", handler.Login)

	request := httptest.NewRequest(http.MethodGet, "/login", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("cookie should be Secure behind an https proxy, got %v", cookies)
	}
}

func TestConsumeStateCookieKeepsOtherStates(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		cookie     string
		used       string
		wantValue  string
		wantMaxAge int
	}{
		{name: "last state clears cookie", cookie: "stateA", used: "stateA", wantValue: "", wantMaxAge: -1},
		{name: "keeps remaining states", cookie: "stateA.stateB", used: "stateA", wantValue: "stateB", wantMaxAge: int(stateTTL.Seconds())},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequest(http.MethodGet, "/callback", nil)

			consumeStateCookie(c, splitStates(tt.cookie), tt.used)

			cookies := recorder.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Value != tt.wantValue {
				t.Fatalf("cookie = %v, want value %q", cookies, tt.wantValue)
			}
			if cookies[0].MaxAge != tt.wantMaxAge {
				t.Fatalf("MaxAge = %d, want %d", cookies[0].MaxAge, tt.wantMaxAge)
			}
		})
	}
}

func TestCallbackRejectsMissingOrMismatchedStateCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name   string
		cookie string
	}{
		{name: "no cookie"},
		{name: "wrong cookie", cookie: "some-other-state"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := newTestService()
			handler := NewAuthHandler(service, "http://localhost:3000/auth/callback")
			_, state, err := service.GetAuthURL()
			if err != nil {
				t.Fatalf("GetAuthURL: %v", err)
			}

			router := gin.New()
			router.GET("/callback", handler.Callback)

			request := httptest.NewRequest(http.MethodGet, "/callback?code=abc&state="+url.QueryEscape(state), nil)
			if tt.cookie != "" {
				request.AddCookie(&http.Cookie{Name: stateCookieName, Value: tt.cookie})
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
			}
			if !service.ConsumeState(state) {
				t.Fatal("state must stay unused after a rejected callback")
			}
		})
	}
}

func TestUserFromClaimsIgnoresWrongTypes(t *testing.T) {
	claims := jwt.MapClaims{
		"sub":   "u1",
		"name":  123,
		"email": "user@example.com",
	}

	user := userFromClaims(claims)

	if user.ID != "u1" || user.Email != "user@example.com" {
		t.Fatalf("unexpected user: %+v", user)
	}
	if user.DisplayName != "" {
		t.Fatalf("DisplayName = %q, want empty for a non-string claim", user.DisplayName)
	}
}

func TestRefreshTokenRejectsBadAuthorizationHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewAuthHandler(newTestService(), "http://localhost:3000/auth/callback")

	router := gin.New()
	router.GET("/refresh", handler.RefreshToken)

	request := httptest.NewRequest(http.MethodGet, "/refresh", nil)
	request.Header.Set("Authorization", "Token abc")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}
