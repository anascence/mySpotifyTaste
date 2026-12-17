package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

func TestFrontendCallbackURLKeepsExistingQuery(t *testing.T) {
	handler := NewAuthHandler(newTestService(), "https://app.example/auth/callback?from=spotify")
	user := &User{ID: "u1", DisplayName: "Test User"}

	got := handler.frontendCallbackURL("jwt-token", user)
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}

	query := parsed.Query()
	if query.Get("from") != "spotify" {
		t.Fatalf("existing query parameter lost: %s", got)
	}
	if query.Get("token") != "jwt-token" {
		t.Fatalf("token = %q, want jwt-token", query.Get("token"))
	}
	if query.Get("user") == "" {
		t.Fatalf("user parameter missing: %s", got)
	}
	if parsed.Host != "app.example" {
		t.Fatalf("host = %q, want app.example", parsed.Host)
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
