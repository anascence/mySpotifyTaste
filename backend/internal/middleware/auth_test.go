package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

const testSecret = "test-secret"

func signToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(testSecret))
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}
	return signed
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		header string
		token  string
		ok     bool
	}{
		{header: "Bearer abc", token: "abc", ok: true},
		{header: "Bearer ", ok: false},
		{header: "Bearer", ok: false},
		{header: "Basic abc", ok: false},
		{header: "Bearer a b", ok: false},
		{header: "", ok: false},
	}

	for _, tt := range tests {
		token, ok := BearerToken(tt.header)
		if token != tt.token || ok != tt.ok {
			t.Errorf("BearerToken(%q) = (%q, %v), want (%q, %v)", tt.header, token, ok, tt.token, tt.ok)
		}
	}
}

func TestParseClaimsRejectsOtherSecret(t *testing.T) {
	token := signToken(t, jwt.MapClaims{"sub": "u1", "exp": time.Now().Add(time.Hour).Unix()})

	if _, err := ParseClaims(token, "another-secret"); err == nil {
		t.Fatal("token signed with another secret was accepted")
	}
}

func TestParseClaimsRejectsExpiredToken(t *testing.T) {
	token := signToken(t, jwt.MapClaims{"sub": "u1", "exp": time.Now().Add(-time.Hour).Unix()})

	if _, err := ParseClaims(token, testSecret); err == nil {
		t.Fatal("expired token was accepted")
	}
}

func TestParseClaimsReturnsClaims(t *testing.T) {
	token := signToken(t, jwt.MapClaims{
		"sub":           "u1",
		"spotify_token": "access",
		"exp":           time.Now().Add(time.Hour).Unix(),
	})

	claims, err := ParseClaims(token, testSecret)
	if err != nil {
		t.Fatalf("ParseClaims: %v", err)
	}
	if claims["sub"] != "u1" || claims["spotify_token"] != "access" {
		t.Fatalf("unexpected claims: %v", claims)
	}
}

func TestAuthMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	valid := signToken(t, jwt.MapClaims{
		"spotify_token": "access",
		"exp":           time.Now().Add(time.Hour).Unix(),
	})

	tests := []struct {
		name       string
		header     string
		wantStatus int
		wantToken  string
	}{
		{name: "missing header", header: "", wantStatus: http.StatusUnauthorized},
		{name: "wrong scheme", header: "Basic abc", wantStatus: http.StatusUnauthorized},
		{name: "bad token", header: "Bearer not-a-jwt", wantStatus: http.StatusUnauthorized},
		{name: "valid token", header: "Bearer " + valid, wantStatus: http.StatusOK, wantToken: "access"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/private", AuthMiddleware(testSecret), func(c *gin.Context) {
				token, _ := c.Get("spotify_token")
				c.JSON(http.StatusOK, gin.H{"spotify_token": token})
			})

			request := httptest.NewRequest(http.MethodGet, "/private", nil)
			if tt.header != "" {
				request.Header.Set("Authorization", tt.header)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)

			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
			if tt.wantToken != "" && !strings.Contains(recorder.Body.String(), `"spotify_token":"`+tt.wantToken+`"`) {
				t.Fatalf("handler did not receive spotify_token %q: body = %s", tt.wantToken, recorder.Body.String())
			}
		})
	}
}
