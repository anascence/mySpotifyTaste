package spotify

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/zmb3/spotify/v2"
)

func TestWriteSpotifyError(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "spotify 401", err: spotify.Error{Status: http.StatusUnauthorized, Message: "The access token expired"}, wantStatus: http.StatusUnauthorized},
		{name: "wrapped spotify 401", err: fmt.Errorf("now-playing: %w", spotify.Error{Status: http.StatusUnauthorized}), wantStatus: http.StatusUnauthorized},
		{name: "spotify 500", err: spotify.Error{Status: http.StatusInternalServerError}, wantStatus: http.StatusInternalServerError},
		{name: "other error", err: errors.New("network down"), wantStatus: http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)

			writeSpotifyError(c, tt.err, "Failed to get top tracks")

			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
		})
	}
}

func TestLimitFromQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		query string
		want  int
	}{
		{query: "", want: defaultLimit},
		{query: "?limit=5", want: 5},
		{query: "?limit=50", want: maxLimit},
		{query: "?limit=51", want: defaultLimit},
		{query: "?limit=0", want: defaultLimit},
		{query: "?limit=-3", want: defaultLimit},
		{query: "?limit=abc", want: defaultLimit},
	}

	for _, tt := range tests {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodGet, "/top-tracks"+tt.query, nil)

		if got := limitFromQuery(c); got != tt.want {
			t.Errorf("limitFromQuery(%q) = %d, want %d", tt.query, got, tt.want)
		}
	}
}

func TestParseTimeRange(t *testing.T) {
	tests := []struct {
		value string
		want  spotify.Range
	}{
		{value: "short_term", want: spotify.ShortTermRange},
		{value: "medium_term", want: spotify.MediumTermRange},
		{value: "long_term", want: spotify.LongTermRange},
		{value: "", want: spotify.MediumTermRange},
		{value: "last_year", want: spotify.MediumTermRange},
	}

	for _, tt := range tests {
		if got := parseTimeRange(tt.value); got != tt.want {
			t.Errorf("parseTimeRange(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
}

func TestRequireSpotifyToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name       string
		value      any
		set        bool
		want       string
		wantOK     bool
		wantStatus int
	}{
		{name: "missing", set: false, wantOK: false, wantStatus: http.StatusUnauthorized},
		{name: "wrong type", value: 42, set: true, wantOK: false, wantStatus: http.StatusUnauthorized},
		{name: "empty", value: "", set: true, wantOK: false, wantStatus: http.StatusUnauthorized},
		{name: "valid", value: "access", set: true, want: "access", wantOK: true, wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			if tt.set {
				c.Set("spotify_token", tt.value)
			}

			token, ok := requireSpotifyToken(c)

			if token != tt.want || ok != tt.wantOK {
				t.Fatalf("requireSpotifyToken() = (%q, %v), want (%q, %v)", token, ok, tt.want, tt.wantOK)
			}
			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
		})
	}
}
