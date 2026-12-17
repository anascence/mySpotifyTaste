package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/zmb3/spotify/v2"
	"golang.org/x/oauth2"
)

func newTestService() *SpotifyAuthService {
	return NewSpotifyAuthService("id", "secret", "http://localhost/callback", "jwt-secret")
}

func TestConsumeStateAcceptsStateOnce(t *testing.T) {
	service := newTestService()

	_, state, err := service.GetAuthURL()
	if err != nil {
		t.Fatalf("GetAuthURL: %v", err)
	}

	if !service.ConsumeState(state) {
		t.Fatal("fresh state was rejected")
	}
	if service.ConsumeState(state) {
		t.Fatal("state was accepted twice")
	}
}

func TestConsumeStateRejectsUnknownState(t *testing.T) {
	service := newTestService()

	if service.ConsumeState("not-issued-by-us") {
		t.Fatal("unknown state was accepted")
	}
}

func TestConsumeStateRejectsExpiredState(t *testing.T) {
	service := newTestService()
	service.states["old"] = time.Now().Add(-time.Second)

	if service.ConsumeState("old") {
		t.Fatal("expired state was accepted")
	}
}

func TestGetAuthURLDropsExpiredStates(t *testing.T) {
	service := newTestService()
	service.states["old"] = time.Now().Add(-time.Second)

	if _, _, err := service.GetAuthURL(); err != nil {
		t.Fatalf("GetAuthURL: %v", err)
	}

	if _, exists := service.states["old"]; exists {
		t.Fatal("expired state was kept")
	}
}

func TestExchangeRejectsUnknownState(t *testing.T) {
	service := newTestService()

	_, _, err := service.Exchange(context.Background(), "code", "unknown-state")
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Exchange error = %v, want ErrInvalidState", err)
	}
}

func TestGenerateJWTOutlivesSpotifyToken(t *testing.T) {
	service := newTestService()
	spotifyToken := &oauth2.Token{AccessToken: "access", Expiry: time.Now().Add(time.Hour)}

	signed, err := service.GenerateJWT(&User{ID: "u1"}, spotifyToken)
	if err != nil {
		t.Fatalf("GenerateJWT: %v", err)
	}

	token, err := jwt.Parse(signed, func(token *jwt.Token) (interface{}, error) {
		return []byte("jwt-secret"), nil
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		t.Fatal("generated token is not valid")
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		t.Fatalf("exp claim missing: %v", claims)
	}
	if int64(exp) <= spotifyToken.Expiry.Unix() {
		t.Fatalf("session token expires at %d, should outlive the Spotify token expiring at %d", int64(exp), spotifyToken.Expiry.Unix())
	}
}

func TestLargestImageURL(t *testing.T) {
	tests := []struct {
		name   string
		images []spotify.Image
		want   string
	}{
		{name: "no images", images: nil, want: ""},
		{name: "one image", images: []spotify.Image{{URL: "only", Width: 300}}, want: "only"},
		{
			name:   "picks widest",
			images: []spotify.Image{{URL: "small", Width: 64}, {URL: "big", Width: 640}, {URL: "mid", Width: 300}},
			want:   "big",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := largestImageURL(tt.images); got != tt.want {
				t.Fatalf("largestImageURL() = %q, want %q", got, tt.want)
			}
		})
	}
}
