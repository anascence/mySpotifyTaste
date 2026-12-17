package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/zmb3/spotify/v2"
	spotifyauth "github.com/zmb3/spotify/v2/auth"
	"golang.org/x/oauth2"
)

const (
	stateTTL   = 15 * time.Minute
	sessionTTL = 24 * time.Hour
)

// ErrInvalidState is returned when the OAuth state is unknown, already used or expired.
var ErrInvalidState = errors.New("invalid or expired state")

type User struct {
	ID           string `json:"id"`
	DisplayName  string `json:"display_name"`
	Email        string `json:"email"`
	ProfileImage string `json:"profile_image"`
}

type SpotifyAuthService struct {
	authenticator *spotifyauth.Authenticator
	jwtSecret     []byte
	mu            sync.Mutex
	states        map[string]time.Time
}

func NewSpotifyAuthService(clientID, clientSecret, redirectURL, jwtSecret string) *SpotifyAuthService {
	auth := spotifyauth.New(
		spotifyauth.WithClientID(clientID),
		spotifyauth.WithClientSecret(clientSecret),
		spotifyauth.WithRedirectURL(redirectURL),
		spotifyauth.WithScopes(
			spotifyauth.ScopeUserReadPrivate,
			spotifyauth.ScopeUserReadEmail,
			spotifyauth.ScopeUserReadCurrentlyPlaying,
			spotifyauth.ScopeUserLibraryRead,
			spotifyauth.ScopePlaylistReadPrivate,
			spotifyauth.ScopeUserTopRead,
			spotifyauth.ScopeUserReadRecentlyPlayed,
		),
	)

	return &SpotifyAuthService{
		authenticator: auth,
		jwtSecret:     []byte(jwtSecret),
		states:        make(map[string]time.Time),
	}
}

// GetAuthURL returns the Spotify consent URL and the one-time state value that
// must come back on the callback. Expired states are dropped on the way.
func (s *SpotifyAuthService) GetAuthURL() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	state := base64.RawURLEncoding.EncodeToString(b)

	s.mu.Lock()
	now := time.Now()
	for key, expiry := range s.states {
		if now.After(expiry) {
			delete(s.states, key)
		}
	}
	s.states[state] = now.Add(stateTTL)
	s.mu.Unlock()

	return s.authenticator.AuthURL(state), state, nil
}

// ConsumeState reports whether state was issued by this service and is still
// fresh. A state is accepted once: it is removed on the first check.
func (s *SpotifyAuthService) ConsumeState(state string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	expiry, exists := s.states[state]
	if !exists {
		return false
	}
	delete(s.states, state)
	return time.Now().Before(expiry)
}

// Exchange exchanges the auth code for tokens and gets user info
func (s *SpotifyAuthService) Exchange(ctx context.Context, code, state string) (*oauth2.Token, *User, error) {
	if !s.ConsumeState(state) {
		return nil, nil, ErrInvalidState
	}

	token, err := s.authenticator.Exchange(ctx, code)
	if err != nil {
		return nil, nil, err
	}

	httpClient := s.authenticator.Client(ctx, token)
	client := spotify.New(httpClient)
	spotifyUser, err := client.CurrentUser(ctx)
	if err != nil {
		return nil, nil, err
	}

	user := &User{
		ID:           spotifyUser.ID,
		DisplayName:  spotifyUser.DisplayName,
		Email:        spotifyUser.Email,
		ProfileImage: largestImageURL(spotifyUser.Images),
	}
	return token, user, nil
}

// largestImageURL returns the URL of the widest image, or "" when there is none.
func largestImageURL(images []spotify.Image) string {
	if len(images) == 0 {
		return ""
	}
	largest := images[0]
	for _, img := range images[1:] {
		if img.Width > largest.Width {
			largest = img
		}
	}
	return largest.URL
}

// GenerateJWT signs a session token that outlives the Spotify access token, so
// the refresh token inside it stays reachable while the Spotify token expires.
func (s *SpotifyAuthService) GenerateJWT(user *User, spotifyToken *oauth2.Token) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"sub":           user.ID,
		"name":          user.DisplayName,
		"email":         user.Email,
		"profile_image": user.ProfileImage,
		"spotify_token": spotifyToken.AccessToken,
		"refresh_token": spotifyToken.RefreshToken,
		"exp":           now.Add(sessionTTL).Unix(),
		"iat":           now.Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(s.jwtSecret)
	if err != nil {
		return "", err
	}
	return tokenString, nil
}

// RefreshSpotifyToken refreshes the Spotify access token
func (s *SpotifyAuthService) RefreshSpotifyToken(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	token := &oauth2.Token{
		RefreshToken: refreshToken,
	}
	newToken, err := s.authenticator.RefreshToken(ctx, token)
	if err != nil {
		return nil, err
	}
	return newToken, nil
}
