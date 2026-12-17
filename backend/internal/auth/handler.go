package auth

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"

	"myspotifytaste/internal/middleware"
)

const (
	stateCookieName = "oauth_state"
	stateCookiePath = "/api/auth"
	stateSeparator  = "."
	maxCookieStates = 5
)

type AuthHandler struct {
	service     *SpotifyAuthService
	frontendURL string
}

func NewAuthHandler(service *SpotifyAuthService, frontendURL string) *AuthHandler {
	return &AuthHandler{
		service:     service,
		frontendURL: frontendURL,
	}
}

// RegisterRoutes mounts the auth endpoints under the given group.
func (h *AuthHandler) RegisterRoutes(r *gin.RouterGroup) {
	r.GET("/login", h.Login)
	r.GET("/callback", h.Callback)
	r.GET("/refresh", h.RefreshToken)
}

// Login initiates the Spotify OAuth flow
func (h *AuthHandler) Login(c *gin.Context) {
	url, state, err := h.service.GetAuthURL()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate auth URL"})
		return
	}

	// The cookie ties the state to this browser, so a callback URL completed
	// in another browser is rejected. A few recent states are kept so that two
	// logins started in parallel do not cancel each other.
	states := append(cookieStates(c), state)
	if len(states) > maxCookieStates {
		states = states[len(states)-maxCookieStates:]
	}
	setStateCookie(c, strings.Join(states, stateSeparator), int(stateTTL.Seconds()))

	c.JSON(http.StatusOK, gin.H{
		"login_url": url,
		"state":     state,
	})
}

func (h *AuthHandler) Callback(c *gin.Context) {
	code := c.Query("code")
	state := c.Query("state")

	if code == "" {
		if errMsg := c.Query("error"); errMsg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "Missing authorization code"})
		return
	}

	states := cookieStates(c)
	if !containsState(states, state) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid state parameter"})
		return
	}
	consumeStateCookie(c, states, state)

	token, user, err := h.service.Exchange(c, code, state)
	if errors.Is(err, ErrInvalidState) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid state parameter"})
		return
	}
	if err != nil {
		log.Printf("spotify callback exchange failed: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to exchange authorization code"})
		return
	}

	jwtToken, err := h.service.GenerateJWT(user, token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
		return
	}

	c.Redirect(http.StatusTemporaryRedirect, h.frontendCallbackURL(jwtToken, user))
}

// setStateCookie writes or clears (maxAge < 0) the oauth_state cookie.
func setStateCookie(c *gin.Context, value string, maxAge int) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(stateCookieName, value, maxAge, stateCookiePath, "", isSecureRequest(c), true)
}

// isSecureRequest reports whether the browser reached us over HTTPS, either
// directly or through a proxy that terminated TLS.
func isSecureRequest(c *gin.Context) bool {
	return c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

// cookieStates returns the state values stored in the oauth_state cookie.
func cookieStates(c *gin.Context) []string {
	raw, err := c.Cookie(stateCookieName)
	if err != nil {
		return nil
	}
	return splitStates(raw)
}

// splitStates splits a cookie value into its non-empty states.
func splitStates(cookieValue string) []string {
	var states []string
	for _, state := range strings.Split(cookieValue, stateSeparator) {
		if state != "" {
			states = append(states, state)
		}
	}
	return states
}

// consumeStateCookie removes the used state from the oauth_state cookie and
// drops the cookie only when no other login is still waiting.
func consumeStateCookie(c *gin.Context, states []string, used string) {
	remaining := removeState(states, used)
	if len(remaining) == 0 {
		setStateCookie(c, "", -1)
		return
	}
	setStateCookie(c, strings.Join(remaining, stateSeparator), int(stateTTL.Seconds()))
}

// removeState returns the states without the used one.
func removeState(states []string, used string) []string {
	kept := make([]string, 0, len(states))
	for _, state := range states {
		if subtle.ConstantTimeCompare([]byte(state), []byte(used)) != 1 {
			kept = append(kept, state)
		}
	}
	return kept
}

// containsState reports whether the states include the given one.
func containsState(states []string, state string) bool {
	if state == "" {
		return false
	}
	return len(removeState(states, state)) != len(states)
}

// frontendCallbackURL builds the redirect back to the frontend with the session
// token and the user's public profile in the URL fragment. Browsers do not
// send fragments to servers, so the token stays out of access logs and Referer
// headers; a hash route in frontendURL is kept and the values are appended as
// its query string.
func (h *AuthHandler) frontendCallbackURL(jwtToken string, user *User) string {
	target, err := url.Parse(h.frontendURL)
	if err != nil {
		return h.frontendURL
	}

	values := url.Values{}
	values.Set("token", jwtToken)
	values.Set("user", encodeUserToJSON(user))

	if target.Fragment == "" {
		target.Fragment = values.Encode()
	} else {
		separator := "?"
		if strings.Contains(target.Fragment, "?") {
			separator = "&"
		}
		target.Fragment += separator + values.Encode()
	}
	return target.String()
}

func encodeUserToJSON(user *User) string {
	jsonBytes, err := json.Marshal(user)
	if err != nil {
		return ""
	}
	return string(jsonBytes)
}

func (h *AuthHandler) RefreshToken(c *gin.Context) {
	jwtToken, ok := middleware.BearerToken(c.GetHeader("Authorization"))
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid authorization header"})
		return
	}

	claims, err := middleware.ParseClaims(jwtToken, string(h.service.jwtSecret))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
		return
	}

	refreshToken, _ := claims["refresh_token"].(string)
	if refreshToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No refresh token available"})
		return
	}

	newToken, err := h.service.RefreshSpotifyToken(c, refreshToken)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to refresh token"})
		return
	}

	newJWT, err := h.service.GenerateJWT(userFromClaims(claims), newToken)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate new token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"token": newJWT,
	})
}

// userFromClaims rebuilds the user profile stored in the session token.
func userFromClaims(claims jwt.MapClaims) *User {
	str := func(key string) string {
		value, _ := claims[key].(string)
		return value
	}
	return &User{
		ID:           str("sub"),
		DisplayName:  str("name"),
		Email:        str("email"),
		ProfileImage: str("profile_image"),
	}
}
