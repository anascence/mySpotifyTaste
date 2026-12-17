package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"

	"myspotifytaste/internal/middleware"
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

	token, user, err := h.service.Exchange(c, code, state)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	jwtToken, err := h.service.GenerateJWT(user, token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
		return
	}

	c.Redirect(http.StatusTemporaryRedirect, h.frontendCallbackURL(jwtToken, user))
}

// frontendCallbackURL builds the redirect back to the frontend with the session
// token and the user's public profile in the query string.
func (h *AuthHandler) frontendCallbackURL(jwtToken string, user *User) string {
	query := url.Values{}
	query.Set("token", jwtToken)
	query.Set("user", encodeUserToJSON(user))

	separator := "?"
	if strings.Contains(h.frontendURL, "?") {
		separator = "&"
	}
	return h.frontendURL + separator + query.Encode()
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
