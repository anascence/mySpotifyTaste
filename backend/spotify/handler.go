package spotify

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

const (
	defaultLimit = 20
	maxLimit     = 50
)

// RegisterRoutes registers the Spotify routes with the provided router
func RegisterRoutes(r *gin.RouterGroup) {
	group := r.Group("/spotify")
	group.GET("/now-playing", handleCurrentlyPlaying)
	group.GET("/top-tracks", handleTopTracks)
	group.GET("/top-artists", handleTopArtists)
	group.GET("/recently-played", handleRecentlyPlayed)
	group.GET("/me", handleProfile)
}

// requireSpotifyToken returns the access token stored by the auth middleware,
// or answers 401 and reports false when there is none.
func requireSpotifyToken(c *gin.Context) (string, bool) {
	value, exists := c.Get("spotify_token")
	token, ok := value.(string)
	if !exists || !ok || token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No Spotify token available"})
		return "", false
	}
	return token, true
}

// limitFromQuery reads the limit query parameter, falling back to defaultLimit
// when it is missing, not a number, or outside 1..maxLimit.
func limitFromQuery(c *gin.Context) int {
	limit, err := strconv.Atoi(c.DefaultQuery("limit", strconv.Itoa(defaultLimit)))
	if err != nil || limit <= 0 || limit > maxLimit {
		return defaultLimit
	}
	return limit
}

// handleProfile gets the authenticated user's profile
func handleProfile(c *gin.Context) {
	token, ok := requireSpotifyToken(c)
	if !ok {
		return
	}

	user, err := getProfile(c, token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get user profile"})
		return
	}

	c.JSON(http.StatusOK, user)
}

// handleCurrentlyPlaying gets the user's currently playing track
func handleCurrentlyPlaying(c *gin.Context) {
	token, ok := requireSpotifyToken(c)
	if !ok {
		return
	}

	currentlyPlaying, err := getCurrentlyPlaying(c, token)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get currently playing track"})
		return
	}

	if currentlyPlaying == nil || !currentlyPlaying.Playing {
		c.JSON(http.StatusOK, gin.H{"playing": false})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"playing":     true,
		"track":       currentlyPlaying.Item,
		"progress_ms": currentlyPlaying.Progress,
	})
}

// handleTopTracks gets the user's top tracks
func handleTopTracks(c *gin.Context) {
	token, ok := requireSpotifyToken(c)
	if !ok {
		return
	}

	tracks, err := getTopTracks(c, token, c.DefaultQuery("time_range", "medium_term"), limitFromQuery(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get top tracks"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tracks": tracks,
		"count":  len(tracks),
	})
}

// handleTopArtists gets the user's top artists
func handleTopArtists(c *gin.Context) {
	token, ok := requireSpotifyToken(c)
	if !ok {
		return
	}

	artists, err := getTopArtists(c, token, c.DefaultQuery("time_range", "medium_term"), limitFromQuery(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get top artists"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"artists": artists,
		"count":   len(artists),
	})
}

func handleRecentlyPlayed(c *gin.Context) {
	token, ok := requireSpotifyToken(c)
	if !ok {
		return
	}

	recentlyPlayed, err := getRecentlyPlayed(c, token, limitFromQuery(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get recently played tracks"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tracks": recentlyPlayed,
		"count":  len(recentlyPlayed),
	})
}
