package main

import (
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"

	"myspotifytaste/internal/auth"
	"myspotifytaste/internal/middleware"
	"myspotifytaste/spotify"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("Warning: No .env file found")
	}

	clientID := os.Getenv("SPOTIFY_CLIENT_ID")
	clientSecret := os.Getenv("SPOTIFY_CLIENT_SECRET")
	redirectURL := os.Getenv("SPOTIFY_REDIRECT_URI")
	jwtSecret := os.Getenv("JWT_SECRET")
	port := envOr("PORT", "8080")
	frontendURL := envOr("FRONTEND_URL", "http://localhost:3000/auth/callback")
	allowedOrigins := strings.Split(envOr("CORS_ALLOWED_ORIGINS", "http://localhost:3000"), ",")

	// Validate required environment variables
	if clientID == "" || clientSecret == "" || redirectURL == "" || jwtSecret == "" {
		log.Fatal("Missing required environment variables")
	}
	if _, err := url.Parse(frontendURL); err != nil {
		log.Fatalf("Invalid FRONTEND_URL: %v", err)
	}

	// Initialize services
	authService := auth.NewSpotifyAuthService(clientID, clientSecret, redirectURL, jwtSecret)

	r := gin.Default()
	r.Use(middleware.CORS(allowedOrigins))

	// Health check endpoints
	r.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "home"})
	})

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// Public auth routes
	authGroup := r.Group("/api/auth")
	auth.NewAuthHandler(authService, frontendURL).RegisterRoutes(authGroup)

	// Auth validation endpoint
	authGroup.GET("/validate", middleware.AuthMiddleware(jwtSecret), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"valid": true})
	})

	// Protected routes
	protected := r.Group("/api", middleware.AuthMiddleware(jwtSecret))
	spotify.RegisterRoutes(protected)

	log.Printf("Starting server on port %s", port)
	if err := r.Run(":" + port); err != nil {
		log.Fatal(err)
	}
}

// envOr returns the value of an environment variable, or fallback when it is empty.
func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
