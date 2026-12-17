package spotify

import (
	"context"

	"github.com/zmb3/spotify/v2"
	"golang.org/x/oauth2"
)

// Service calls the Spotify Web API on behalf of a single user's access token.
type Service struct{}

func NewService() *Service {
	return &Service{}
}

func (s *Service) client(ctx context.Context, accessToken string) *spotify.Client {
	httpClient := oauth2.NewClient(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: accessToken}))
	return spotify.New(httpClient)
}

// parseTimeRange maps the public time_range value to a Spotify range.
// Unknown values fall back to medium_term.
func parseTimeRange(value string) spotify.Range {
	switch value {
	case "short_term":
		return spotify.ShortTermRange
	case "long_term":
		return spotify.LongTermRange
	default:
		return spotify.MediumTermRange
	}
}

func (s *Service) GetProfile(ctx context.Context, accessToken string) (*spotify.PrivateUser, error) {
	return s.client(ctx, accessToken).CurrentUser(ctx)
}

func (s *Service) GetCurrentlyPlaying(ctx context.Context, accessToken string) (*spotify.CurrentlyPlaying, error) {
	return s.client(ctx, accessToken).PlayerCurrentlyPlaying(ctx)
}

func (s *Service) GetTopTracks(ctx context.Context, accessToken string, timeRange string, limit int) ([]spotify.FullTrack, error) {
	tracks, err := s.client(ctx, accessToken).CurrentUsersTopTracks(ctx,
		spotify.Limit(limit), spotify.Timerange(parseTimeRange(timeRange)))
	if err != nil {
		return nil, err
	}
	return tracks.Tracks, nil
}

func (s *Service) GetTopArtists(ctx context.Context, accessToken string, timeRange string, limit int) ([]spotify.FullArtist, error) {
	artists, err := s.client(ctx, accessToken).CurrentUsersTopArtists(ctx,
		spotify.Limit(limit), spotify.Timerange(parseTimeRange(timeRange)))
	if err != nil {
		return nil, err
	}
	return artists.Artists, nil
}

// GetRecentlyPlayed gets the user's recently played tracks
func (s *Service) GetRecentlyPlayed(ctx context.Context, accessToken string, limit int) ([]spotify.RecentlyPlayedItem, error) {
	return s.client(ctx, accessToken).PlayerRecentlyPlayedOpt(ctx,
		&spotify.RecentlyPlayedOptions{Limit: spotify.Numeric(limit)})
}
