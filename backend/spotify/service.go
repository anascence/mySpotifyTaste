package spotify

import (
	"context"

	"github.com/zmb3/spotify/v2"
	"golang.org/x/oauth2"
)

func client(ctx context.Context, accessToken string) *spotify.Client {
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

func getProfile(ctx context.Context, accessToken string) (*spotify.PrivateUser, error) {
	return client(ctx, accessToken).CurrentUser(ctx)
}

func getCurrentlyPlaying(ctx context.Context, accessToken string) (*spotify.CurrentlyPlaying, error) {
	return client(ctx, accessToken).PlayerCurrentlyPlaying(ctx)
}

func getTopTracks(ctx context.Context, accessToken string, timeRange string, limit int) ([]spotify.FullTrack, error) {
	tracks, err := client(ctx, accessToken).CurrentUsersTopTracks(ctx,
		spotify.Limit(limit), spotify.Timerange(parseTimeRange(timeRange)))
	if err != nil {
		return nil, err
	}
	return tracks.Tracks, nil
}

func getTopArtists(ctx context.Context, accessToken string, timeRange string, limit int) ([]spotify.FullArtist, error) {
	artists, err := client(ctx, accessToken).CurrentUsersTopArtists(ctx,
		spotify.Limit(limit), spotify.Timerange(parseTimeRange(timeRange)))
	if err != nil {
		return nil, err
	}
	return artists.Artists, nil
}

// getRecentlyPlayed gets the user's recently played tracks
func getRecentlyPlayed(ctx context.Context, accessToken string, limit int) ([]spotify.RecentlyPlayedItem, error) {
	return client(ctx, accessToken).PlayerRecentlyPlayedOpt(ctx,
		&spotify.RecentlyPlayedOptions{Limit: spotify.Numeric(limit)})
}
