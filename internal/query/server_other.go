//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package query

import (
	"context"
	"errors"

	"aotopsy/internal/analysis"
)

// ValidateSocketDir returns unsupported on non-Unix platforms.
func ValidateSocketDir(socketPath string) error {
	return errors.New("Unix-socket daemon is only supported on Unix platforms (Linux/macOS)")
}

// ServeUnix returns unsupported on non-Unix platforms.
func ServeUnix(ctx context.Context, opts ServeOptions) error {
	return errors.New("Unix-socket daemon is only supported on Unix platforms (Linux/macOS)")
}

// Meta returns unsupported on non-Unix platforms.
func (c *Client) Meta() (*BinarySummary, error) {
	return nil, errors.New("Unix-socket daemon is only supported on Unix platforms (Linux/macOS)")
}

// MatchesInput always returns false on non-Unix platforms so callers run locally.
func (c *Client) MatchesInput(inputPath string) bool { return false }

// MatchesInputWith always returns false on non-Unix platforms so callers run locally.
func (c *Client) MatchesInputWith(inputPath string, in analysis.OpenInputOptions) bool {
	return false
}

// Call returns unsupported on non-Unix platforms.
func (c *Client) Call(endpoint string, req any, resp any) error {
	return errors.New("Unix-socket daemon is only supported on Unix platforms (Linux/macOS)")
}
