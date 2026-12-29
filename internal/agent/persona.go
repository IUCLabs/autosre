package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"time"
	"unicode/utf8"
)

const (
	// MaxPersonaBytes caps the persona appended to the model's system prompt.
	MaxPersonaBytes = 64 << 10
	// PersonaTimeout bounds fetching the persona.
	PersonaTimeout = 30 * time.Second
)

// FetchPersona GETs the persona at url, keeping the URL out of its errors since it may carry a token; anything but a 200 with a non-empty UTF-8 body of at most MaxPersonaBytes and no NUL is an error.
func FetchPersona(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, PersonaTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *neturl.Error
		if errors.As(err, &ue) {
			return nil, ue.Err
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxPersonaBytes+1))
	if err != nil {
		return nil, err
	}
	switch {
	case len(b) > MaxPersonaBytes:
		return nil, fmt.Errorf("larger than %d bytes", MaxPersonaBytes)
	case len(bytes.TrimSpace(b)) == 0:
		return nil, errors.New("empty")
	case !utf8.Valid(b):
		return nil, errors.New("not valid UTF-8")
	case bytes.IndexByte(b, 0) >= 0:
		return nil, errors.New("holds a NUL byte")
	}
	return b, nil
}

// writePersona fetches the persona into a new file under dir (os.TempDir() when empty) and returns its path.
func writePersona(ctx context.Context, client *http.Client, url, dir string) (string, error) {
	b, err := FetchPersona(ctx, client, url)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "autosre-persona-*.md")
	if err != nil {
		return "", err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
