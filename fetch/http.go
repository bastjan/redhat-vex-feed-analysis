package fetch

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
)

type httpFetcher struct {
	BaseURL string
}

func NewHTTPFetcher(baseURL string) httpFetcher {
	return httpFetcher{BaseURL: baseURL}
}

func (h httpFetcher) Fetch(relPath string) (io.ReadCloser, error) {
	fullURL, err := url.JoinPath(h.BaseURL, relPath)
	if err != nil {
		return nil, err
	}
	log.Printf("Fetching URL: %s", fullURL)
	resp, err := http.Get(fullURL)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		return nil, fmt.Errorf("error fetching URL: %s: %s", resp.Status, string(errBody))
	}
	return resp.Body, nil
}
