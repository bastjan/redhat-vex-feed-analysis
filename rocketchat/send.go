package rocketchat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type Client struct {
	BaseURL string

	HTTPClient *http.Client

	HookToken string
}

type message struct {
	Text string `json:"text"`
}

func (c Client) SendMessage(ctx context.Context, msg string) error {
	raw, err := json.Marshal(message{Text: msg})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", strings.Join([]string{c.BaseURL, "hooks", c.HookToken}, "/"), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	client := c.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to send message, status code: %d, body: %s", resp.StatusCode, string(body))
	}

	return nil
}
