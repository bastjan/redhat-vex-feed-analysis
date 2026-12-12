package rocketchat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

type Client struct {
	BaseURL string

	HTTPClient *http.Client

	AuthToken string
	UserID    string
}

type message struct {
	Message struct {
		Rid string `json:"rid"`
		Msg string `json:"msg"`
	} `json:"message"`
}

func (c Client) SendMessage(ctx context.Context, room, msg string) error {
	msgData := message{}
	msgData.Message.Rid = room
	msgData.Message.Msg = msg

	raw, err := json.Marshal(msgData)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/api/v1/chat.sendMessage", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Auth-Token", c.AuthToken)
	req.Header.Set("X-User-Id", c.UserID)

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{}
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
