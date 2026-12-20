package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"proxy-guard/internal/config"
)

type Client struct {
	http *http.Client
}

func NewClient(socketPath string) *Client {
	return &Client{
		http: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}
}

func (c *Client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://unix"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接后台服务（请确认 proxy-guard serve 正在运行）: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var er struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &er) == nil && er.Error != "" {
			return fmt.Errorf("%s", er.Error)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *Client) Status() (*StatusResponse, error) {
	var out StatusResponse
	return &out, c.do(http.MethodGet, "/status", nil, &out)
}

func (c *Client) ListUsers() ([]UserView, error) {
	var out []UserView
	return out, c.do(http.MethodGet, "/users", nil, &out)
}

func (c *Client) GetUser(name string) (*UserDetailResponse, error) {
	var out UserDetailResponse
	return &out, c.do(http.MethodGet, "/users/"+url.PathEscape(name), nil, &out)
}

func (c *Client) AddUser(req AddUserRequest) (*AddUserResponse, error) {
	var out AddUserResponse
	return &out, c.do(http.MethodPost, "/users", req, &out)
}

func (c *Client) UpdateUser(name string, req UpdateUserRequest) (*UserView, error) {
	var out UserView
	return &out, c.do(http.MethodPatch, "/users/"+url.PathEscape(name), req, &out)
}

func (c *Client) DeleteUser(name string) error {
	return c.do(http.MethodDelete, "/users/"+url.PathEscape(name), nil, nil)
}

func (c *Client) ListBlocked() ([]string, error) {
	var out []string
	return out, c.do(http.MethodGet, "/blocked", nil, &out)
}

func (c *Client) AddBlocked(domain string) ([]string, error) {
	var out []string
	return out, c.do(http.MethodPost, "/blocked", BlockedRequest{Domain: domain}, &out)
}

func (c *Client) DelBlocked(domain string) ([]string, error) {
	var out []string
	return out, c.do(http.MethodDelete, "/blocked", BlockedRequest{Domain: domain}, &out)
}

func (c *Client) GetProtocols() (*config.ProtocolsConfig, error) {
	var out config.ProtocolsConfig
	return &out, c.do(http.MethodGet, "/protocols", nil, &out)
}

func (c *Client) UpdateProtocols(p config.ProtocolsConfig) (*config.ProtocolsConfig, error) {
	var out config.ProtocolsConfig
	return &out, c.do(http.MethodPost, "/protocols", p, &out)
}

func (c *Client) GetSettings() (*SettingsPayload, error) {
	var out SettingsPayload
	return &out, c.do(http.MethodGet, "/settings", nil, &out)
}

func (c *Client) UpdateSettings(s SettingsPayload) (*SettingsPayload, error) {
	var out SettingsPayload
	return &out, c.do(http.MethodPost, "/settings", s, &out)
}

func (c *Client) Backup(outPath string) (string, error) {
	var out BackupResponse
	if err := c.do(http.MethodPost, "/backup", BackupRequest{OutPath: outPath}, &out); err != nil {
		return "", err
	}
	return out.Path, nil
}
