package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"sentinel-osint/internal/banco"
)

const (
	DefaultTimeout = 10 * time.Second
	userAgent      = "sentinel-osint/0.3 (+https://github.com/sentinel-osint)"
)

type Client struct {
	HTTP  *http.Client
	Banco *banco.Banco
}

func NewClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Client{
		HTTP: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("muitos redirecionamentos")
				}
				return nil
			},
		},
		Banco: banco.NovoBanco(),
	}
}

func (c *Client) fonteURL(chave, fallback string) string {
	if c != nil && c.Banco != nil {
		if u, ok := c.Banco.Origem(chave); ok {
			return u
		}
	}
	return fallback
}

func (c *Client) fonteEnv(chave string) string {
	if c != nil && c.Banco != nil {
		return c.Banco.EnvValor(chave)
	}
	return ""
}

func (c *Client) getJSON(ctx context.Context, endpoint string, out any) error {
	if c == nil || c.HTTP == nil {
		return errors.New("cliente HTTP não inicializado")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d para %s", resp.StatusCode, endpoint)
	}

	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}

func decodeJSONLimited(r io.Reader, target any) error {
	return json.NewDecoder(io.LimitReader(r, 4<<20)).Decode(target)
}

func sanitizeTarget(s string) string {
	return strings.TrimSpace(s)
}
