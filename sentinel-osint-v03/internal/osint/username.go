package osint

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

type ProfileCheck struct {
	Site       string `json:"site"`
	URL        string `json:"url"`
	Status     string `json:"status"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

type UsernameResult struct {
	Username string         `json:"username"`
	Checks   []ProfileCheck `json:"checks"`
	Note     string         `json:"note"`
}

type usernameProvider struct {
	Name string
	Base string
}

var defaultUsernameProviders = []usernameProvider{
	{Name: "GitHub", Base: "https://github.com/"},
	{Name: "GitLab", Base: "https://gitlab.com/"},
	{Name: "Reddit", Base: "https://www.reddit.com/user/"},
	{Name: "Instagram", Base: "https://www.instagram.com/"},
	{Name: "X", Base: "https://x.com/"},
	{Name: "TikTok", Base: "https://www.tiktok.com/@"},
	{Name: "YouTube", Base: "https://www.youtube.com/@"},
}

func (c *Client) Username(ctx context.Context, name string) (UsernameResult, error) {
	if err := ctx.Err(); err != nil {
		return UsernameResult{}, err
	}
	name = strings.TrimSpace(strings.TrimPrefix(name, "@"))
	if name == "" || len(name) > 64 {
		return UsernameResult{}, errors.New("username vazio ou muito longo")
	}

	out := UsernameResult{
		Username: name,
		Note:     "HTTP 200 indica página acessível, não confirma identidade. 403/429 e bloqueios são inconclusivos.",
	}
	checks := make([]ProfileCheck, len(defaultUsernameProviders))
	sem := make(chan struct{}, 4)

	var wg sync.WaitGroup
	for i, site := range defaultUsernameProviders {
		if err := ctx.Err(); err != nil {
			return UsernameResult{}, err
		}
		wg.Add(1)
		go func(i int, site usernameProvider) {
			defer wg.Done()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				checks[i] = ProfileCheck{Site: site.Name, Status: "cancelado"}
				return
			}
			defer func() { <-sem }()

			u := site.Base + url.PathEscape(name)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				checks[i] = ProfileCheck{Site: site.Name, URL: u, Status: "erro/inconclusivo"}
				return
			}
			req.Header.Set("User-Agent", userAgent)

			resp, err := c.HTTP.Do(req)
			if err != nil {
				checks[i] = ProfileCheck{Site: site.Name, URL: u, Status: "erro/inconclusivo"}
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			status := "não encontrado ou indisponível"
			switch {
			case resp.StatusCode == http.StatusOK:
				status = "página acessível"
			case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
				status = "bloqueado/limitado; inconclusivo"
			case resp.StatusCode >= 500:
				status = "erro do serviço; inconclusivo"
			}
			checks[i] = ProfileCheck{
				Site:       site.Name,
				URL:        u,
				Status:     status,
				HTTPStatus: resp.StatusCode,
			}
		}(i, site)
	}
	wg.Wait()

	out.Checks = checks
	return out, nil
}
