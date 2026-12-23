package osint

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type SearchItem struct {
	Title string `json:"title,omitempty"`
	Text  string `json:"text"`
	URL   string `json:"url"`
}

type DorkBreakdown struct {
	Sites     []string `json:"sites,omitempty"`
	FileTypes []string `json:"filetypes,omitempty"`
	InURL     []string `json:"inurl,omitempty"`
	InTitle   []string `json:"intitle,omitempty"`
	Terms     string   `json:"terms,omitempty"`
}

type SearchResult struct {
	Query       string         `json:"query"`
	Dorks       *DorkBreakdown `json:"dorks,omitempty"`
	Provider    string         `json:"provider"`
	Abstract    string         `json:"abstract,omitempty"`
	AbstractURL string         `json:"abstract_url,omitempty"`
	Results     []SearchItem   `json:"results,omitempty"`
	Note        string         `json:"note"`
}

type searchProvider interface {
	Name() string
	Search(ctx context.Context, c *Client, query string) (SearchResult, error)
}

var (
	anchorRegex = regexp.MustCompile(`(?is)<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>`)
	tagRegex    = regexp.MustCompile(`(?is)<[^>]+>`)
)

func parseDorks(query string) *DorkBreakdown {
	d := &DorkBreakdown{}
	var remaining []string

	for _, tok := range strings.Fields(query) {
		low := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(low, "site:"):
			if v := tok[5:]; v != "" {
				d.Sites = append(d.Sites, v)
			}
		case strings.HasPrefix(low, "filetype:"):
			if v := tok[9:]; v != "" {
				d.FileTypes = append(d.FileTypes, v)
			}
		case strings.HasPrefix(low, "inurl:"):
			if v := tok[6:]; v != "" {
				d.InURL = append(d.InURL, v)
			}
		case strings.HasPrefix(low, "intitle:"):
			if v := tok[8:]; v != "" {
				d.InTitle = append(d.InTitle, v)
			}
		default:
			remaining = append(remaining, tok)
		}
	}

	d.Terms = strings.Join(remaining, " ")
	if len(d.Sites) == 0 && len(d.FileTypes) == 0 && len(d.InURL) == 0 && len(d.InTitle) == 0 {
		return nil
	}
	return d
}

type searxngProvider struct {
	baseURL string
}

func (p searxngProvider) Name() string { return "searxng" }

func (p searxngProvider) Search(ctx context.Context, c *Client, query string) (SearchResult, error) {
	base := strings.TrimRight(strings.TrimSpace(p.baseURL), "/")
	if base == "" {
		return SearchResult{}, errors.New("SEARXNG_URL vazia")
	}

	var endpoint string
	if strings.Contains(base, "%s") {
		endpoint = fmt.Sprintf(base, url.QueryEscape(query))
	} else {
		endpoint = base + "/search?q=" + url.QueryEscape(query) + "&format=json"
	}

	var payload struct {
		Results []struct {
			Title   string `json:"title"`
			Content string `json:"content"`
			URL     string `json:"url"`
		} `json:"results"`
	}
	if err := c.getJSON(ctx, endpoint, &payload); err != nil {
		return SearchResult{}, err
	}

	out := SearchResult{
		Query:    query,
		Provider: p.Name(),
		Note:     "Resultados agregados via instância SearXNG configurada em SEARXNG_URL.",
	}
	seen := make(map[string]struct{})
	for _, r := range payload.Results {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		txt := strings.TrimSpace(r.Content)
		if txt == "" {
			txt = strings.TrimSpace(r.Title)
		}
		out.Results = append(out.Results, SearchItem{
			Title: strings.TrimSpace(r.Title),
			Text:  txt,
			URL:   u,
		})
		if len(out.Results) >= 20 {
			break
		}
	}
	if len(out.Results) == 0 {
		return SearchResult{}, errors.New("sem resultados no SearXNG")
	}
	return out, nil
}

type braveSearchProvider struct{}

func (braveSearchProvider) Name() string { return "brave-search" }

func (braveSearchProvider) Search(ctx context.Context, c *Client, query string) (SearchResult, error) {
	apiKey := c.fonteEnv("brave_search")
	if apiKey == "" {
		return SearchResult{}, errors.New("BRAVE_SEARCH_API_KEY não configurada")
	}

	tmpl := c.fonteURL("brave_search", "https://api.search.brave.com/res/v1/web/search?q=%s&count=15")
	endpoint := fmt.Sprintf(tmpl, url.QueryEscape(query))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SearchResult{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Subscription-Token", apiKey)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return SearchResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SearchResult{}, fmt.Errorf("brave-search HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := decodeJSONLimited(resp.Body, &payload); err != nil {
		return SearchResult{}, err
	}

	out := SearchResult{
		Query:    query,
		Provider: braveSearchProvider{}.Name(),
		Note:     "Resultados via Brave Search API.",
	}
	seen := make(map[string]struct{})
	for _, r := range payload.Web.Results {
		u := strings.TrimSpace(r.URL)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		txt := strings.TrimSpace(r.Description)
		if txt == "" {
			txt = strings.TrimSpace(r.Title)
		}
		out.Results = append(out.Results, SearchItem{
			Title: strings.TrimSpace(r.Title),
			Text:  txt,
			URL:   u,
		})
	}
	if len(out.Results) == 0 {
		return SearchResult{}, errors.New("sem resultados no Brave Search")
	}
	return out, nil
}

type wikipediaProvider struct{}

func (wikipediaProvider) Name() string { return "wikipedia-opensearch" }

func (wikipediaProvider) Search(ctx context.Context, c *Client, query string) (SearchResult, error) {
	cleanQuery := query
	if d := parseDorks(query); d != nil && strings.TrimSpace(d.Terms) != "" {
		cleanQuery = d.Terms
	}

	tmpl := c.fonteURL("wikipedia_opensearch", "https://en.wikipedia.org/w/api.php?action=opensearch&search=%s&limit=10&namespace=0&format=json")
	endpoint := fmt.Sprintf(tmpl, url.QueryEscape(cleanQuery))

	var raw []any
	if err := c.getJSON(ctx, endpoint, &raw); err != nil {
		return SearchResult{}, err
	}
	if len(raw) < 4 {
		return SearchResult{}, errors.New("formato OpenSearch inesperado")
	}

	titles, _ := raw[1].([]any)
	descs, _ := raw[2].([]any)
	urls, _ := raw[3].([]any)

	out := SearchResult{
		Query:    query,
		Provider: wikipediaProvider{}.Name(),
		Note:     "Fallback público sem chave (artigos enciclopédicos; não executa dorks).",
	}
	seen := make(map[string]struct{})
	for i := 0; i < len(urls) && i < len(titles); i++ {
		u, _ := urls[i].(string)
		t, _ := titles[i].(string)
		d := ""
		if i < len(descs) {
			d, _ = descs[i].(string)
		}
		u = strings.TrimSpace(u)
		t = strings.TrimSpace(t)
		d = strings.TrimSpace(d)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		if d == "" {
			d = t
		}
		out.Results = append(out.Results, SearchItem{
			Title: t,
			Text:  d,
			URL:   u,
		})
	}
	if len(out.Results) == 0 {
		return SearchResult{}, errors.New("nenhum artigo encontrado")
	}
	return out, nil
}

type duckDuckGoInstantProvider struct{}

func (duckDuckGoInstantProvider) Name() string { return "duckduckgo-instant" }

func (duckDuckGoInstantProvider) Search(ctx context.Context, c *Client, query string) (SearchResult, error) {
	var raw struct {
		Abstract    string `json:"AbstractText"`
		AbstractURL string `json:"AbstractURL"`
		Related     []struct {
			Text     string `json:"Text"`
			FirstURL string `json:"FirstURL"`
			Topics   []struct {
				Text     string `json:"Text"`
				FirstURL string `json:"FirstURL"`
			} `json:"Topics"`
		} `json:"RelatedTopics"`
	}

	tmpl := c.fonteURL("ddg_instant", "https://api.duckduckgo.com/?q=%s&format=json&no_html=1&skip_disambig=1")
	endpoint := fmt.Sprintf(tmpl, url.QueryEscape(query))
	if err := c.getJSON(ctx, endpoint, &raw); err != nil {
		return SearchResult{}, err
	}

	out := SearchResult{
		Query:       query,
		Provider:    duckDuckGoInstantProvider{}.Name(),
		Abstract:    strings.TrimSpace(raw.Abstract),
		AbstractURL: strings.TrimSpace(raw.AbstractURL),
		Note:        "Fallback de respostas instantâneas; cobertura menor que busca web completa.",
	}

	seen := make(map[string]struct{})
	addItem := func(text, rawURL string) {
		text = strings.TrimSpace(text)
		rawURL = strings.TrimSpace(rawURL)
		if text == "" || rawURL == "" {
			return
		}
		if _, exists := seen[rawURL]; exists {
			return
		}
		seen[rawURL] = struct{}{}
		out.Results = append(out.Results, SearchItem{Text: text, URL: rawURL})
	}

	for _, r := range raw.Related {
		addItem(r.Text, r.FirstURL)
		for _, sub := range r.Topics {
			addItem(sub.Text, sub.FirstURL)
		}
	}

	if out.Abstract == "" && len(out.Results) == 0 {
		return SearchResult{}, errors.New("resposta instantânea vazia")
	}
	return out, nil
}

type ddgHTMLProvider struct{}

func (ddgHTMLProvider) Name() string { return "duckduckgo-html" }

func (ddgHTMLProvider) Search(ctx context.Context, c *Client, query string) (SearchResult, error) {
	tmpl := c.fonteURL("ddg_html", "https://html.duckduckgo.com/html/?q=%s")
	endpoint := fmt.Sprintf(tmpl, url.QueryEscape(query))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SearchResult{}, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return SearchResult{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return SearchResult{}, err
	}

	lower := strings.ToLower(string(body))
	if resp.StatusCode == http.StatusAccepted ||
		resp.StatusCode == http.StatusTooManyRequests ||
		strings.Contains(lower, "captcha") ||
		strings.Contains(lower, "anomaly-modal") {
		return SearchResult{}, fmt.Errorf("duckduckgo-html bloqueou a requisição (HTTP %d / desafio)", resp.StatusCode)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SearchResult{}, fmt.Errorf("duckduckgo-html HTTP %d", resp.StatusCode)
	}

	matches := anchorRegex.FindAllStringSubmatch(string(body), 30)
	out := SearchResult{
		Query:    query,
		Provider: ddgHTMLProvider{}.Name(),
		Note:     "Coleta HTML passiva; resultados podem variar por bloqueio/CAPTCHA do provedor.",
	}

	seen := make(map[string]struct{})
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		rawURL := strings.TrimSpace(m[1])
		if parsed, err := url.Parse(rawURL); err == nil {
			if uddg := parsed.Query().Get("uddg"); uddg != "" {
				rawURL = uddg
			}
		}
		title := strings.TrimSpace(tagRegex.ReplaceAllString(m[2], ""))
		if rawURL == "" || title == "" {
			continue
		}
		if _, ok := seen[rawURL]; ok {
			continue
		}
		seen[rawURL] = struct{}{}
		out.Results = append(out.Results, SearchItem{
			Title: title,
			Text:  title,
			URL:   rawURL,
		})
		if len(out.Results) >= 15 {
			break
		}
	}

	if len(out.Results) == 0 {
		return SearchResult{}, errors.New("nenhum resultado HTML extraído")
	}
	return out, nil
}

func (c *Client) Search(ctx context.Context, query string) (SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return SearchResult{}, err
	}
	query = strings.TrimSpace(query)
	if query == "" {
		return SearchResult{}, errors.New("informe os termos de pesquisa")
	}
	if c == nil || c.HTTP == nil {
		return SearchResult{}, errors.New("cliente OSINT não inicializado")
	}

	dorks := parseDorks(query)

	var providers []searchProvider
	if searxURL := c.fonteEnv("searxng_search"); searxURL != "" {
		providers = append(providers, searxngProvider{baseURL: searxURL})
	}
	if c.fonteEnv("brave_search") != "" {
		providers = append(providers, braveSearchProvider{})
	}
	providers = append(
		providers,
		wikipediaProvider{},
		duckDuckGoInstantProvider{},
		ddgHTMLProvider{},
	)

	var errs []string
	for _, p := range providers {
		if err := ctx.Err(); err != nil {
			return SearchResult{}, err
		}
		res, err := p.Search(ctx, c, query)
		if err != nil {
			errs = append(errs, p.Name()+": "+err.Error())
			continue
		}
		res.Dorks = dorks
		if len(errs) > 0 {
			res.Note += " | Fallbacks com erro: " + strings.Join(errs, "; ")
		}
		return res, nil
	}

	return SearchResult{}, errors.New("falha em todos os provedores: " + strings.Join(errs, " | "))
}
