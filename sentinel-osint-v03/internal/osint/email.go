package osint

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

type BreachInfo struct {
	Source string   `json:"source"`
	Names  []string `json:"names,omitempty"`
	Count  int      `json:"count"`
	Note   string   `json:"note,omitempty"`
}

type GravatarInfo struct {
	Found       bool   `json:"found"`
	DisplayName string `json:"display_name,omitempty"`
	ProfileURL  string `json:"profile_url,omitempty"`
}

type EmailResult struct {
	Email          string        `json:"email"`
	Normalized     string        `json:"normalized"`
	SyntaxValid    bool          `json:"syntax_valid"`
	Domain         string        `json:"domain,omitempty"`
	DisposableHint bool          `json:"disposable_hint"`
	MD5Hash        string        `json:"md5_hash,omitempty"`
	SHA256Hash     string        `json:"sha256_hash,omitempty"`
	MX             []string      `json:"mx_records,omitempty"`
	HasSPF         bool          `json:"has_spf"`
	HasDMARC       bool          `json:"has_dmarc"`
	DMARCPolicy    string        `json:"dmarc_policy,omitempty"`
	Gravatar       *GravatarInfo `json:"gravatar,omitempty"`
	Breaches       *BreachInfo   `json:"breaches,omitempty"`
	Note           string        `json:"note"`
}

var emailLocalRegex = regexp.MustCompile("^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")

var disposableDomains = map[string]struct{}{
	"mailinator.com":  {},
	"guerrillamail.com": {},
	"10minutemail.com":  {},
	"tempmail.com":      {},
	"yopmail.com":       {},
	"sharklasers.com":   {},
}

func (c *Client) Email(ctx context.Context, addr string) (EmailResult, error) {
	if err := ctx.Err(); err != nil {
		return EmailResult{}, err
	}

	raw := strings.TrimSpace(addr)
	out := EmailResult{
		Email: raw,
		Note:  "Checagem passiva: não envia e-mail nem confirma caixa postal. Ausência em APIs públicas não garante que o endereço nunca vazou.",
	}

	if len(raw) > 254 || strings.Count(raw, "@") != 1 {
		return out, errors.New("endereço de e-mail inválido")
	}

	parts := strings.SplitN(raw, "@", 2)
	local := parts[0]
	domain := strings.TrimSuffix(strings.ToLower(parts[1]), ".")
	if !emailLocalRegex.MatchString(local) || strings.Contains(local, "..") {
		return out, errors.New("formato de e-mail inválido")
	}
	if domain == "" || !strings.Contains(domain, ".") {
		return out, errors.New("domínio de e-mail inválido")
	}

	normalized := strings.ToLower(local) + "@" + domain
	md5Sum := md5.Sum([]byte(normalized))
	shaSum := sha256.Sum256([]byte(normalized))

	out.Normalized = normalized
	out.SyntaxValid = true
	out.Domain = domain
	out.MD5Hash = hex.EncodeToString(md5Sum[:])
	out.SHA256Hash = hex.EncodeToString(shaSum[:])
	_, out.DisposableHint = disposableDomains[domain]

	// 1. MX e políticas SPF/DMARC.
	if mx, err := net.DefaultResolver.LookupMX(ctx, domain); err == nil {
		for _, m := range mx {
			out.MX = append(out.MX, strings.TrimSuffix(m.Host, "."))
		}
	} else {
		out.Note += " DNS MX não encontrado ou indisponível."
	}

	if txts, err := net.DefaultResolver.LookupTXT(ctx, domain); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
				out.HasSPF = true
				break
			}
		}
	}

	if dmarcTXTs, err := net.DefaultResolver.LookupTXT(ctx, "_dmarc."+domain); err == nil {
		for _, t := range dmarcTXTs {
			low := strings.ToLower(strings.TrimSpace(t))
			if strings.HasPrefix(low, "v=dmarc1") {
				out.HasDMARC = true
				for _, part := range strings.Split(low, ";") {
					part = strings.TrimSpace(part)
					if strings.HasPrefix(part, "p=") {
						out.DMARCPolicy = strings.TrimPrefix(part, "p=")
						break
					}
				}
				break
			}
		}
	}

	if c == nil || c.HTTP == nil {
		return out, nil
	}

	// 2. Perfil público Gravatar (best-effort).
	out.Gravatar = c.lookupGravatar(ctx, out.MD5Hash)

	// 3. Vazamentos (HIBP se houver chave; senão XposedOrNot).
	out.Breaches = c.lookupBreaches(ctx, normalized)

	return out, nil
}

func (c *Client) lookupGravatar(ctx context.Context, md5Hash string) *GravatarInfo {
	var payload struct {
		Entry []struct {
			DisplayName string `json:"displayName"`
			ProfileURL  string `json:"profileUrl"`
		} `json:"entry"`
	}
	endpoint := "https://en.gravatar.com/" + url.PathEscape(md5Hash) + ".json"
	if err := c.getJSON(ctx, endpoint, &payload); err != nil || len(payload.Entry) == 0 {
		return &GravatarInfo{Found: false}
	}
	return &GravatarInfo{
		Found:       true,
		DisplayName: payload.Entry[0].DisplayName,
		ProfileURL:  payload.Entry[0].ProfileURL,
	}
}

func (c *Client) lookupBreaches(ctx context.Context, email string) *BreachInfo {
	if apiKey := strings.TrimSpace(os.Getenv("HIBP_API_KEY")); apiKey != "" {
		endpoint := "https://haveibeenpwned.com/api/v3/breachedaccount/" + url.PathEscape(email) + "?truncateResponse=true"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err == nil {
			req.Header.Set("User-Agent", userAgent)
			req.Header.Set("hibp-api-key", apiKey)
			if resp, err := c.HTTP.Do(req); err == nil {
				defer resp.Body.Close()
				switch resp.StatusCode {
				case http.StatusNotFound:
					return &BreachInfo{Source: "hibp", Count: 0}
				case http.StatusOK:
					var items []struct {
						Name string `json:"Name"`
					}
					if err := decodeJSONLimited(resp.Body, &items); err == nil {
						names := make([]string, 0, len(items))
						for _, it := range items {
							if it.Name != "" {
								names = append(names, it.Name)
							}
						}
						return &BreachInfo{Source: "hibp", Names: names, Count: len(names)}
					}
				default:
					return &BreachInfo{Source: "hibp", Note: fmt.Sprintf("HTTP %d", resp.StatusCode)}
				}
			}
		}
	}

	// Fallback público sem chave: XposedOrNot.
	endpoint := "https://api.xposedornot.com/v1/check-email/" + url.PathEscape(email)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return &BreachInfo{Source: "xposedornot", Note: err.Error()}
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return &BreachInfo{Source: "xposedornot", Note: err.Error()}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return &BreachInfo{Source: "xposedornot", Count: 0}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &BreachInfo{Source: "xposedornot", Note: fmt.Sprintf("HTTP %d", resp.StatusCode)}
	}

	var payload struct {
		Breaches [][]string `json:"breaches"`
	}
	if err := decodeJSONLimited(resp.Body, &payload); err != nil {
		return &BreachInfo{Source: "xposedornot", Note: "resposta inválida"}
	}

	seen := make(map[string]struct{})
	var names []string
	for _, group := range payload.Breaches {
		for _, name := range group {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				names = append(names, name)
			}
		}
	}
	return &BreachInfo{Source: "xposedornot", Names: names, Count: len(names)}
}
