package osint

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type HTTPHeaderSummary struct {
	URL          string            `json:"url"`
	StatusCode   int               `json:"status_code"`
	FinalURL     string            `json:"final_url,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

type TLSInfo struct {
	Subject   string   `json:"subject,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	DNSNames  []string `json:"dns_names,omitempty"`
}

type DomainResult struct {
	Domain     string             `json:"domain"`
	Subdomains []string           `json:"subdomains,omitempty"`
	IPs        []string           `json:"ips,omitempty"`
	MX         []string           `json:"mx,omitempty"`
	NS         []string           `json:"ns,omitempty"`
	TXT        []string           `json:"txt,omitempty"`
	HTTP       *HTTPHeaderSummary `json:"http,omitempty"`
	TLS        *TLSInfo           `json:"tls,omitempty"`
	RDAP       any                `json:"rdap,omitempty"`
}

func NormalizeDomain(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.Split(s, "/")[0]
	s = strings.Split(s, ":")[0]
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.ContainsAny(s, " \t") {
		return "", errors.New("domínio inválido")
	}
	return s, nil
}

func (c *Client) Domain(ctx context.Context, input string) (DomainResult, error) {
	if err := ctx.Err(); err != nil {
		return DomainResult{}, err
	}
	d, err := NormalizeDomain(input)
	if err != nil {
		return DomainResult{}, err
	}

	out := DomainResult{Domain: d}

	if ips, err := net.DefaultResolver.LookupHost(ctx, d); err == nil {
		out.IPs = ips
	}
	if mx, err := net.DefaultResolver.LookupMX(ctx, d); err == nil {
		for _, x := range mx {
			out.MX = append(out.MX, strings.TrimSuffix(x.Host, "."))
		}
	}
	if ns, err := net.DefaultResolver.LookupNS(ctx, d); err == nil {
		for _, x := range ns {
			out.NS = append(out.NS, strings.TrimSuffix(x.Host, "."))
		}
	}
	if txt, err := net.DefaultResolver.LookupTXT(ctx, d); err == nil {
		out.TXT = txt
	}

	if c != nil && c.HTTP != nil {
		out.HTTP = c.probeHTTPHeaders(ctx, d)
		out.TLS = probeTLS(ctx, d)

		var rdap any
		if err := c.getJSON(ctx, "https://rdap.org/domain/"+url.PathEscape(d), &rdap); err == nil {
			out.RDAP = rdap
		}

		// Certificate Transparency: descoberta passiva de nomes já presentes em certificados públicos.
		var certs []struct {
			NameValue string `json:"name_value"`
		}
		if err := c.getJSON(ctx, "https://crt.sh/?q=%25."+url.QueryEscape(d)+"&output=json", &certs); err == nil {
			seen := make(map[string]bool)
			for _, cert := range certs {
				for _, name := range strings.Split(cert.NameValue, "\n") {
					name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*.")
					if name != "" && (name == d || strings.HasSuffix(name, "."+d)) && !seen[name] {
						seen[name] = true
						out.Subdomains = append(out.Subdomains, name)
					}
				}
			}
		}
	}

	return out, nil
}

func (c *Client) probeHTTPHeaders(ctx context.Context, domain string) *HTTPHeaderSummary {
	candidates := []string{"https://" + domain, "http://" + domain}
	for _, rawURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", userAgent)

		resp, err := c.HTTP.Do(req)
		if err != nil {
			reqGet, errGet := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
			if errGet != nil {
				continue
			}
			reqGet.Header.Set("User-Agent", userAgent)
			resp, err = c.HTTP.Do(reqGet)
			if err != nil {
				continue
			}
		}

		interesting := []string{
			"Server",
			"X-Powered-By",
			"Content-Type",
			"Strict-Transport-Security",
			"X-Frame-Options",
			"Location",
		}
		hdrs := make(map[string]string)
		for _, k := range interesting {
			if v := resp.Header.Get(k); v != "" {
				hdrs[k] = v
			}
		}

		finalURL := ""
		if resp.Request != nil && resp.Request.URL != nil {
			finalURL = resp.Request.URL.String()
		}
		_ = resp.Body.Close()

		return &HTTPHeaderSummary{
			URL:        rawURL,
			StatusCode: resp.StatusCode,
			FinalURL:   finalURL,
			Headers:    hdrs,
		}
	}
	return nil
}

func probeTLS(ctx context.Context, domain string) *TLSInfo {
	dialer := &tls.Dialer{
		Config: &tls.Config{
			ServerName: domain,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(domain, "443"))
	if err != nil {
		return nil
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}

	leaf := state.PeerCertificates[0]
	seen := make(map[string]struct{})
	var dnsNames []string
	for _, n := range leaf.DNSNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if _, exists := seen[n]; !exists {
			seen[n] = struct{}{}
			dnsNames = append(dnsNames, n)
		}
	}
	if len(dnsNames) > 25 {
		dnsNames = dnsNames[:25]
	}

	return &TLSInfo{
		Subject:   leaf.Subject.CommonName,
		Issuer:    leaf.Issuer.CommonName,
		NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  leaf.NotAfter.UTC().Format(time.RFC3339),
		DNSNames:  dnsNames,
	}
}
