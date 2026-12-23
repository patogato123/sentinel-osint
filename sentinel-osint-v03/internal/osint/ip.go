package osint

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
)

type GeoASNInfo struct {
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`
	ISP     string `json:"isp,omitempty"`
	Org     string `json:"org,omitempty"`
	ASN     string `json:"asn,omitempty"`
}

type IPResult struct {
	IP         string      `json:"ip"`
	Version    string      `json:"version"`
	Valid      bool        `json:"valid"`
	Public     bool        `json:"public"`
	ReverseDNS []string    `json:"reverse_dns,omitempty"`
	GeoASN     *GeoASNInfo `json:"geo_asn,omitempty"`
	RDAP       any         `json:"rdap,omitempty"`
	Note       string      `json:"note"`
}

func isPublicIP(ip net.IP) bool {
	return ip != nil &&
		!ip.IsPrivate() &&
		!ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!ip.IsUnspecified()
}

func ipVersion(ip net.IP) string {
	if ip.To4() != nil {
		return "IPv4"
	}
	return "IPv6"
}

func (c *Client) IP(ctx context.Context, input string) (IPResult, error) {
	if err := ctx.Err(); err != nil {
		return IPResult{}, err
	}

	raw := strings.TrimSpace(input)
	ip := net.ParseIP(raw)
	if ip == nil {
		return IPResult{}, errors.New("endereço IP inválido")
	}

	public := isPublicIP(ip)
	out := IPResult{
		IP:      ip.String(),
		Version: ipVersion(ip),
		Valid:   true,
		Public:  public,
		Note:    "Geolocalização de IP é aproximada e não identifica pessoa, dispositivo exato nem endereço residencial.",
	}

	if names, err := net.DefaultResolver.LookupAddr(ctx, ip.String()); err == nil {
		for _, n := range names {
			out.ReverseDNS = append(out.ReverseDNS, strings.TrimSuffix(n, "."))
		}
	}

	if public && c != nil && c.HTTP != nil {
		if geo := c.lookupIPGeoASN(ctx, ip.String()); geo != nil {
			out.GeoASN = geo
		}

		var rdap any
		if err := c.getJSON(ctx, "https://rdap.org/ip/"+url.PathEscape(ip.String()), &rdap); err == nil {
			out.RDAP = rdap
		}
	}

	return out, nil
}

func (c *Client) lookupIPGeoASN(ctx context.Context, ip string) *GeoASNInfo {
	var raw struct {
		Status     string `json:"status"`
		Country    string `json:"country"`
		RegionName string `json:"regionName"`
		City       string `json:"city"`
		ISP        string `json:"isp"`
		Org        string `json:"org"`
		AS         string `json:"as"`
	}

	endpoint := "http://ip-api.com/json/" + url.PathEscape(ip) + "?fields=status,country,regionName,city,isp,org,as"
	if err := c.getJSON(ctx, endpoint, &raw); err != nil || raw.Status != "success" {
		return nil
	}

	asn := raw.AS
	if fields := strings.Fields(raw.AS); len(fields) > 0 {
		asn = fields[0]
	}

	return &GeoASNInfo{
		Country: raw.Country,
		Region:  raw.RegionName,
		City:    raw.City,
		ISP:     raw.ISP,
		Org:     raw.Org,
		ASN:     asn,
	}
}
