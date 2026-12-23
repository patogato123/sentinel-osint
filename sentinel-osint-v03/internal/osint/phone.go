package osint

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"unicode"
)

type CarrierInfo struct {
	Provider    string `json:"provider,omitempty"`
	LineType    string `json:"line_type,omitempty"`
	Location    string `json:"location,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Source      string `json:"source"`
}

type PhoneResult struct {
	Raw          string       `json:"raw"`
	Normalized   string       `json:"normalized"`
	Digits       string       `json:"digits"`
	CountryGuess string       `json:"country_guess,omitempty"`
	AreaCode     string       `json:"area_code,omitempty"`
	LineHint     string       `json:"line_hint,omitempty"`
	ValidFormat  bool         `json:"valid_format"`
	Carrier      *CarrierInfo `json:"carrier,omitempty"`
	Note         string       `json:"note"`
}

func normalizePhone(input string) (raw, normalized, digits string) {
	raw = strings.TrimSpace(input)
	if raw == "" {
		return raw, "", ""
	}

	var b strings.Builder
	for i, r := range raw {
		if r == '+' && i == 0 {
			b.WriteRune(r)
			continue
		}
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}

	cleaned := b.String()
	if strings.HasPrefix(cleaned, "00") && len(cleaned) > 4 {
		cleaned = "+" + cleaned[2:]
	}
	if !strings.HasPrefix(cleaned, "+") && len(cleaned) >= 10 {
		cleaned = "+" + cleaned
	}

	digits = strings.TrimPrefix(cleaned, "+")
	return raw, cleaned, digits
}

func classifyPhone(digits string) (country, area, lineHint string, valid bool) {
	if len(digits) < 7 || len(digits) > 15 {
		return "", "", "", false
	}

	switch {
	case strings.HasPrefix(digits, "55") && (len(digits) == 12 || len(digits) == 13):
		area = digits[2:4]
		local := digits[4:]
		if len(local) == 9 && local[0] == '9' {
			lineHint = "mobile-hint"
		} else if len(local) == 8 {
			lineHint = "fixed-or-legacy-hint"
		}
		return "BR", area, lineHint, true

	case strings.HasPrefix(digits, "1") && len(digits) == 11:
		return "US/CA", digits[1:4], "nanp", true

	case strings.HasPrefix(digits, "351") && len(digits) == 12:
		return "PT", digits[3:5], "e164-hint", true

	default:
		return "INTL", "", "unverified-plan", true
	}
}

func (c *Client) Phone(ctx context.Context, input string) (PhoneResult, error) {
	if err := ctx.Err(); err != nil {
		return PhoneResult{}, err
	}

	raw, normalized, digits := normalizePhone(input)
	if digits == "" {
		return PhoneResult{}, errors.New("número de telefone vazio ou inválido")
	}

	country, area, lineHint, valid := classifyPhone(digits)
	out := PhoneResult{
		Raw:          raw,
		Normalized:   normalized,
		Digits:       digits,
		CountryGuess: country,
		AreaCode:     area,
		LineHint:     lineHint,
		ValidFormat:  valid,
		Note:         "Análise heurística de formato E.164; não confirma titularidade nem linha ativa sem fonte autorizada.",
	}

	if !valid {
		return out, errors.New("número fora do intervalo E.164 (7 a 15 dígitos)")
	}

	if c != nil && c.HTTP != nil {
		if apiKey := strings.TrimSpace(os.Getenv("NUMVERIFY_API_KEY")); apiKey != "" {
			if info := c.lookupNumverify(ctx, digits, apiKey); info != nil {
				out.Carrier = info
			}
		}
	}

	return out, nil
}

func (c *Client) lookupNumverify(ctx context.Context, digits, apiKey string) *CarrierInfo {
	var payload struct {
		Valid       bool   `json:"valid"`
		CountryCode string `json:"country_code"`
		Location    string `json:"location"`
		Carrier     string `json:"carrier"`
		LineType    string `json:"line_type"`
	}

	endpoint := "http://apilayer.net/api/validate?access_key=" + url.QueryEscape(apiKey) +
		"&number=" + url.QueryEscape(digits) + "&format=1"

	if err := c.getJSON(ctx, endpoint, &payload); err != nil || !payload.Valid {
		return nil
	}

	return &CarrierInfo{
		Provider:    payload.Carrier,
		LineType:    payload.LineType,
		Location:    payload.Location,
		CountryCode: payload.CountryCode,
		Source:      "numverify",
	}
}
