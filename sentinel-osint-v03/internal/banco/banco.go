package banco

import (
	"bufio"
	"context"
	"errors"
	"os"
	"strings"
)

// Fonte representa uma referência local ou endpoint público cadastrado para auditoria passiva.
type Fonte struct {
	Chave     string `json:"chave"`
	Modulo    string `json:"modulo"`
	Nome      string `json:"nome"`
	Origem    string `json:"origem"`
	EnvKey    string `json:"env_key,omitempty"`
	Descricao string `json:"descricao,omitempty"`
}

type Banco struct {
	fontes []Fonte
	porChave map[string]Fonte
}

// CatalogoPadrao concentra as origens usadas pelos módulos OSINT.
var CatalogoPadrao = []Fonte{
	{
		Chave:     "gravatar_json",
		Modulo:    "email",
		Nome:      "Gravatar Profile JSON",
		Origem:    "https://en.gravatar.com/%s.json",
		Descricao: "Perfil público por hash MD5 normalizado.",
	},
	{
		Chave:     "hibp_breach",
		Modulo:    "email",
		Nome:      "Have I Been Pwned v3",
		Origem:    "https://haveibeenpwned.com/api/v3/breachedaccount/%s?truncateResponse=true",
		EnvKey:    "HIBP_API_KEY",
		Descricao: "Consulta de vazamentos (requer chave em HIBP_API_KEY).",
	},
	{
		Chave:     "xposedornot_email",
		Modulo:    "email",
		Nome:      "XposedOrNot",
		Origem:    "https://api.xposedornot.com/v1/check-email/%s",
		Descricao: "Fallback público sem chave para vazamentos.",
	},
	{
		Chave:     "searxng_search",
		Modulo:    "search",
		Nome:      "SearXNG",
		Origem:    "",
		EnvKey:    "SEARXNG_URL",
		Descricao: "Meta-busca JSON self-hosted (ex.: http://localhost:8080).",
	},
	{
		Chave:     "ddg_html",
		Modulo:    "search",
		Nome:      "DuckDuckGo HTML Lite",
		Origem:    "https://html.duckduckgo.com/html/?q=%s",
		Descricao: "Coleta HTML passiva para dorks.",
	},
	{
		Chave:     "ddg_instant",
		Modulo:    "search",
		Nome:      "DuckDuckGo Instant Answer",
		Origem:    "https://api.duckduckgo.com/?q=%s&format=json&no_html=1&skip_disambig=1",
		Descricao: "Respostas instantâneas de fallback.",
	},
	{
		Chave:     "ip_api_geo",
		Modulo:    "ip",
		Nome:      "ip-api",
		Origem:    "http://ip-api.com/json/%s?fields=status,country,regionName,city,isp,org,as",
		Descricao: "ASN, ISP e geolocalização aproximada para IPs públicos.",
	},
	{
		Chave:     "rdap_ip",
		Modulo:    "ip",
		Nome:      "RDAP IP",
		Origem:    "https://rdap.org/ip/%s",
		Descricao: "Registro RDAP do bloco IP.",
	},
	{
		Chave:     "rdap_domain",
		Modulo:    "domain",
		Nome:      "RDAP Domain",
		Origem:    "https://rdap.org/domain/%s",
		Descricao: "Dados de registro do domínio.",
	},
	{
		Chave:     "crtsh_ct",
		Modulo:    "domain",
		Nome:      "crt.sh",
		Origem:    "https://crt.sh/?q=%%25.%s&output=json",
		Descricao: "Certificate Transparency para subdomínios públicos.",
	},
	{
		Chave:     "numverify_phone",
		Modulo:    "phone",
		Nome:      "Numverify",
		Origem:    "http://apilayer.net/api/validate?access_key=%s&number=%s&format=1",
		EnvKey:    "NUMVERIFY_API_KEY",
		Descricao: "Validação e operadora (requer NUMVERIFY_API_KEY).",
	},
	{
		Chave:     "brave_search",
		Modulo:    "search",
		Nome:      "Brave Search API",
		Origem:    "https://api.search.brave.com/res/v1/web/search?q=%s&count=15",
		EnvKey:    "BRAVE_SEARCH_API_KEY",
		Descricao: "Busca web via API oficial (evita CAPTCHA/202).",
	},
	{
		Chave:     "wikipedia_opensearch",
		Modulo:    "search",
		Nome:      "Wikipedia OpenSearch",
		Origem:    "https://en.wikipedia.org/w/api.php?action=opensearch&search=%s&limit=10&namespace=0&format=json",
		Descricao: "Fallback público gratuito sem chave para entidades e termos.",
	},
}

func NovoBanco(fontes ...Fonte) *Banco {
	if len(fontes) == 0 {
		fontes = CatalogoPadrao
	}
	cp := make([]Fonte, len(fontes))
	idx := make(map[string]Fonte, len(fontes))
	for i, f := range fontes {
		cp[i] = f
		if f.Chave != "" {
			idx[f.Chave] = f
		}
	}
	return &Banco{fontes: cp, porChave: idx}
}

func (b *Banco) Fontes() []Fonte {
	out := make([]Fonte, len(b.fontes))
	copy(out, b.fontes)
	return out
}

func (b *Banco) PorModulo(modulo string) []Fonte {
	modulo = strings.ToLower(strings.TrimSpace(modulo))
	var out []Fonte
	for _, f := range b.fontes {
		if strings.EqualFold(f.Modulo, modulo) {
			out = append(out, f)
		}
	}
	return out
}

// Origem retorna o template/URL da fonte, priorizando variável de ambiente quando definida.
func (b *Banco) Origem(chave string) (string, bool) {
	if b == nil {
		return "", false
	}
	f, ok := b.porChave[chave]
	if !ok {
		return "", false
	}
	if f.EnvKey != "" {
		if v := strings.TrimSpace(os.Getenv(f.EnvKey)); v != "" {
			return v, true
		}
	}
	if strings.TrimSpace(f.Origem) == "" {
		return "", false
	}
	return f.Origem, true
}

func (b *Banco) EnvValor(chave string) string {
	if b == nil {
		return ""
	}
	f, ok := b.porChave[chave]
	if !ok || f.EnvKey == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(f.EnvKey))
}

// BuscarTermoLocal procura ocorrências exatas/substring em um arquivo texto local autorizado.
func BuscarTermoLocal(ctx context.Context, arquivo, termo string, limite int) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	termo = strings.TrimSpace(termo)
	if termo == "" {
		return nil, errors.New("termo de busca vazio")
	}
	if limite <= 0 {
		limite = 50
	}

	f, err := os.Open(arquivo)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var hits []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := scanner.Text()
		if strings.Contains(line, termo) {
			hits = append(hits, line)
			if len(hits) >= limite {
				break
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return hits, nil
}
