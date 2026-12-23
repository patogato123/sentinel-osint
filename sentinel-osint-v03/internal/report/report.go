package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Report struct {
	Tool       string    `json:"tool"`
	Target     string    `json:"target"`
	CreatedAt  time.Time `json:"created_at"`
	Result     any       `json:"result"`
	Disclaimer string    `json:"disclaimer"`
}

type Exporter struct{}

func NewExporter() *Exporter {
	return &Exporter{}
}

func (e *Exporter) SaveReport(path, format, tool, target string, result any) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("caminho do relatório vazio")
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	}
	if format != "json" && format != "html" {
		return errors.New("formato de relatório deve ser json ou html")
	}

	r := Report{
		Tool:       tool,
		Target:     target,
		CreatedAt:  time.Now().UTC(),
		Result:     result,
		Disclaimer: "Resultados são pistas de fontes públicas, não prova de identidade. Respeite leis, privacidade e termos das fontes.",
	}

	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	if format == "json" {
		return e.PrintJSON(f, r)
	}

	const page = `<!doctype html><html lang="pt-br"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Sentinel OSINT — Relatório</title><style>body{font:16px system-ui;max-width:980px;margin:40px auto;padding:0 20px;background:#10151d;color:#e7edf5}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#192331;padding:20px;border-radius:10px}small{color:#aab7c6}h1{color:#8cc8ff}</style><h1>Sentinel OSINT</h1><h2>{{.Tool}} — {{.Target}}</h2><small>Gerado em {{.CreatedAt}}</small><pre>{{.Pretty}}</pre><p><small>{{.Disclaimer}}</small></p></html>`
	pretty, err := json.MarshalIndent(r.Result, "", "  ")
	if err != nil {
		return err
	}
	tmpl, err := template.New("report").Parse(page)
	if err != nil {
		return err
	}
	return tmpl.Execute(f, struct {
		Tool       string
		Target     string
		CreatedAt  string
		Pretty     string
		Disclaimer string
	}{
		Tool:       r.Tool,
		Target:     r.Target,
		CreatedAt:  r.CreatedAt.Format(time.RFC3339),
		Pretty:     string(pretty),
		Disclaimer: r.Disclaimer,
	})
}

func (e *Exporter) FormatText(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func (e *Exporter) PrintJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
