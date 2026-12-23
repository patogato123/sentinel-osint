package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

type HistoryEntry struct {
	At     time.Time
	Module string
	Target string
}

type ServiceExecutor interface {
	Execute(ctx context.Context, module, target string) (any, error)
}

type HistoryStore interface {
	Append(ctx context.Context, entry HistoryEntry) error
	List(ctx context.Context) ([]HistoryEntry, error)
}

type ReportExporter interface {
	FormatText(v any) string
	SaveReport(path, format, tool, target string, result any) error
}

type Config struct {
	Service  ServiceExecutor
	History  HistoryStore
	Exporter ReportExporter
	Version  string
}

type moduleSpec struct {
	Key         string
	Name        string
	Placeholder string
}

var modules = []moduleSpec{
	{Key: "username", Name: "Username", Placeholder: "ex: usuario123"},
	{Key: "email", Name: "Email", Placeholder: "ex: nome.2026@dominio.com"},
	{Key: "domain", Name: "Domain", Placeholder: "ex: exemplo.com.br"},
	{Key: "ip", Name: "IP", Placeholder: "ex: 8.8.8.8"},
	{Key: "phone", Name: "Phone", Placeholder: "ex: +5511999998888"},
	{Key: "metadata", Name: "Metadata", Placeholder: "ex: /caminho/arquivo.jpg"},
	{Key: "search", Name: "Search", Placeholder: "ex: termo de pesquisa 2026"},
}

type App struct {
	cfg ServiceExecutor
	hist HistoryStore
	exp  ReportExporter

	version string

	selectedModule int
	editingTarget  bool
	target         string
	status         string
	output         string
	outputLines    []string
	scrollY        int
	lastViewRows   int
	lastResult     any
	history        []HistoryEntry

	prevBuf     *screenBuffer
	forceRedraw bool
}

func NewApp(cfg Config) *App {
	ver := strings.TrimSpace(cfg.Version)
	if ver == "" {
		ver = "dev"
	}
	return &App{
		cfg:          cfg.Service,
		hist:         cfg.History,
		exp:          cfg.Exporter,
		version:      ver,
		lastViewRows: 12,
		status:       "Pronto. Setas/1-7 modulo, / ou i alvo, Enter rodar, j/k/g/G/PgUp/PgDn pager.",
	}
}

func NumberToKey(digit string) string {
	switch digit {
	case "1":
		return "mod:1"
	case "2":
		return "mod:2"
	case "3":
		return "mod:3"
	case "4":
		return "mod:4"
	case "5":
		return "mod:5"
	case "6":
		return "mod:6"
	case "7":
		return "mod:7"
	default:
		return "rune:" + digit
	}
}

func parseRuneKey(key string) (rune, bool) {
	if !strings.HasPrefix(key, "rune:") {
		return 0, false
	}
	raw := strings.TrimPrefix(key, "rune:")
	if raw == "" {
		return 0, false
	}
	r, _ := utf8.DecodeRuneInString(raw)
	if r == utf8.RuneError && raw != string(utf8.RuneError) {
		return 0, false
	}
	return r, true
}

func (a *App) currentModule() moduleSpec {
	if a.selectedModule < 0 || a.selectedModule >= len(modules) {
		a.selectedModule = 0
	}
	return modules[a.selectedModule]
}

func (a *App) setOutput(text string) {
	a.output = text
	clean := strings.ReplaceAll(stripANSI(text), "\r\n", "\n")
	if clean == "" {
		a.outputLines = nil
	} else {
		a.outputLines = strings.Split(clean, "\n")
	}
	a.scrollY = 0
}

func (a *App) maxScroll() int {
	view := a.lastViewRows
	if view < 1 {
		view = 1
	}
	maxY := len(a.outputLines) - view
	if maxY < 0 {
		return 0
	}
	return maxY
}

func (a *App) scrollBy(delta int) {
	next := a.scrollY + delta
	maxY := a.maxScroll()
	if next < 0 {
		next = 0
	}
	if next > maxY {
		next = maxY
	}
	a.scrollY = next
}

func (a *App) prettyJSONOutput() {
	raw := strings.TrimSpace(stripANSI(a.output))
	if raw == "" {
		a.status = "Nada para formatar."
		return
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(raw), "", "  "); err != nil {
		if a.lastResult != nil {
			if b, err2 := json.MarshalIndent(a.lastResult, "", "  "); err2 == nil {
				a.setOutput(string(b))
				a.status = "JSON formatado a partir do ultimo resultado."
				return
			}
		}
		a.status = "Saida nao e JSON valido."
		return
	}
	a.setOutput(buf.String())
	a.status = "JSON indentado (use j/k, PgUp/PgDn, g/G)."
}

func (a *App) HandleKey(ctx context.Context, key string) bool {
	if key == "ctrl+c" {
		return true
	}

	if a.editingTarget {
		switch key {
		case "esc":
			a.editingTarget = false
			a.status = "Edicao cancelada. Atalhos ativos."
			return false
		case "enter":
			a.editingTarget = false
			a.runCurrent(ctx)
			return false
		case "backspace":
			if len(a.target) > 0 {
				_, size := utf8.DecodeLastRuneInString(a.target)
				a.target = a.target[:len(a.target)-size]
			}
			return false
		}
		if r, ok := parseRuneKey(key); ok {
			if r >= 32 || r == '\t' {
				a.target += string(r)
			}
		}
		return false
	}

	switch key {
	case "q":
		return true
	case "up":
		a.selectedModule = (a.selectedModule - 1 + len(modules)) % len(modules)
		a.status = "Modulo: " + a.currentModule().Name
		return false
	case "down":
		a.selectedModule = (a.selectedModule + 1) % len(modules)
		a.status = "Modulo: " + a.currentModule().Name
		return false
	case "j", "rune:j":
		a.scrollBy(1)
		return false
	case "k", "rune:k":
		a.scrollBy(-1)
		return false
	case "ctrl+d", "pgdn", "pagedown":
		step := a.lastViewRows / 2
		if step < 1 {
			step = 1
		}
		a.scrollBy(step)
		return false
	case "ctrl+u", "pgup", "pageup":
		step := a.lastViewRows / 2
		if step < 1 {
			step = 1
		}
		a.scrollBy(-step)
		return false
	case "g", "rune:g":
		a.scrollY = 0
		a.status = "Topo do resultado."
		return false
	case "G", "rune:G":
		a.scrollY = a.maxScroll()
		a.status = "Fim do resultado."
		return false
	case "f", "rune:f":
		a.prettyJSONOutput()
		return false
	case "/", "rune:/", "i", "rune:i":
		a.editingTarget = true
		a.status = "Digitando alvo (0-9, letras e simbolos liberados). Enter executa, Esc sai."
		return false
	case "enter":
		if strings.TrimSpace(a.target) == "" {
			a.editingTarget = true
			a.status = "Digite o alvo e pressione Enter."
			return false
		}
		a.runCurrent(ctx)
		return false
	case "backspace":
		if len(a.target) > 0 {
			_, size := utf8.DecodeLastRuneInString(a.target)
			a.target = a.target[:len(a.target)-size]
		}
		return false
	case "h", "rune:h":
		a.loadHistory(ctx)
		return false
	case "s", "rune:s":
		a.saveLastReport()
		return false
	case "mod:1", "mod:2", "mod:3", "mod:4", "mod:5", "mod:6", "mod:7":
		idx := int(key[len(key)-1] - '1')
		if idx >= 0 && idx < len(modules) {
			a.selectedModule = idx
			a.status = "Modulo selecionado: " + modules[idx].Name
		}
		return false
	}

	return false
}

func (a *App) runCurrent(ctx context.Context) {
	mod := a.currentModule()
	target := strings.TrimSpace(a.target)
	if target == "" {
		a.status = "Alvo vazio."
		return
	}
	if a.cfg == nil {
		a.status = "Servico OSINT nao conectado."
		return
	}

	a.status = fmt.Sprintf("Executando %s em %s...", mod.Name, target)
	res, err := a.cfg.Execute(ctx, mod.Key, target)
	if err != nil {
		a.lastResult = nil
		a.status = "Erro: " + err.Error()
		a.setOutput(err.Error())
		return
	}

	a.lastResult = res
	if a.exp != nil {
		a.setOutput(a.exp.FormatText(res))
	} else {
		if b, err := json.MarshalIndent(res, "", "  "); err == nil {
			a.setOutput(string(b))
		} else {
			a.setOutput(fmt.Sprintf("%+v", res))
		}
	}
	a.status = fmt.Sprintf("Concluido: %s (%s) — %d linhas", mod.Name, target, len(a.outputLines))

	if a.hist != nil {
		entry := HistoryEntry{
			At:     time.Now().UTC(),
			Module: mod.Key,
			Target: target,
		}
		_ = a.hist.Append(ctx, entry)
		a.history = append([]HistoryEntry{entry}, a.history...)
	}
}

func (a *App) loadHistory(ctx context.Context) {
	if a.hist == nil {
		a.status = "Historico nao configurado."
		return
	}
	items, err := a.hist.List(ctx)
	if err != nil {
		a.status = "Falha ao ler historico: " + err.Error()
		return
	}
	a.history = items
	var lines []string
	for i, it := range items {
		if i >= 100 {
			break
		}
		lines = append(lines, fmt.Sprintf("%s  %-10s  %s", it.At.Local().Format("15:04:05"), it.Module, it.Target))
	}
	if len(lines) == 0 {
		a.setOutput("(historico vazio)")
	} else {
		a.setOutput(strings.Join(lines, "\n"))
	}
	a.status = fmt.Sprintf("Historico carregado (%d itens).", len(items))
}

func (a *App) saveLastReport() {
	if a.exp == nil {
		a.status = "Exportador de relatorio nao configurado."
		return
	}
	if strings.TrimSpace(a.output) == "" {
		a.status = "Nada para exportar ainda."
		return
	}
	mod := a.currentModule()
	filename := fmt.Sprintf("report_%s_%d.json", mod.Key, time.Now().Unix())
	payload := any(a.output)
	if a.lastResult != nil {
		payload = a.lastResult
	}
	if err := a.exp.SaveReport(filename, "json", mod.Key, a.target, payload); err != nil {
		a.status = "Erro ao salvar: " + err.Error()
		return
	}
	a.status = "Relatorio salvo em " + filename
}

func (a *App) Render(cols, rows int) []byte {
	next := newScreenBuffer(cols, rows)
	mod := a.currentModule()

	// Cabecalho
	next.writeText(0, 0, fmt.Sprintf("SENTINEL OSINT TUI (%s)", a.version), "\x1b[36m", true)
	modeLabel := "NAV"
	modeColor := "\x1b[33m"
	if a.editingTarget {
		modeLabel = "INPUT"
		modeColor = "\x1b[32m"
	}
	next.writeText(0, 1, fmt.Sprintf("Modo: %s  |  Modulo: %s", modeLabel, mod.Name), modeColor, true)

	// Campo de alvo
	targetDisp := a.target
	if targetDisp == "" {
		targetDisp = mod.Placeholder
	}
	cursor := ""
	if a.editingTarget {
		cursor = "_"
	}
	next.writeText(0, 2, fmt.Sprintf("Alvo: %s%s", targetDisp, cursor), "", a.editingTarget)

	// Lista de modulos
	for i, m := range modules {
		row := 4 + i
		if row >= rows-3 {
			break
		}
		prefix := "  "
		bold := false
		fg := ""
		if i == a.selectedModule {
			prefix = "> "
			bold = true
			fg = "\x1b[36m"
		}
		next.writeText(0, row, fmt.Sprintf("%s%d. %-10s", prefix, i+1, m.Name), fg, bold)
	}

	// Area de saida com pager tipo less
	outStart := 12
	if outStart < rows-2 {
		viewRows := rows - 2 - outStart
		if viewRows < 1 {
			viewRows = 1
		}
		a.lastViewRows = viewRows
		if a.scrollY > a.maxScroll() {
			a.scrollY = a.maxScroll()
		}

		total := len(a.outputLines)
		start := a.scrollY
		end := start + viewRows
		if end > total {
			end = total
		}

		pct := 100
		if total > 0 {
			pct = (end * 100) / total
		}
		header := fmt.Sprintf("--- SAIDA [%d-%d/%d | %d%%] ---", start+1, end, total, pct)
		if total == 0 {
			header = "--- SAIDA [0/0] ---"
		}
		next.writeText(0, outStart-1, header, "\x1b[90m", false)

		for i := start; i < end; i++ {
			r := outStart + (i - start)
			next.writeText(0, r, a.outputLines[i], "", false)
		}
	}

	// Rodape de status e atalhos
	if rows >= 2 {
		next.writeText(0, rows-2, a.status, "\x1b[33m", false)
		next.writeText(0, rows-1, "[Setas/1-7] Mod  [/] Alvo  [j/k/g/G/Pg] Scroll  [f] JSON  [s] Salvar  [q] Sair", "\x1b[90m", false)
	}

	frame := diffFrame(a.prevBuf, next, a.forceRedraw)
	a.prevBuf = next
	a.forceRedraw = false
	return frame
}
