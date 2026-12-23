package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"sentinel-osint/internal/banco"
	"sentinel-osint/internal/osint"
	"sentinel-osint/internal/report"
	"sentinel-osint/tui"
)

func main() {
	timeout := flag.Duration("timeout", osint.DefaultTimeout, "timeout das requisições OSINT")
	version := flag.String("version", "0.3.1", "versão do aplicativo")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := osint.NewClient(*timeout)
	svc := osint.NewService(client)
	exporter := report.NewExporter()
	_ = banco.NovoBanco()

	app := tui.NewApp(tui.Config{
		Service:  svc,
		Exporter: exporter,
		Version:  *version,
	})

	if err := tui.Run(ctx, app, os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}
