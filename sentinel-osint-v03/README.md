# Sentinel OSINT v0.3.1

CLI/TUI em Go para investigação passiva em fontes públicas. A interface interativa usa apenas a biblioteca padrão do Go; não há dependências externas.

## Novidade da v0.3
- `sentinel` sem argumentos abre uma interface de terminal navegável por setas ↑/↓ e Enter.
- Seleção por números também disponível (1–9 e 0 para sair).
- Menu para os sete módulos existentes, histórico local e exportação do último resultado em HTML/JSON.
- Histórico salvo em `~/.local/share/sentinel-osint/history.jsonl` com permissões restritas ao usuário.
- Todos os comandos diretos e flags da v0.2 continuam disponíveis.

## Requisitos
Go 1.22+ e conexão à internet para consultas remotas. Em terminais Linux, a navegação por teclas usa chamadas ioctl diretamente e não depende de `stty` nem de comandos externos.

## Instalar no LMDE 7
```bash
sudo apt update
sudo apt install -y golang-go unzip ca-certificates
unzip sentinel-osint-v03.zip
cd sentinel-osint-v03
go test ./...
go vet ./...
go build -o sentinel ./cmd/sentinel
sudo install -m 0755 sentinel /usr/local/bin/sentinel
```

Depois, execute `sentinel` para abrir o menu.

## Comandos diretos preservados
```bash
sentinel -version
sentinel username octocat
sentinel domain example.org
sentinel -out dominio.html domain example.org
sentinel -json -out ip.json ip 1.1.1.1
sentinel email contato@example.org
sentinel phone +5511999999999
sentinel metadata ./arquivo.pdf
sentinel search "documentação Golang"
```

## Módulos e limitações
- `username`: verifica acessibilidade de páginas públicas; HTTP 200 não confirma identidade. Bloqueios são inconclusivos.
- `email`: valida sintaxe e consulta MX; não confirma caixa postal e não consulta vazamentos.
- `domain`: DNS, RDAP e nomes vistos em certificados públicos via crt.sh; CT pode conter nomes antigos ou wildcard e não prova que o host esteja ativo.
- `ip`: valida IP, DNS reverso e RDAP de IP público; não localiza uma pessoa.
- `phone`: valida estrutura e sugere código de país; não identifica titular nem localização.
- `metadata`: SHA-256, tamanho, MIME e data do sistema; EXIF/GPS embutido ainda não é extraído.
- `search`: DuckDuckGo Instant Answer API, não é busca web abrangente.

## Uso responsável
Use para investigação legítima, fontes públicas e alvos autorizados quando necessário. Não faça login, bypass, enumeração de contas privadas ou scraping agressivo. Respeite leis, privacidade, termos e limites das fontes. Os resultados são pistas, não prova de identidade.
