# SENTINEL OSINT

**Central de investigação em fontes públicas — ferramenta CLI em Go**

Versão: 0.3.x  
Linguagem: Go  
Plataforma principal: Linux (LMDE 7 / Debian 13)  
Categoria: OSINT (Open Source Intelligence)

---

## 1. Sobre o projeto

O **Sentinel OSINT** é uma ferramenta de linha de comando desenvolvida em Go para auxiliar na coleta, organização e análise de informações disponíveis publicamente na internet e em arquivos fornecidos pelo usuário.

O projeto reúne diferentes módulos de investigação em uma única ferramenta, permitindo executar consultas individuais ou utilizar uma interface interativa no terminal.

O objetivo é criar uma central OSINT modular, leve, extensível e gratuita, com foco em fontes públicas e investigações autorizadas.

## 2. Objetivos

- Centralizar diferentes ferramentas OSINT em um único programa.
- Automatizar consultas em fontes públicas.
- Organizar resultados de diferentes módulos.
- Manter histórico de investigações.
- Gerar relatórios exportáveis.
- Facilitar a correlação de informações públicas.
- Oferecer uma interface interativa acessível pelo terminal.
- Manter compatibilidade com distribuições Linux.

## 3. Módulos disponíveis

| Módulo | Função |
|---|---|
| Username | Verificação de nomes de usuário em serviços públicos. |
| E-mail | Análise estrutural e verificações públicas de domínio. |
| Domínio | Consulta de informações públicas e subdomínios. |
| IP | Consulta de informações públicas sobre endereços IP. |
| Telefone | Validação estrutural de números. |
| Metadados | Análise de metadados de arquivos. |
| Pesquisa web | Pesquisa de informações disponíveis na internet. |
| Histórico | Consulta de investigações anteriores. |
| Relatórios | Exportação dos resultados. |

**Observação:** a disponibilidade e a profundidade das consultas dependem das fontes implementadas em cada módulo. A presença de um módulo não significa que todas as funcionalidades estejam completas.

## 4. Interface de terminal

O Sentinel possui uma interface interativa que permite acessar os módulos sem precisar memorizar comandos.

Menu planejado:

```text
╔══════════════════════════════════════════════╗
║                 SENTINEL OSINT               ║
║       CENTRAL DE INTELIGÊNCIA DIGITAL       ║
╠══════════════════════════════════════════════╣
║                                              ║
║  01  Investigar username                     ║
║  02  Investigar e-mail                       ║
║  03  Investigar domínio                      ║
║  04  Inteligência de IP                      ║
║  05  Validar telefone                        ║
║  06  Analisar metadados                      ║
║  07  Pesquisa na web                         ║
║                                              ║
║  08  Histórico de investigações              ║
║  09  Gerar relatório                         ║
║                                              ║
║  00  Sair                                    ║
╚══════════════════════════════════════════════╝
```

Controles desejados:

- Setas direcionais: navegar.
- Enter: selecionar.
- Esc: voltar.
- Q: sair.

**Estado da interface:** a navegação e o retorno entre telas ainda precisam de aperfeiçoamento. Há relatos de lentidão nas setas e dificuldade para retornar ao menu depois de selecionar uma opção.

## 5. Tecnologias

- **Go:** linguagem principal.
- **Linux:** plataforma de desenvolvimento e execução.
- **Terminal:** interface de utilização.
- **Fontes públicas:** obtenção de informações OSINT.
- **HTML e JSON:** formatos de relatório previstos.

## 6. Estrutura do projeto

Estrutura de referência:

```text
sentinel-osint/
├── cmd/
│   └── sentinel/
│       └── main.go
│
├── internal/
│   └── osint/
│       ├── username/
│       ├── email/
│       ├── domain/
│       ├── ip/
│       ├── phone/
│       ├── metadata/
│       └── search/
│
├── database/
├── config/
├── reports/
├── go.mod
└── README.md
```

A estrutura exata pode variar conforme a implementação atual.

## 7. Requisitos

- Linux 64 bits.
- Go instalado.
- Conexão com a internet para consultas em fontes online.
- Terminal compatível com sequências ANSI para recursos visuais.

Distribuição de referência: LMDE 7 (Debian 13).

## 8. Instalação

Instale as ferramentas necessárias:

```bash
sudo apt update
sudo apt install -y golang-go unzip ca-certificates
```

Entre na pasta do projeto:

```bash
cd ~/Downloads/sentinel-osint-v03
```

Execute os testes:

```bash
go test ./...
go vet ./...
```

Compile:

```bash
go build -o sentinel ./cmd/sentinel
```

Instale:

```bash
sudo install -m 755 sentinel /usr/local/bin/sentinel
```

Atualize o cache do shell:

```bash
hash -r
```

## 9. Utilização

Abrir a interface:

```bash
sentinel
```

Executar verificações diretamente:

```bash
sentinel username octocat
sentinel email contato@example.org
sentinel domain example.org
sentinel ip 1.1.1.1
sentinel phone +5511999999999
sentinel metadata arquivo.pdf
sentinel search "documentação Golang"
```

Os comandos disponíveis dependem da versão instalada.

## 10. Relatórios e histórico

O projeto prevê recursos para:

- Registrar investigações.
- Consultar resultados anteriores.
- Exportar resultados em JSON.
- Gerar relatórios em HTML.
- Organizar informações coletadas por investigação.

A implementação e a persistência de cada recurso devem ser verificadas na versão utilizada.

## 11. Segurança e uso responsável

O Sentinel OSINT deve ser utilizado exclusivamente para:

- Pesquisas em fontes públicas.
- Auditorias autorizadas.
- Investigações próprias.
- Análise de infraestrutura sob autorização.
- Pesquisa acadêmica e educacional.

Não deve ser utilizado para:

- Invadir contas ou sistemas.
- Contornar mecanismos de autenticação.
- Obter informações privadas sem autorização.
- Perseguir, assediar ou expor pessoas.
- Realizar vigilância indevida.

Consultas a endereços IP, domínios, e-mails e outros identificadores devem respeitar a legislação aplicável e os direitos de privacidade.

## 12. Desenvolvimento futuro

Possíveis evoluções:

- [ ] Interface TUI redesenhada.
- [ ] Navegação fluida e retorno consistente ao menu.
- [ ] Painel de resultados com cores e tabelas.
- [ ] Sistema de correlação entre resultados.
- [ ] Histórico persistente.
- [ ] Relatórios HTML mais completos.
- [ ] Exportação estruturada em JSON.
- [ ] Mais fontes públicas de consulta.
- [ ] Configurações personalizáveis.
- [ ] Melhor gerenciamento de tarefas simultâneas.
- [ ] Testes automatizados para todos os módulos.

## 13. Filosofia do projeto

O Sentinel OSINT busca reunir ferramentas de inteligência de fontes abertas em uma central única, organizada e acessível.

A prioridade é construir uma ferramenta confiável, modular, eficiente e transparente, na qual cada investigação possa ser acompanhada, analisada e documentada.

---

**SENTINEL OSINT**  
*Inteligência em fontes abertas. Informação organizada. Investigação responsável.*
