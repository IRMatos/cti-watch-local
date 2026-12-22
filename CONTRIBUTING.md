# Contribuindo com o CTI Watch Local

Obrigado pelo interesse. Este guia explica como montar o ambiente, como o
projeto é organizado e como estender ou corrigir cada parte.

O aplicativo é feito para rodar **local**, sem nuvem: um backend FastAPI, um
banco SQLite e uma SPA em JavaScript puro (sem build, sem framework). Toda a
configuração e todos os dados ficam na pasta `data/`, que **não** é
versionada — um clone novo sobe zerado.

## Ambiente de desenvolvimento

Requer Python 3.10 ou mais recente.

```
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python run.py
```

No Windows, `iniciar.bat` faz isso tudo e abre o navegador em
http://localhost:8000. Na primeira execução o banco (`data/ctiwatch.db`) e o
`data/config.json` são criados a partir dos padrões em `ctiwatch/config.py`.

Não há passo de build do frontend: edite os arquivos em `ctiwatch/static/` e
recarregue o navegador. Mudanças em arquivos `.py` do backend pedem reiniciar
o servidor.

## Estrutura do projeto

```
run.py                     ponto de entrada (sobe o uvicorn + abre o navegador)
iniciar.bat                atalho de instalação/execução no Windows
requirements.txt           dependências Python
ctiwatch/
  main.py                  API FastAPI e serviço dos estáticos (todas as rotas /api/*)
  config.py                DEFAULT_CONFIG + leitura/escrita de data/config.json
  db.py                    conexão SQLite, schema, migrações e utilidades de data/setor
  scheduler.py             agendador em thread que roda cada coletor no intervalo
  watchlist.py             varredura de termos monitorados e criação de alertas
  notify.py                envio de alertas para webhooks (Discord/Slack/Teams/Telegram)
  surface.py               superfície passiva de domínios/IPs, lookalikes e export STIX
  orgs.py                  organizações monitoradas, classificação e relatório de CTI
  cveinfo.py, vendorguess.py, backfill.py, misp.py   apoio a CVEs/MISP
  collectors/
    __init__.py            REGISTRY: nome -> (rótulo, função run) e client(cfg)
    ransomware.py, nvd.py, iocs.py, news.py, ...      um módulo por fonte
  static/
    index.html             casca da SPA e menu lateral
    app.js                 roteamento por hash e render de cada tela (objeto pages)
    style.css              estilos
    resources.json         lista padrão de links da aba Recursos
data/                      banco, config.json e logos — NÃO versionado
```

## Como os dados fluem

1. O **scheduler** (`scheduler.py`) chama cada coletor conforme o
   `interval_minutes` da sua seção em `config.json`.
2. Cada **coletor** busca a fonte e grava no SQLite (tabelas em `db.py`).
3. Depois de um coletor terminar, o scheduler roda a **watchlist**
   (`watchlist.py`), que procura os termos monitorados nos dados novos e cria
   **alertas**; alertas novos podem disparar **notificações** (`notify.py`).
4. A **SPA** consome as rotas `/api/*` de `main.py` e renderiza as telas.

A varredura da watchlist é feita em duas fases (primeiro só leitura, depois
uma escrita curta e serializada) de propósito: evita segurar o banco e
provocar `database is locked` com vários coletores terminando juntos. Mantenha
esse padrão ao mexer nela.

## Adicionar um coletor

1. Crie `ctiwatch/collectors/<nome>.py` com uma função:

   ```python
   def run(cfg: dict) -> tuple[int, str]:
       with client(cfg) as http:          # client(cfg) respeita proxy/timeout/UA
           ...                            # busca a fonte e grava via db.execute/rows
       return (itens_processados, "mensagem curta para o log e a tela de Saúde")
   ```

2. Importe-o e registre no `REGISTRY` de `ctiwatch/collectors/__init__.py`:

   ```python
   "<nome>": ("Rótulo exibido na tela", <nome>.run),
   ```

3. Dê a ele uma seção de configuração em `DEFAULT_CONFIG` (em `config.py`),
   no mínimo `{"enabled": True, "interval_minutes": N}`. Toda chamada de rede
   deve usar `client(cfg)` para herdar proxy, timeout e User-Agent.

4. Se precisar de uma tabela nova, adicione ao `SCHEMA` em `db.py`; para uma
   coluna nova numa tabela existente, use `MIGRATIONS` (migração automática e
   idempotente na inicialização).

## Adicionar/editar uma tela

As telas ficam no objeto `pages` em `static/app.js` (`pages.<rota> = async
(params) => { ... }`), com roteamento por hash (`#/rota`). Siga o padrão das
telas existentes: buscar com `api("/api/...")`, montar HTML com os helpers
(`esc`, `empty`, `ago`, `fmtNum`, `flag`…) e, quando fizer sentido, oferecer o
seletor de período. Adicione o link no menu em `static/index.html`.

## Convenções

- Comentários e textos de interface em **português**.
- Sem dependências de frontend: JS puro, nada de npm/bundler.
- Nada de segredos no código. Chaves de API, webhooks e domínios monitorados
  vivem em `data/config.json` (ignorado pelo Git). Nunca faça commit de
  `data/`, `*.db` ou chaves.
- **Coleta de superfície é passiva**: `surface.py` só consulta terceiros
  (DoH, Team Cymru, RDAP, crt.sh) e a base local, sem mandar tráfego ao alvo.
  A única exceção é a busca da logo, no próprio site do cliente. Mantenha esse
  princípio e só use a superfície/lookalikes em domínios para os quais você
  tenha autorização.

## Enviando mudanças

1. Faça um fork e crie um branch descritivo (`feat/...`, `fix/...`).
2. Rode o app localmente e confira que a tela/coletor afetado funciona.
3. Abra um Pull Request explicando a motivação e como testar. Commits pequenos
   e com uma responsabilidade clara facilitam a revisão.

Dúvidas ou ideias: abra uma issue descrevendo o caso de uso.
