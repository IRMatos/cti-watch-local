# CTI Watch Local

Painel local de inteligência de ameaças (CTI): vítimas de ransomware, vulnerabilidades exploradas, notícias, IOCs e uma watchlist com alertas. Os dados ficam num SQLite local e tudo é configurável pela tela **Configurações** ou pelo arquivo `data/config.json`.

## Como rodar

Dê dois cliques em `iniciar.bat`. Na primeira vez ele cria o ambiente virtual e instala as dependências; depois abre o navegador em http://localhost:8000.

Ou, manualmente:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python run.py
```

Requer Python 3.10 ou mais recente.

## Telas

| Tela | O que mostra |
|---|---|
| Dashboard | Central de comando (IoCs, CVEs, KEV, ameaças, vítimas, alertas), mapa global por país (camadas Ransomware e Atores APT, clique abre a inteligência do país), gráficos, status de exploração e listas recentes. Todo painel tem seletor de período (24h, 7D, 30D, 90D, 1A, Tudo); o seletor do topo muda todos de uma vez e a escolha fica salva no navegador |
| Ameaças | Diretório de atores APT, famílias de malware e grupos de ransomware, com filtro por tipo, motivação, país e setor-alvo. O perfil mostra descrição, setores-alvo, sinônimos, técnicas MITRE ATT&CK, vítimas, IOCs, notícias e referências |
| Vítimas de Ransomware | Mapa de calor setor × país (90 dias), filtros por setor, país, grupo, fonte (RL = ransomware.live, RSL = RansomLook) e período; exportação CSV |
| Ranking de Grupos | Grupos por número de vítimas no período |
| Setores | Saúde, Finanças, Governo, Educação, Tecnologia, Energia, Indústria, Varejo e outros 10 setores. Cada cartão mostra vítimas no período (7D/30D/90D/1A), variação contra o período anterior, participação, tendência e principais grupos. Filtro por país. O detalhe do setor traz a linha do tempo, grupos e países mais ativos, vítimas recentes, atores APT que miram o setor e notícias relacionadas |
| Vulnerabilidades | Banco de CVEs com divulgação original, referências, links de exploit, CWE, CVSS, EPSS, status de exploração (exploração ativa, weaponizada, PoC, sem exploit), nota de prioridade de 0 a 100 com ação recomendada, filtros rápidos e visão por fabricante. CVEs que o NVD ainda não associou a um produto (CPE) ganham um fabricante **provisório**, deduzido de quem publicou a CVE (CNA de fabricante, como `secure@microsoft.com`) ou do produto citado no começo da descrição; ele é trocado pelo oficial quando o NVD publica o CPE ou a CVE entra no KEV |
| Indicadores (IoCs) | Abas por tipo, filtro por fonte, malware ou ferramenta, "apenas ativos" e "só saídas Tor" (IPs que são nós de saída do Tor ganham o selo **Tor**); exportação em CSV ou TXT (lista para bloqueio) |
| Notícias | Feeds RSS/Atom configuráveis |
| Organizações | Empresas que você acompanha, agrupadas por setor (o setor é o grupo maior). Cada empresa tem nível de exposição e um relatório de CTI próprio, e cada setor tem um relatório que junta as empresas dele ao panorama de ameaças do setor. Veja [Organizações monitoradas](#organizações-monitoradas) |
| Status de Serviços | Instabilidade de Pix, bancos, meios de pagamento, governo, redes sociais, nuvem e SaaS. Veja [Status de serviços](#status-de-serviços) |
| Infostealers | Exposição a infostealers pelo Hudson Rock: consulta avulsa de domínio, e-mail ou usuário e monitoramento diário dos domínios da organização, com alerta quando o número de máquinas comprometidas sobe |
| Relatórios | Relatórios semanais, mensais, trimestrais, semestrais e anuais gerados dos dados locais, com versão para impressão. Veja [De onde vêm os dados dos relatórios](#de-onde-vêm-os-dados-dos-relatórios) |
| Watchlist & Alertas | Termos monitorados (empresa, domínio, fabricante, malware…). Cada coleta gera alertas para novas ocorrências e pode notificar por webhook. Alertas de CVE mostram o status de exploração, o link da divulgação original (advisory do fabricante/CNA) e o exploit público (Exploit-DB, Metasploit) ou a busca no Exploit-DB. Itens com alerta não são apagados pela retenção. O mesmo item que casa com vários termos (uma notícia que cita Itaú e Bradesco) aparece numa linha só, com os termos juntos; o webhook também agrupa. Vítima de ransomware que só cita a organização na descrição vem como "Risco de terceiro: … cita a organização". Veja [Watchlist](#watchlist) |
| MISP | Conexão com a sua instância MISP: teste de conexão, eventos coletados (com tags, organização, nível de ameaça) e histórico do que foi enviado |
| Frameworks & Ferramentas | 64 links curados (ATT&CK, Kill Chain, Diamond Model, STIX/TAXII, MISP, OpenCTI, sandboxes, fontes de ransomware, vulnerabilidades, Brasil…), com filtro por categoria e busca. Links próprios são adicionados pelo botão **+ Adicionar link** e ficam em `data/config.json`; a lista padrão está em `ctiwatch/static/resources.json`. |
| Saúde da Plataforma | Contadores OK / WARN / STALE / DOWN / NEVER, status, última execução e botão para rodar cada coletor na hora |
| Configurações | Intervalos, chaves de API, feeds, países em foco, tema, retenção, proxy e webhooks |

A busca no topo procura em todas as fontes ao mesmo tempo.

## Fontes de dados

| Coletor | Fonte | Chave |
|---|---|---|
| ransomware | Arquivos anuais `data.ransomware.live/<ano>-victims.json`, com `victims.json` como reserva | não; cada arquivo só pode ser baixado 1 vez a cada 30 min por IP. O coletor respeita o `Retry-After` e usa a última cópia em `data/cache` enquanto estiver bloqueado |
| ransomlook | API `ransomlook.io/api/recent`, mesclada com o ransomware.live | não |
| kev | Catálogo CISA KEV, incluindo o link do advisory do fabricante (campo notes) | não |
| nvd | API 2.0 do NVD, com CWE e referências (a divulgação original é a referência marcada como *Vendor Advisory* ou a do próprio CNA); completa aos poucos o CVSS das CVEs antigas do KEV e as referências das CVEs antigas, começando pelas que têm alerta. Uma CVE que não está na base é buscada no NVD (ou no CVE.org) quando aberta | opcional (aumenta o limite de requisições) |
| epss | API EPSS do FIRST.org | não |
| exploits | Exploit-DB (PoC) e módulos do Metasploit (weaponizada) | não |
| threats | MISP Galaxy (threat-actor, ransomware, malpedia) e MITRE ATT&CK Enterprise | não |
| news | Feeds RSS/Atom da lista configurada | não |
| iocs | Livres: Feodo Tracker, C2IntelFeeds, DShield/SANS ISC, blocklist.de, CINS Army, Emerging Threats, Spamhaus DROP, TweetFeed (IoCs que pesquisadores publicam no X, com o link do post), ViriBack C2 Tracker (painéis de C2). Com chave: ThreatFox, URLhaus, MalwareBazaar. A lista de saídas Tor do Tor Project é baixada junto e só serve para marcar IPs | Auth-Key gratuita do abuse.ch para ThreatFox, URLhaus e MalwareBazaar |
| infostealers | API OSINT gratuita do Hudson Rock (Cavalier), uma vez por dia para os domínios cadastrados. O domínio consultado é enviado ao Hudson Rock | não |
| status | Páginas de status (Atlassian Statuspage, RSS da AWS e Azure, JSON do Google, Microsoft 365, Slack), teste de conexão HTTP, Google News e IODA, a cada 5 min | não |
| misp | A sua instância MISP (API REST): eventos e atributos alterados nos últimos N dias. Desligado até você configurar | chave de API do usuário no MISP |

### Como o setor é definido

- **Vítimas:** o campo de atividade do ransomware.live é convertido para um dos setores em português. Quando ele vem vazio, "Not Found" ou "Other" (e nas vítimas que só existem no RansomLook), o setor é deduzido pelo domínio (`.gov`, `.gob`, `.edu`, `.jus.br`…) e por palavras-chave em inglês, português, espanhol, francês, alemão e italiano no nome e na descrição. As regras ficam em `ctiwatch/db.py` (`_ACTIVITY_MAP` e `_KEYWORDS`). Ao mudar as regras, aumente `SECTOR_RULES_VERSION` para que a base seja reclassificada na próxima inicialização.
- **Atores APT:** setores-alvo vêm dos campos `cfr-target-category` e `targeted-sector` do MISP Galaxy e das frases sobre alvos nas descrições do MISP e do MITRE ATT&CK.

O mapa usa `chartjs-chart-geo` e `world-atlas`, servidos localmente em `ctiwatch/static/vendor`, então funciona sem internet.

## Carga de histórico (até 1 ano)

Os coletores normais buscam só o que é recente. Para preencher o passado, use **Saúde da Plataforma > Carga de histórico** (ou `POST /api/backfill` com `{"sources": ["cves","news","iocs"], "days": 365}`). Roda em segundo plano; os alertas da watchlist são gerados sem enviar notificações.

| Dado | Histórico | Como |
|---|---|---|
| Vítimas e grupos ativos | 1 ano | já vem do coletor `ransomware` (`days: 365`) |
| KEV | completo (desde 2021) | o catálogo da CISA é baixado inteiro |
| CVEs | 1 ano | NVD por data de publicação, em janelas de 119 dias, e EPSS pelo arquivo completo do FIRST. Sem chave do NVD leva alguns minutos |
| Notícias | 1 ano | The Hacker News pela API do Blogger; os outros feeds pela busca do Google News (`site:dominio`), semana a semana, até 100 por semana. Esses links abrem pelo Google News |
| IoCs | parcial | Feodo Tracker (lista completa com `first_seen`, livre), TweetFeed (`year.csv`, ~95 mil IoCs do último ano, livre) e ViriBack (dump completo, livre). Com Auth-Key do abuse.ch: ThreatFox (o abuse.ch só mantém 6 meses) e URLhaus (dump completo; no fim de 2026 cobria ~185 mil URLs do último ano). blocklist.de, CINS, Spamhaus, ET e C2Intel publicam só a lista atual: não há histórico, e o `first_seen` deles é a data da primeira coleta |

## De onde vêm os dados dos relatórios

O relatório é calculado na hora sobre o SQLite local; abrir a página não busca nada na internet. Cada seção usa uma fonte e uma data:

| Seção | Fonte | Data usada |
|---|---|---|
| Vítimas, vítimas por dia, grupos, países, setores, países em foco | ransomware.live e RansomLook, deduplicadas por vítima + grupo; setor pela classificação local | `discovered` (quando o site de vazamento publicou) |
| Grupos novos | mesma base | primeira vítima do grupo cai dentro do período |
| Adições ao KEV | catálogo CISA KEV | `dateAdded` |
| CVEs críticas / de maior prioridade | NVD; a prioridade combina CVSS, KEV, EPSS e exploits públicos (Exploit-DB/Metasploit) | publicação no NVD |
| Notícias | feeds RSS configurados | publicação do item |

Os países em foco vêm de `ui.focus_countries`. Um período que começa antes da coleta mais antiga aparece com aviso de dados incompletos.

## Status de serviços

O Downdetector não tem API pública, e o Banco Central não publica o status do Pix em tempo real. Por isso cada serviço combina os sinais que existirem para ele:

| Sinal | De onde vem | O que indica |
|---|---|---|
| Página de status | Statuspage (`/api/v2/summary.json`), RSS da AWS e Azure, `incidents.json` do Google, API do Microsoft 365, API do Slack | O que o próprio fornecedor admite. Com `components`, só contam os componentes com aquele texto: o **Pix** usa os componentes de Pix nas páginas do PagBank, Pagar.me, Asaas e iugu |
| Teste de conexão | GET HTTP feito desta máquina, com 2 tentativas | Se o site responde e em quanto tempo. Resposta 4xx de WAF conta como "no ar". Se todos os testes falham ao mesmo tempo, o problema é a rede local e eles são ignorados |
| Relatos na imprensa | Google News das últimas 6 h com o nome do serviço e "fora do ar", "instabilidade", "falha", "pane"… | O mais próximo do Downdetector: matérias do tipo "Bradesco fora do ar? Clientes relatam falhas". Notícias de vulnerabilidade, golpe e cotação de ações são descartadas. 1 relato = atenção, 3 ou mais = instável |
| IODA | Georgia Tech | Queda de conectividade de internet no Brasil (BGP, sondagem ativa, telescópio de rede) |

Níveis: **Operacional**, **Atenção** (relato isolado, lentidão ou manutenção), **Instável** (degradação parcial ou vários relatos) e **Fora do ar**. O pior sinal define o nível, com uma exceção: se só o teste de conexão daqui falha e os outros sinais estão bem, o serviço fica em "Instável", não em "Fora do ar". A mudança para "Instável" ou pior gera alerta e notificação no webhook, e a volta ao normal também é avisada (as duas coisas são configuráveis).

O catálogo inicial (38 serviços) fica em `ctiwatch/static/status_services.json`. Pelo botão **Gerenciar** dá para desligar serviços, e por **+ Adicionar serviço** dá para incluir outros: fornecedores, portais de parceiros ou qualquer página Statuspage.

## Organizações monitoradas

Em **Organizações > + Adicionar organização** você cadastra nome, setor, país, outros nomes (separados por `|`), domínios e notas. A tela agrupa as empresas por setor; o setor mostra as vítimas de ransomware do período e os grupos mais ativos nele.

Para cada empresa, a plataforma cruza os termos cadastrados (palavra inteira) com o que já coleta:

| Fonte | Como casa | Peso na exposição |
|---|---|---|
| Sites de vazamento (ransomware.live, RansomLook) | nome ou site da vítima = a própria empresa | +50 |
| | só na descrição de outra vítima = **citada** (cliente, fornecedor, parceiro: risco de terceiros). Não vale para plataformas (LinkedIn, Facebook…), que as descrições citam como fonte | +10 |
| Infostealers (Hudson Rock, consulta diária dos domínios) | máquinas de funcionários e de usuários com login nos domínios | +20 funcionários (+10 se subiu em 30 dias), +5 usuários |
| Imprensa (feeds + Google News) | título ou resumo com o nome, **só assuntos de TI e segurança**: vazamento de dados, ransomware, ataque/invasão, phishing/golpe digital, vulnerabilidade/malware, indisponibilidade de sistemas, LGPD/ANPD. Golpe por telefone, multa do Procon, "vazamento de gás", "invasão de fazenda" ou "jovens em situação de vulnerabilidade" ficam de fora | +15 se houver vazamento, ransomware, ataque ou vulnerabilidade |
| IoCs | host igual ao domínio da empresa (página comprometida ou falso positivo do feed). Em plataformas, URL com caminho (`facebook.com/perfil-x`) é conteúdo publicado nela e não conta | +15 |
| | nome ou raiz do domínio no host do indicador (`itau-unibanco.sbs`, `itau-com.vercel.app`) ou no caminho de uma página de login: imitação da marca. Repositório `facebook-clone` no GitHub não conta | +10 |
| Status de serviços | serviço do monitor com o mesmo nome em "Instável" ou pior | +5 |

Nível: **Crítico** ≥ 60, **Alto** ≥ 35, **Moderado** ≥ 15, **Baixo** abaixo disso (máximo 100).

O coletor `orgs` (a cada 120 min) busca cada empresa no Google News em pt-BR e en-US junto com termos de segurança (vazamento, hacker, ataque, ransomware, golpe, fora do ar, ANPD…): os últimos 30 dias na primeira vez e os últimos 3 dias depois. Só entram as matérias que citam a empresa, se encaixam numa categoria de TI/segurança e são do período (o Google News às vezes devolve matérias de anos atrás); elas vão para Notícias com o feed "Google News · organizações". Cada empresa também vira uma entrada da watchlist (grupo "Organizações · setor") que alerta vítimas de ransomware e notícias de TI/segurança com as mesmas regras do relatório (CVEs e IoCs com a marca ficam só no relatório: no Facebook seriam centenas), e os domínios entram no monitoramento de infostealers (dá para desligar por empresa).

**Relatório da empresa** (`#/orgs?id=N`): resumo, motivos da nota, sites de vazamento, citações por outras vítimas, imprensa por categoria, infostealers por domínio, IoCs no domínio e de imitação da marca, status, recomendações, panorama do setor (vítimas e variação, no país, grupos, países, atores APT que miram o setor, notícias) e metodologia. **Relatório do setor** (`#/orgs?sector=Finanças`): todas as empresas do setor lado a lado, quais aparecem em sites de vazamento e o panorama do setor. Os dois têm seletor de período e "Imprimir / salvar PDF".

No cadastro, **Imprensa** escolhe entre qualquer notícia de TI/segurança que cite a organização e **só quando ela for a vítima** (ataque, vazamento, sistema fora do ar, golpe com o nome dela). O segundo modo serve para quem aparece muito na imprensa de segurança sem ser o alvo: a Polícia Federal investigando ataques a terceiros ou a Fortinet publicando falhas dos produtos (essas CVEs já chegam pela watchlist do fabricante). Vale para o relatório e para os alertas.

**Excluir notícias com** resolve nomes que também são lugar, time ou homônimo: uma notícia com um desses termos é descartada, a não ser que traga um nome composto da organização. No Santander, "Bosques de Santander", "Cantábria" ou "Universidad Industrial de Santander" descartam a notícia, e "Banco Santander" no mesmo título a mantém. Vale para a coleta, o relatório e os alertas. A mesma notícia entra uma vez só. Isso vale para a mesma matéria em mais de um idioma (o Google News traduz) e para o mesmo fato publicado por vários veículos com títulos diferentes. Duas matérias contam como o mesmo fato quando saíram com até 3 dias de diferença e dividem a maior parte das palavras do título, sem contar o nome da organização. Para indisponibilidade a regra é outra: queda da mesma organização em até 36 h é o mesmo incidente. Fica a matéria do veículo preferido: imprensa de referência e especializada primeiro (G1, Folha, Estadão, Valor, UOL… Tecmundo, CISO Advisor… The Record, BleepingComputer…, lista em `PREFERRED_SOURCES` no `watchlist.py`), depois outros veículos, depois sites sem nome de veículo e, por último, posts de redes sociais. Em empate, fica quem publicou primeiro. Os outros veículos aparecem como "também em" no relatório. Vale para a coleta, o relatório e os alertas (um alerta por fato).

O Hudson Rock limita a taxa de consultas: o coletor espaça as chamadas, para quando a API devolve 429 e tenta os domínios restantes 15 min depois. Domínios gigantes (facebook.com, instagram.com, linkedin.com) são recusados pela API; deixe infostealers desligado neles. Alerta de infostealer: todo funcionário novo; usuário novo só em domínio com menos de 1.000 usuários expostos (num banco grande o número sobe todo dia).

O que sai da máquina: o nome e os outros nomes vão para o Google News; os domínios vão para o Hudson Rock se o monitoramento de infostealers estiver ligado para a empresa. Todo o resto é cruzado com a base local.

## Watchlist

Sintaxe do termo:

- `|` separa alternativas: `Trend Micro|Apex One|Deep Security`
- cada alternativa é buscada como **palavra inteira** (`ESET` não casa com "reset")
- `=nome` casa exatamente com o fabricante da CVE no CPE do NVD: `=trendmicro`, `=paloaltonetworks`. Vale também para o fabricante provisório, então CVEs recém-publicadas já geram alerta antes de o NVD completar o CPE (no teste com metade da base escondida, o provisório acertou 98,6% e cobriu 89% das CVEs; plugins de WordPress ficam sem palpite)

O botão **+ Fornecedores de segurança (Gartner)** cadastra de uma vez fornecedores dos Magic Quadrants de segurança (firewall, EPP/EDR, SIEM, SSE/SASE, gestão de acesso, PAM, AST) e outros que aparecem muito no CISA KEV (Ivanti, Citrix, F5, SonicWall, Tenable, Qualys). O grupo **Mais explorados (CISA KEV)** traz 34 fabricantes de infraestrutura e software corporativo com mais CVEs exploradas nos últimos 2 anos (Microsoft, Google, Apple, Adobe, Oracle, Apache, Linux, VMware, SAP, Progress/MOVEit, Veeam, Zimbra, Atlassian…), cada um com o filtro adequado ao volume: Microsoft, Google, Oracle, Apache e Linux publicam centenas de CVEs altas por mês e por isso só alertam críticas ou exploradas; roteadores domésticos (D-Link, TP-Link) só alertam as exploradas. A lista fica em `ctiwatch/static/security_vendors.json` e pode ser editada. Ao cadastrar, escolha:

- **onde procurar**: só CVEs (padrão) ou tudo;
- **filtro de CVEs**: todas; altas, críticas ou exploradas (KEV, exploit, CVSS ≥ 7); só críticas ou exploradas (CVSS ≥ 9); ou só exploradas (KEV ou exploit público). "Filtro recomendado" usa o de cada fornecedor no catálogo. O filtro também pode ser trocado depois, em cada termo da lista; ao ampliar, os alertas que faltavam são gerados sem notificação;
- **histórico**: 30/90/365 dias ou tudo, para não gerar milhares de alertas antigos.

Nomes genéricos (Cisco, IBM, Huawei) ficam desmarcados ao marcar o grupo inteiro, porque geram muitos alertas. A posição de cada fornecedor no quadrante (líder, desafiante…) muda a cada edição e não está registrada.

## Integração com MISP

1. No MISP, abra o menu do seu usuário > **My Profile** > **Auth keys** > **Add authentication key** e copie a chave. Para só ler, um papel read-only basta; para enviar eventos, o papel precisa poder criar eventos (User ou Org Admin).
2. Em **Configurações > MISP**, informe a URL da instância (ex.: `https://misp.suaempresa.com.br`) e a chave, salve e clique em **Testar conexão**. Desmarque "verificar certificado" só se a instância usa certificado autoassinado numa rede confiável.
3. Marque **trazer eventos e atributos automaticamente** para a coleta periódica.

**Do MISP para o painel:** o coletor `misp` busca eventos (só metadados) e atributos de rede, hash e e-mail alterados na janela configurada, por padrão só os marcados para IDS. É possível filtrar por tags (ex.: `tlp:green`) e por eventos publicados. Os atributos entram na tela de IOCs com fonte `MISP`, link para o evento e, quando houver tag de galaxy (malpedia, ransomware, threat-actor…), o nome do malware ou grupo. Como viram IOCs locais, a watchlist também gera alertas sobre eles.

**Do painel para o MISP:** o botão **Enviar ao MISP** aparece nos detalhes de uma vítima de ransomware e de uma CVE, e na tela de IOCs (envia o filtro atual, até o limite configurado, com `to_ids` ligado). Cada envio cria um evento com a distribuição, o nível de ameaça, a análise e as tags definidos em Configurações (padrão: só a sua organização, `tlp:amber`, sem publicar). O domínio da vítima vai com `to_ids` desligado, porque não é indicador malicioso. O histórico fica na tela MISP.

**O MISP consumindo o painel como feed:** em Sync Actions > Feeds, cadastre um feed do tipo *Freetext* apontando para `http://<este-pc>:8000/api/export/iocs.txt` (aceita os mesmos filtros da tela, ex.: `?source=Feodo%20Tracker&active=1`). Para isso o servidor precisa escutar na rede: mude `server.host` para `0.0.0.0` no `data/config.json`.

## Notificações

Em Configurações > Notificações, escolha o tipo (genérico, Discord, Slack, Teams ou Telegram), informe a URL do webhook e use **Enviar teste**.

## Estrutura

```
ctiwatch/
  main.py          API FastAPI e servidor do frontend
  scheduler.py     agendador dos coletores
  collectors/      um módulo por fonte de dados
  misp.py          cliente da API do MISP e montagem dos eventos enviados
  watchlist.py     geração de alertas (sintaxe dos termos)
  backfill.py      carga de histórico (até 1 ano)
  collectors/status.py        monitor de status de serviços (catálogo em static/status_services.json)
  collectors/infostealers.py  Hudson Rock (consulta e monitoramento de domínios)
  vendorguess.py              fabricante provisório de CVEs sem CPE (aprendido da própria base)
  orgs.py                     organizações monitoradas: correspondências, exposição e relatórios de CTI
  collectors/orgs.py          busca das organizações no Google News
  cveinfo.py       referências de CVE (advisory, exploits, busca no NVD/CVE.org)
  notify.py        webhooks
  config.py        padrões e leitura/gravação de data/config.json
  db.py            esquema SQLite
  static/          frontend (HTML/CSS/JS, Chart.js via CDN)
data/              banco e configuração (criados na primeira execução)
```

Para adicionar uma fonte nova, crie um módulo em `ctiwatch/collectors/` com uma função `run(cfg)` que devolve `(itens, mensagem)`, registre-o em `collectors/__init__.py` e inclua os padrões dele em `config.py`.
