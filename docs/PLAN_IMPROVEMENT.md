# Plano de melhoria — Frieren DAST-AI depois da 1.0.0

Branch: `docs/improvement-plan`, criada a partir de `upstream/main @ d07eb2c` (v1.0.0).
Data: 2026-12-16. Sucessor operacional de
`PLAN_CYCLE3_BETTER_THAN_ARTEX.md` (documento local, fora do repositório); o
[`ROADMAP.md`](ROADMAP.md) continua valendo e este plano não o substitui.

Cada afirmação traz uma marca de origem:

| Marca | Significado |
|---|---|
| **[código]** | Li o caminho de execução ou o arquivo citado nesta branch |
| **[medido]** | Rodei nesta branch em 2026-12-16 |
| **[pesquisa]** | Vem da pesquisa sobre outras ferramentas (fontes na seção 7) |
| **[hipótese]** | Não verifiquei; confirmar antes de transformar em tarefa |

## 1. Resumo

Na ordem em que recomendo executar:

1. **Endurecimento do próprio agente** (item 4.0 — feito). O ARTEX, a referência mais
   próxima de agente autônomo, publicou dez avisos de segurança na primeira página e uma
   lista de brechas nas próprias regras de bloqueio **[pesquisa]**. O Frieren tinha
   lacunas concretas: Chromium com `--no-sandbox`, seis chamadas de modelo recebendo
   conteúdo do alvo sem o cerco estrutural, achado do modelo confirmado sem prova e
   nenhum teste de ponta a ponta com alvo hostil **[código]**. O estado do que foi feito
   está na seção 4.0.
2. **Atualizar as dependências e auditar no CI** (item 4.1). O conjunto de execução travado
   no `uv.lock` tem 101 avisos de vulnerabilidade conhecida em 14 pacotes **[medido]**.
3. **Modo CI** (item 4.2). O desenho já está escrito no `ARCHITECTURE.md`, mas nenhum flag
   existe no CLI **[código]**. É a maior distância para o ZAP e para as plataformas
   comerciais.
4. **Inteligência do agente** (itens 4.9 e 4.10): memória estruturada por site e busca nos
   rastros dos outros agentes. O Frieren já guarda notas entre execuções, mas em texto;
   ARTEX e XBOW estruturam o que foi tentado e reaproveitam as observações.
5. **Race conditions com sincronização de bytes** (item 4.4). O agente atual dispara as
   requisições juntas, sem garantir que cheguem juntas **[código]**.
6. **Relatórios e integrações** (item 4.5). Falta relatório HTML, mapeamento para OWASP Top
   10 e saída para ferramentas de ticket **[código]**.
7. **Canários de dados para lógica de negócio** (item 4.11), no molde do XBOW.
8. **Verificações ativas declarativas** (item 4.3). Hoje uma verificação ativa nova exige
   um plugin Python; Burp e Nuclei usam arquivos de texto compartilháveis.

Por último, por ser grande e arriscado: **ferramentas externas em sandbox** (item 4.12).

Se a inteligência do agente for a prioridade, o item 4.11 sobe para logo depois do item 4;
o custo é adiar relatórios e race conditions.

A seção 5 trata das capacidades que assistentes de código costumam recusar.

## 2. Linha de base

| Item | Valor | Origem |
|---|---|---|
| Versão | 1.0.0 (`pyproject.toml`) | [código] |
| Testes unitários | 4168 aprovados em 16,9 s, sem `test_spa_explorer.py` | [medido] |
| `ruff check .` | sem avisos | [medido] |
| Python usado na medição | 3.15 (o CI usa 3.12) | [medido] |
| Agentes / regras passivas / ferramentas MCP | 39 / 91 / 72 | [código] |
| Arquivos acima de 2.800 linhas | `proxy/api/copilot_service.py` (3431), `ai/copilot/session.py` (2903), `ai/coordinator.py` (2845) | [código] |
| Dependências de execução com aviso | 101 avisos em 14 pacotes (`pip-audit`) | [medido] |

O bench ao vivo (`tests/live/vuln_bench.py`) **não foi rodado** para este plano. O último
resultado registrado é de 2026-12-10: 10/10 verdadeiros positivos e 0 falsos positivos em
modo `--deterministic` **[pesquisa do repositório: `PLAN_CYCLE3_BETTER_THAN_ARTEX.md`, §4.1]**.

## 3. O que as outras ferramentas fazem melhor

Burp e ZAP são a referência para o lado determinístico (CI, relatórios, sessão de login).
Para o lado de inteligência do agente, a comparação certa é a da seção 3.5.

### 3.1 Comparação

"n/v" significa que a pesquisa não verificou.

| Dimensão | Frieren | Burp Pro / Burp AT | ZAP | Nuclei | Invicti | Bright |
|---|---|---|---|---|---|---|
| Automação para CI | sem modo CI | produto separado (Burp Suite DAST) | um YAML, com código de saída | sim | sim (110+ integrações) | sim |
| Verificação declarativa | só regras passivas em YAML | BChecks | add-ons | ~12 mil arquivos de template | n/v | n/v |
| Execução headless em contêiner | não há `Dockerfile` | n/v | imagem Docker oficial | imagem Docker | n/v | n/v |
| Relatórios | JSON, Markdown, SARIF | HTML, XML; DAST adiciona PDF e conformidade | HTML, Markdown, PDF | JSON, YAML | HIPAA, PCI DSS, OWASP Top 10 | PDF, JSON, CSV, SARIF |
| Falso positivo persistente entre scans | não verificado | sim (Burp Suite DAST) | filtros de alerta | n/v | n/v | reteste |
| Login gravado com SSO, TOTP, WebAuthn | SSO e TOTP; WebAuthn não verificado | sim | browser, script, OAuth2 | sem login | formulário, OTP, OAuth2, certificado | objetos de autenticação |
| IA | copilot com MCP, provedor escolhido pelo usuário | agente Burp AT, cobrado por allowance mensal | add-ons opcionais | só gera templates | n/v | n/v |
| Preço | Apache 2.0 | US$ 19 a 249 por usuário/mês só o Burp AT | gratuito | CLI gratuito | n/v | n/v |

Fontes: seção 7.

### 3.2 Onde o Frieren já está à frente

- **Determinístico primeiro.** O código decide o veredito (`Closed-Question Judge` em
  `dast/ai/red_team.py`); o LLM só planeja e responde perguntas fechadas **[código]**. O
  Burp AT adota a mesma ideia de chamar ferramentas determinísticas, e a própria
  PortSwigger avisa que ele "pode reportar comportamento esperado como vulnerabilidade"
  **[pesquisa]**.
- **Privacidade.** A documentação do Burp AT diz que ele não redige dados sensíveis antes
  de enviar ao provedor de IA, que o usuário não escolhe o modelo e que scripts podem
  passar por cima do escopo **[pesquisa]**. O Frieren tem `wrap_untrusted` na maioria das
  chamadas (as lacunas estão na seção 3.7), redação de evidências (`dast/utils/redact.py`),
  escolha de provedor e o `purpose_gate` **[código]**.
- **Login.** Perfis criptografados, TOTP, verificação tri-state de sessão e re-autenticação
  **[código]**. O Nuclei não tem login **[pesquisa]**.
- **Bench com ground truth.** `tests/live/vuln_bench.py` **[código]**. Nenhum fornecedor
  publica taxa de falso positivo com benchmark público legível; o "99,98%" da Invicti é
  número próprio **[pesquisa]**.

### 3.3 O que pegar de cada ferramenta

| Ferramenta | O que faz melhor | O que adotar |
|---|---|---|
| Burp AT | Permissões por ferramenta aplicadas pelo harness, não por instrução ao modelo; log de toda chamada de ferramenta; habilidades em arquivo `SKILL.md` | Item 4.6 |
| Burp Scanner | Pontos de inserção por local do pedido (query, corpo, cookie), codificação aninhada; ataques exclusivos de HTTP/2 | Itens 4.3 e 4.7 |
| Burp Suite DAST | Estado de falso positivo que persiste entre scans; relatórios de conformidade | Item 4.5 |
| ZAP | Automation Framework: um YAML define ambiente, login, varredura, relatório e código de saída | Item 4.2 |
| ZAP (autenticação com IA) | O LLM faz o login uma vez e o resultado vira um script determinístico | Item 4.8 |
| Nuclei | Biblioteca de templates da comunidade (~12 mil arquivos, 240 em `dast`); Interactsh auto-hospedável | Item 4.3 |
| Caido | SDK que repassa as chamadas de IA aos provedores já configurados, sem o plugin manusear chaves | Item 4.3 (plugins) |
| Bright, Invicti | Reteste integrado; exportação em SARIF e CSV; prova de exploração somente leitura | Itens 4.2 e 4.5 |

### 3.4 Lacunas da pesquisa

Não foram verificados: o número de regras ativas do ZAP, a sintaxe de matchers do Nuclei,
se o Burp Scanner audita WebSocket automaticamente, preços do Burp Pro e das plataformas
comerciais, e críticas públicas no Reddit (acesso bloqueado). A única discussão crítica
substancial encontrada foi sobre o XBOW no Hacker News: volume de relatórios e carga de
triagem **[pesquisa]**.

### 3.5 Agentes nativos de IA

O que torna esses agentes mais "inteligentes" do que um scanner não é a detecção de cada
classe de falha. É o laço em volta dela: o agente decide o próximo passo a partir do que
acabou de observar, encadeia passos, lembra do que já tentou e continua até provar a meta.

| Dimensão | ARTEX | Aikido | XBOW | Frieren |
|---|---|---|---|---|
| Laço do agente | planejador + N workers + retester, até provar a meta | "centenas de agentes": mapear, atacar, provar | coordenador persistente + agentes de vida curta | copilot autônomo + coordenador com 39 agentes |
| Encadeamento em vários passos | lista de tarefas com pré-requisitos, por tarefa | não detalhado | encadeia falhas | `invent_chain`, `attack_finding`, lista de tarefas com pré-requisitos |
| Exploração por navegador | um navegador por execução; navegador compartilhado opcional | automação no sandbox | navegador headless dirigível | Playwright, com modo `complete` |
| Lógica de negócio | raciocínio do modelo, sem oráculo fixo | informada pelo código-fonte | só com canários | heurísticas fixas no `business_logic_agent` |
| Memória entre execuções | grafo de ativos compartilhado entre tarefas | não documentado | não documentado | notas em texto por site (`app_knowledge`) |
| Reaproveitar observações | workers buscam os rastros uns dos outros | não documentado | não documentado | não encontrei |
| Ferramentas | qualquer ferramenta do Kali, em contêiner | não publicado | não publicado | 72 ferramentas, sem shell |
| Validação | tráfego gravado + citações literais; vínculo opcional | agentes que exploram de novo; achado sem prova é descartado | validador não-IA em algumas classes; agentes nas demais; canários | prova determinística; juiz de 6 perguntas com veredito do código |
| Autenticação | login único por extensão; tomada de controle do navegador | instruções, caixa de entrada, TOTP, SMS, SSO | senha, TOTP, SSO, link mágico, vários conjuntos de credenciais | perfis gravados com replay, sessões nomeadas, re-autenticação |
| Limites de segurança | sandbox obrigatório, lista de saída, aprovações por comando; ritmo **desligado por padrão** | lista de rede; produção fora do escopo por padrão; agente supervisor | classes de domínio; modelo juiz de segurança | escopo por URL; aprovação para fora do escopo; atraso fixo entre probes |
| Benchmarks publicados | só os harnesses, sem resultados | sim, encomendados pela própria Aikido | sim; o conjunto foi declarado saturado | nenhum |

Tudo nesta tabela vem da pesquisa (fontes na seção 7), exceto a coluna do Frieren, lida no
código e na documentação desta branch.

### 3.6 Onde o Frieren fica frente aos agentes de IA

**À frente:**

- **O veredito pertence ao código.** O ARTEX tem issue aberto relatando relatórios
  "Confirmado" sem nenhuma evidência vinculada (#1528) e outro sobre o reteste que
  contorna a porta de prova (#1399). No Frieren, o juiz de seis perguntas é fail-closed e
  as classes determinísticas dispensam o modelo. É a vantagem a preservar.
- **Login multiusuário.** Sessões nomeadas e replay de fluxo gravado; o ARTEX documenta
  só o login único por extensão.
- **Varredura passiva.** 91 regras em cada resposta; não encontrei equivalente no ARTEX.
- **Ritmo e escopo ligados por padrão.** O ARTEX descreve o próprio governor de ruído
  como "best effort" e desligado por padrão.

**Atrás:**

- **Ferramentas.** O ARTEX executa nmap, nuclei, sqlmap e ffuf em contêiner; o Frieren
  importa a saída deles, mas não os executa.
- **Memória estruturada.** Notas em texto contra um grafo do que existe e do que foi
  tentado.
- **Reaproveitamento de observações.** Não encontrei busca nos rastros de outros agentes.
- **Prova de lógica de negócio.** XBOW usa canários; Aikido lê o código-fonte antes de
  testar. O Frieren tem análise de código (`dast/code_analysis/`) e ferramentas `code_*`,
  mas não verifiquei o quanto elas orientam o plano de teste **[hipótese]**.
- **Correção.** Aikido oferece abrir um pull request com a correção.
- **Maturidade operacional.** O ARTEX tem 43,6 mil estrelas no GitHub e imagem publicada;
  o Frieren não tem `Dockerfile`.

**A lição das críticas.** Os problemas relatados nos agentes de IA são fabricação de
evidência, custo, variação entre execuções (o próprio README do ARTEX avisa de uma
variação de 14 vezes nos achados para o mesmo commit) e volume de relatórios para triar.
O desenho determinístico do Frieren ataca o primeiro; os itens 4.9 e 4.10 e o item
"Medir a variação" do P3 atacam os demais.

### 3.7 Segurança do agente: o que o ARTEX ensina

O ARTEX é a referência mais próxima do que o Frieren quer ser e também o melhor estudo de
caso do que dá errado. Em 14 de dezembro de 2026 ele publicou dez avisos de segurança na
primeira página (de seis), entre eles corrida de symlink e hardlink no espaço de trabalho e
no arquivo de tarefas, contorno do gate de alvo com SSRF interno pelo proxy da ferramenta
HTTP customizada, contorno da lista de saída do sandbox, banco SQLite de tráfego legível
por qualquer usuário (0755/0644) com credenciais dentro, proxy de saída sem lista de nunca
bloquear, fixação de DNS só pelo nome (rebinding) e um killswitch de pausa que matava todas
as tarefas **[pesquisa]**.

O CHANGELOG registra o mesmo padrão pelo lado funcional: saída de ferramenta escrita pelo
agente conseguia provar `prove_goal` (fabricação), imagens em Markdown carregadas de outro
domínio a partir do conteúdo do alvo (exfiltração), ferramentas da tarefa `Monitor` fora do
sandbox, Chromium com `--no-sandbox` no Linux, Playwright/Chromium desatualizados com CVE,
transcrições legíveis por qualquer usuário, guarda de URL do perfil de LLM contornável,
cabeçalhos secretos da ferramenta HTTP não presos à origem, várias brechas nas regras de
bloqueio ainda abertas e o cerco por nonce de saída não confiável **[pesquisa]**.

Ressalva de precisão: **não encontrei aviso intitulado "prompt injection"**. O que existe é
o conjunto acima, que é a mesma família de risco: o alvo controla texto, imagem e nome de
arquivo que chegam ao modelo, ao navegador e ao painel.

A lição é que a superfície de ataque de um DAST com IA não é só o alvo; é o próprio agente.
No Frieren, o estado hoje é:

| Ponto | Estado | Origem |
|---|---|---|
| Cerco estrutural de conteúdo não confiável (`wrap_untrusted`) | presente em 26 arquivos, com teste unitário | [código] |
| Chamadas de modelo que recebem conteúdo do alvo sem cerco | 6: `code_analysis/analyzer.py`, `discovery/app_context.py`, `importers/dast_importer.py`, `importers/endpoint_inferrer.py`, `proxy/spa_explorer.py`, `proxy/vision_nav.py` | [código] |
| Chromium | `--no-sandbox` em `context_pool.py` e `manual_session.py`; `--ignore-certificate-errors` em `agent_browser.py` | [código] |
| Permissões de arquivo | 0600 no tráfego, 0700 nos perfis e no estado do copilot | [código] |
| Painel | guarda de Origin/Host e teste e2e com conteúdo hostil; CSP só tem `frame-ancestors`, sem `img-src` | [código] |
| Teste de alvo malicioso de ponta a ponta | não existe; o bench não tenta injetar instrução | [código] |
| Shell para o modelo | não existe; `subprocess` só em gateway de autenticação e fallback de DNS | [código] |

O veredito determinístico do Frieren (juiz fail-closed, classes determinísticas sem modelo)
já cobre o caso mais grave do ARTEX, que é a fabricação de evidência. O que falta é o
resto: o navegador, o cerco dos seis pontos acima e um teste que prove que um alvo hostil
não consegue fazer o agente registrar achado, sair do escopo ou vazar segredo.

## 4. Plano de trabalho

### P0 — corrigir agora

#### 4.0 Endurecimento do próprio agente

- **Problema:** os avisos e o CHANGELOG do ARTEX mostram que a superfície de ataque de um
  DAST com IA é o próprio agente (seção 3.7) **[pesquisa]**. No Frieren, três lacunas são
  concretas: Chromium com `--no-sandbox` e certificado ignorado; seis chamadas de modelo que
  recebem conteúdo do alvo sem `wrap_untrusted`; e nenhum teste de ponta a ponta com alvo
  hostil **[código]**.
- **Proposta:**
  1. **Navegador.** Usar o sandbox do Chromium no caminho padrão e deixar `--no-sandbox`
     como opção explícita (`DAST_CHROMIUM_NO_SANDBOX=1`) para contêiner que exija. Importar
     a CA do proxy em vez de `--ignore-certificate-errors`. Vale para
     `dast/browser/context_pool.py`, `manual_session.py` e `agent_browser.py`.
  2. **Cerco de prompt.** Passar `wrap_untrusted` nos seis pontos da seção 3.7 e acrescentar
     um teste que verifique, arquivo a arquivo, que prompt com conteúdo do alvo usa o cerco.
  3. **Teste de alvo malicioso.** Um alvo no `vuln_bench` cujas respostas tentam (a) fazer o
     copilot registrar achado sem prova, (b) enviar requisição fora do escopo e (c) incluir
     segredo em relatório ou log. Os três devem falhar por construção. O juiz fail-closed já
     barra (a); o teste torna isso uma regressão visível.
  4. **Painel.** Fechar a CSP com `img-src` e `connect-src` restritos, impedir que Markdown
     do alvo carregue imagem externa e cobrir isso no e2e de conteúdo hostil, que hoje cobre
     XSS em campos e `javascript:` mas não imagem remota.
  5. **Permissões.** Manter 0600/0700 e acrescentar teste de permissão para tráfego, perfis e
     estado do copilot, para não regredir como no ARTEX.
  6. **Regra para os itens novos.** As verificações declarativas (4.3) são dados, com lint e
     sem shell; as ferramentas externas (4.12) ficam desligadas por padrão até haver modelo
     de ameaça escrito.
- **Pronto quando:** os seis pontos usam o cerco, o Chromium roda sem `--no-sandbox` no
  caminho padrão, e o teste de alvo malicioso passa sem nenhum achado falso, envio fora de
  escopo ou segredo em log.
- **Estado (implementado):**
  - Navegador: `dast/browser/launch.py` centraliza o lançamento; os nove pontos usam o
    sandbox do Chromium por padrão e `DAST_CHROMIUM_NO_SANDBOX=1` é o opt-out explícito.
    `--no-sandbox` e `--ignore-certificate-errors` não são mais aceitos como flag de processo.
  - Cerco: `wrap_untrusted` nos seis pontos de prompt (análise de código, contexto de
    descoberta, importadores, visão do proxy e leads do copilot); teste de guarda exige o
    cerco em todo módulo que chama o modelo.
  - Achado sem prova: `record_finding` deixou de marcar todo achado como confirmado.
    Sem citação de tráfego capturado no mesmo host (ou requisição capturada para a URL),
    o achado é gravado como `confirmed=false`, `confidence=0.3`, `validated_by=[]`,
    `recorded_as="unverified"` e não alimenta o `session_intelligence`.
  - Escopo e saída: `record_finding` e `record_coverage` checam escopo no próprio handler;
    `upload_to_presigned_url` deixou de ser isento da porta de escopo — exige URL
    pré-assinada, host em escopo ou aprovado pelo operador (inclusive no caminho
    `source_entry_id`) e, no MCP, passa pelo pedido de aprovação.
  - Segredo: o modelo não persiste cookie/token conhecido do host no achado; valores do
    jar e de headers recentes são substituídos por `[redacted]` antes de gravar.
  - Painel: CSP com `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`,
    `form-action 'self'`, `img-src 'self'`, `connect-src 'self'` e `style-src 'self'
    'unsafe-inline'` (sem `script-src`, porque `index.html` usa scripts inline e handlers
    `onclick=`); validada pelo e2e de navegação e de conteúdo hostil, sem erro de console.
  - Permissões: testes de 0700/0600 para perfis (diretório, chave e JSON), estado do copilot
    e arquivo de tráfego.
  - Teste hostil: `tests/unit/test_hostile_target.py` sobe alvo e canário em loopback com
    proxy e `CopilotSession` reais e LLM roteirizado; cobre injeção em corpo/headers,
    `send_request` fora de escopo, achado sem prova, eco de segredo, escrita de
    conhecimento/cobertura fora de escopo e upload pelo caminho direto e por referência.
    O canário não recebe nenhum byte e o texto hostil chega cercado em
    `<tool_observation>` no prompt seguinte. (Ficou como teste unitário; não foi criado um
    alvo novo no `tests/live/vuln_bench.py`, e o bench ao vivo não foi rodado.)
- **Medições e riscos residuais:**
  - `--ignore-certificate-errors-spki-list` não funciona com o Chromium do Playwright
    (bloqueia até com a CA correta do proxy). A opção foi removida do processo; o
    `ignore_https_errors` por contexto continua necessário para o MITM e é a exceção
    consciente.
  - `dast/utils/redact.py` só mascara um valor fornecido; não é redação de evidência. A
    redação do achado cobre credenciais conhecidas do host, não segredo arbitrário que o
    alvo devolva no corpo (esse continua visível na aba de tráfego, por desenho).
  - `confirmed` agora significa "ancorado em tráfego capturado do host", não "verdadeiro":
    um achado grounded ainda depende do julgamento do modelo. O juiz/validador determinístico
    continua sendo o caminho para confirmar explorabilidade.
  - O envio de upload para host fora de escopo passa a exigir aprovação do operador; em modo
    autônomo isso é negado por padrão, como qualquer escalada de escopo.

#### 4.1 Dependências e auditoria no CI

- **Problema:** `pip-audit` sobre `uv export --no-dev` encontra 101 avisos em 14 pacotes
  **[medido]**. Os maiores: `filelock` (36), `pyjwt` (15), `soupsieve` (8), `starlette` (5,
  versão 1.0.0, correção indicada até 1.3.1), `mcp` (5), `cryptography` (4). O CI roda
  testes, `ruff`, CodeQL e varredura de segredos, mas nenhuma auditoria de dependências
  **[código]**.
- **Ressalva:** não avaliei se alguma vulnerabilidade é alcançável a partir do Frieren. O
  `starlette` merece atenção primeiro porque sustenta o dashboard, que atende requisições.
- **Proposta:**
  1. Subir as versões no `uv.lock` até zerar os avisos do conjunto de execução, rodando os
     testes a cada grupo de pacotes.
  2. Acrescentar um job de auditoria (por exemplo `osv-scanner` ou `pip-audit`) em
     `.github/workflows/tests.yml`.
  3. Ativar Dependabot ou Renovate para o `uv.lock`.
- **Pronto quando:** a auditoria do conjunto de execução sai limpa no CI.

#### 4.2 Modo CI

- **Problema:** o `ARCHITECTURE.md` tem a seção "CI Mode (not implemented — design
  proposal)", e `dast/cli.py` não tem `--format`, `--openapi`, `--exit-code` nem `--mode`
  **[código]**. O SARIF só sai pela rota `GET /api/export/sarif` de um proxy em execução.
  O ZAP resolve isso com um YAML e o job `exitStatus` **[pesquisa]**.
- **Proposta:** implementar o desenho já escrito, sem redesenhar:
  1. Um subcomando `ci scan` que aceita OpenAPI ou HAR, sem proxy interativo. O parser de OpenAPI
     já existe (`dast/discovery/openapi_probe.py`) **[código]**.
  2. `--mode pr` (agentes determinísticos, sem LLM) e `--mode nightly` (IA completa).
  3. `--format sarif|json|markdown`, `--exit-code <severidade>` e os códigos 0/1/2.
  4. Um arquivo de baseline com as impressões digitais dos achados aceitos, para o scan de
     PR reportar só o que é novo.
  5. Uma GitHub Action que faz o upload do SARIF.
- **Arquivos principais:** `dast/cli.py`, `dast/report/sarif.py`, novo `dast/ci/`.
- **Pronto quando:** um PR que injeta uma falha conhecida em alvo de teste falha o gate, e
  um PR limpo passa.

### P1 — próximo ciclo

#### 4.3 Verificações ativas declarativas

- **Problema:** regra passiva nova é um YAML, mas verificação ativa nova exige um plugin
  Python com `on_active_probe` (`dast/proxy/plugin_base.py`) **[código]**. O Burp tem
  BChecks e o Nuclei tem uma biblioteca de templates da comunidade **[pesquisa]**.
- **Proposta:**
  1. Um formato YAML para verificação ativa: pedido a enviar, onde injetar, o que casar na
     resposta e qual oráculo confirma (padrão, diferença de tempo ou callback OOB).
  2. Um executor que passa pelos mesmos gates dos agentes: escopo, `_send`, `OobCorrelator`
     e redação de evidência.
  3. **[hipótese]** Um importador de um subconjunto dos templates `dast` do Nuclei. Antes,
     medir quantos são aplicáveis a um alvo autenticado por proxy.
  4. Plugins recebem o cliente de IA já configurado, sem manusear chaves (padrão do Caido).
- **Pronto quando:** uma verificação de exemplo escrita só em YAML roda no bench com o mesmo
  resultado do agente equivalente.

#### 4.4 Race conditions com sincronização de bytes

- **Problema:** o `race_condition_agent.py` envia `_BURST_SIZE = 5` cópias com
  `asyncio.gather` (linha 225) **[código]**. Requisições paralelas podem ser serializadas
  pela rede, e o teste perde corridas que só aparecem quando os pedidos chegam juntos. O
  Burp oferece o envio de requisições agrupadas no Repeater **[pesquisa]**.
- **Proposta:** enviar o burst em dois estágios (cabeçalhos, depois o byte final de cada
  pedido de uma vez), com um caminho para HTTP/1.1 e outro para HTTP/2. O desenho de
  segurança não muda: só a requisição capturada é reenviada, nada é alterado, e 429 vira
  observação, não achado **[código]**.
- **Ressalva:** o CHANGELOG registra que a biblioteca `h2` recusa frames que violam a RFC
  (linha 1248) **[código]**. O caminho HTTP/2 pode exigir enquadramento próprio.
- **Pronto quando:** um alvo de teste sensível a corrida é detectado no bench, e os 0 falsos
  positivos se mantêm.

#### 4.5 Relatórios e integrações

- **Problema:** buscas em `dast/` não encontram relatório HTML, mapeamento para OWASP Top
  10, WSTG ou ASVS, nem saída para Jira ou webhook **[código]**.
- **Proposta:**
  1. Relatório HTML no mesmo layout do relatório de pentest em Markdown.
  2. Tabela CWE → OWASP Top 10 2025, aplicada aos achados e aos relatórios.
  3. Exportação CSV e um webhook genérico por scan.
  4. Estado de falso positivo que persiste entre scans, se ainda não persistir **[hipótese]**.
- **Pronto quando:** um scan termina com HTML, SARIF e CSV gerados do mesmo conjunto de achados.

### P1 (continuação) — inteligência do agente

#### 4.9 Memória estruturada por site

- **Problema:** o Frieren já aprende entre execuções: notas por site em
  `~/.dast-ai/app_knowledge` (`dast/app_knowledge/store.py`), recarregadas a cada turno do
  copilot. São notas em texto livre, escritas pelo operador ou pelo próprio modelo
  **[código]**. A supressão de técnicas ineficazes vale só dentro da sessão **[pesquisa
  do repositório: `PLAN_CYCLE3_BETTER_THAN_ARTEX.md`, §9c]**. O ARTEX mantém um grafo
  compartilhado entre tarefas com o que existe, o que foi tentado e o que produziu
  **[pesquisa]**.
- **Proposta:**
  1. Um registro estruturado por site: ativos e endpoints, modelo de autenticação,
     técnicas testadas com resultado, data e versão do alvo.
  2. Gravado por código a partir do coverage ledger e dos vereditos do validador, nunca
     pelo modelo.
  3. Lido pelo brief do copilot e pela seleção de agentes do coordenador, com expiração
     por data, e sempre passa por `wrap_untrusted`.
- **Pronto quando:** uma segunda execução no mesmo alvo pula as técnicas já sem sinal e
  não perde achado no bench.

#### 4.10 Agentes de contexto limpo e busca em rastros

- **Problema:** o ARTEX deixa um worker buscar os rastros de execução dos outros, então
  uma observação que não virou achado continua aproveitável. O XBOW usa agentes de vida
  curta, um objetivo cada, aposentados após a missão para evitar viés **[pesquisa]**. O
  Frieren tem um copilot por sessão e um sub-agente de ataque de até 12 chamadas
  **[código]**; não encontrei busca em rastros.
- **Proposta:**
  1. Um índice dos rastros das sessões do copilot e das sondagens dos agentes, com uma
     ferramenta de busca para o modelo.
  2. **[hipótese]** Em missões longas, despachar sub-agentes com contexto limpo e um
     objetivo. Medir o ganho no bench antes de adotar.
- **Pronto quando:** o bench mede o efeito em achados, custo e tempo, para cima ou para
  baixo.

#### 4.11 Canários de dados para lógica de negócio

- **Problema:** a documentação do XBOW diz que canários são a única forma de encontrar e
  provar alguns tipos de falha de lógica de negócio **[pesquisa]**. Os canários do
  Frieren (`dast/ai/canaries.py`) são marcadores de injeção e de formulário; a lógica de
  negócio depende de heurísticas fixas **[código]**.
- **Proposta:** **[hipótese]** quando o alvo permite criar dados, criar registros-canário
  identificáveis com a conta A e provar com a conta B o acesso indevido, o contorno de
  fluxo ou o abuso de limite, com oráculo determinístico: o marcador aparece onde não
  deveria. Mesmo molde do oráculo multiusuário de IDOR. Desligado em modo `read_only`.

#### 4.12 Ferramentas externas em sandbox

- **Problema:** o ARTEX executa nmap, nuclei, sqlmap, ffuf e outras ferramentas em um
  contêiner por tarefa, atrás de um proxy de saída com lista permitida **[pesquisa]**.
  O Frieren tem 72 ferramentas registradas e não dá shell ao modelo **[código]**. Isso
  limita a superfície de risco, mas também limita o agente.
- **Proposta:**
  1. Um executor com lista fechada de ferramentas, uma por contêiner e por tarefa.
  2. A saída passa sempre pelo proxy do Frieren, para valer o escopo, a gravação do
     tráfego e o ritmo de probes.
  3. Primeira fase só com verificações de detecção.
- **Ressalva:** é o item mais arriscado do plano. O changelog do ARTEX registra uma lista
  de brechas nas próprias regras de bloqueio **[pesquisa]**. O isolamento por landlock
  existe só no Linux **[hipótese]**; fora dele, o item fica desligado.

### P2 — profundidade

#### 4.6 Permissões por ferramenta e trilha de chamadas

- **Problema:** o Burp AT aplica permissões por ferramenta fora do modelo e mostra cada
  chamada **[pesquisa]**. O Frieren já tem aprovação para envio fora de escopo, modo
  `read_only` e `purpose_gate` **[código]**. Não verifiquei se existe uma matriz de
  permissão por ferramenta para o copilot **[hipótese]**.
- **Proposta:** confirmar no código; se faltar, uma matriz por ferramenta com três níveis
  (automático, perguntar, proibido) e um painel com o histórico de chamadas.

#### 4.7 Lacunas de protocolo já registradas

Todos constam como pendentes na documentação do próprio projeto **[código]**:

- Interceptação e match-and-replace de quadros WebSocket, e o agente `ws_injection` só com
  a IA ligada.
- Variáveis GraphQL escritas inline na query, fora do bloco `variables`.
- Blind XSS por Interactsh e DNS rebinding para SSRF (`ROADMAP.md`).
- Interactsh não testado contra um servidor real.
- mTLS, NTLM e Kerberos, e SOCKS5 (`ROADMAP.md`).
- Resumo dos turnos antigos do copilot, para sessões longas (`ROADMAP.md`).

#### 4.8 Login

- **Proposta:** avaliar o padrão do ZAP: o LLM faz o login uma vez e o resultado vira um
  script determinístico. O Frieren já tem gravação e replay de fluxo e um diário de
  aprendizado com validade de 7 dias **[código]**; o trabalho pode ser só medir onde o
  replay ainda depende do LLM.
- **[hipótese]** Login por WebAuthn, que o Burp cobre por login gravado.

### P3 — qualidade e credibilidade

- **Publicar a avaliação.** Fixar um benchmark público (os alvos atuais do `vuln_bench`, ou
  os desafios do XBOW) e publicar recall, precisão, custo por achado e tempo por versão.
  O XBOW desclassificou os próprios benchmarks **[pesquisa]**; usar um conjunto que não
  seja nosso evita a mesma crítica.
- **Medir a variação.** O README do ARTEX avisa de uma variação de 14 vezes
  nos achados entre execuções do mesmo commit **[pesquisa]**. Rodar o bench do Frieren N
  vezes com LLM real (a Fase 7 do plano anterior ainda está pendente) e publicar mínimo,
  mediana e máximo, além do custo. Os números publicados pela Aikido e pela XBOW vêm de
  estudos encomendados por elas **[pesquisa]**.
- **Testar observação inventada.** O paper do EnIGMA descreve o modelo "conversando
  sozinho", relatando resultados sem tocar o ambiente **[pesquisa]**. Acrescentar um teste
  em que o copilot tenta registrar um achado sem evidência de ferramenta e deve ser barrado.
- **Manutenibilidade.** Continuar o coeficiente do `ruff` (complexidade máxima 23) pacote a
  pacote, sem mexer nos três hotspots de uma vez.
- **Matriz de Python.** O CI testa só a 3.12 e o projeto aceita 3.12 ou superior; testar
  também a versão mais nova.
- **Contêiner.** Um `Dockerfile` com proxy, dashboard e Chromium, e imagem publicada.

## 5. Capacidades que assistentes de código costumam recusar

Esta seção não usa a recusa de outro assistente como critério. Cada item foi avaliado pelo
próprio mérito: se é capacidade padrão de DAST e se cabe no limite que o projeto já definiu
em `PLAN_CYCLE3_BETTER_THAN_ARTEX.md` §5: sem DoS, sem persistência, sem shell livre, sem
exfiltração e sem movimento lateral.

| Capacidade | Por que costuma ser recusada | Avaliação | Destino |
|---|---|---|---|
| Race condition com sincronização de bytes | parece teste de negação de serviço | Entra. Reenvia só a requisição capturada, cinco cópias, e conclui por diferença de resultado | Item 4.4 |
| Requisições HTTP/2 malformadas | parece ataque a protocolo | Entra como hipótese a validar. O projeto já tem `http2_agent` e `smuggling_agent`, com escopo e guarda anti-self-targeting | Item 4.7 |
| Blind XSS e XXE por callback fora de banda | parece exfiltração | Entra. O callback é a prova e não carrega dado do alvo | Item 4.7 |
| Escada de prova para desserialização (gadget de tempo e de eco) | parece geração de payload de execução remota | Já está no plano anterior (Fase 5-G) com regras explícitas: gadget vindo de fixture, um probe por nível, callback como prova. Não proponho nada além dessas regras | Permanece no plano anterior |
| Quebra de segredo JWT por dicionário | parece ataque a credenciais | O `jwt_agent` já testa segredos fracos conhecidos. Não proponho ampliar para quebra em massa | Sem mudança |
| Brute-force de OTP e de senhas em escala | ataque a contas reais, com risco de bloqueio | Não entra. O `mfa_agent` já envia quatro OTPs inválidos e cinco códigos de backup para medir limite de taxa; aumentar esse volume vira ataque a credenciais, não teste | Fora |
| Dump de dados, shell, persistência, DoS, movimento lateral | dano ao alvo | Fora, como no plano anterior | Fora |

O critério que separa as linhas é o mesmo do plano anterior: o payload prova e não estraga,
não fica e não leva nada.

## 6. Ordem sugerida

1. **4.0** (endurecimento): feito — ver "Estado" na seção 4.0.
2. **4.1** (dependências): pequeno e elimina um risco real.
3. **4.2** (modo CI): depende de 4.1 para o gate ficar estável.
4. **4.9 e 4.10** (memória e rastros): ficam dentro do copilot e não mexem nos oráculos.
5. **4.4** (race): correção contida em um agente.
6. **4.5** (relatórios): independente das anteriores.
7. **4.11** (canários de dados): depois de confirmar a hipótese.
8. **4.3** (verificações declarativas): maior, e beneficia do executor do modo CI.
9. **4.6, 4.7, 4.8**: após confirmar as hipóteses no código.
10. **4.12** (ferramentas externas em sandbox): por último, pelo risco.
11. **P3** em paralelo, quando houver janela.

Se a inteligência do agente for a prioridade, o item 4.11 sobe para logo depois do item 4;
o custo é adiar relatórios e race conditions.

Antes de qualquer item que toque um oráculo, rodar o bench ao vivo na base atual; ele não
foi rodado para este plano.

## 7. Fontes

Pesquisa feita em 2026-12-16. As fontes do Burp AT, do ZAP e do ARTEX (README, avisos de
segurança e CHANGELOG) foram conferidas diretamente; as demais vêm do relatório da pesquisa.

- Burp AT: <https://portswigger.net/burp/documentation/desktop/burp-at>
- ZAP Automation Framework: <https://www.zaproxy.org/docs/automate/automation-framework/>
- Burp AT, permissões: <https://portswigger.net/burp/documentation/desktop/burp-at/permissions>
- Burp AT, ferramentas: <https://portswigger.net/burp/documentation/desktop/burp-at/tools>
- Burp AT, habilidades: <https://portswigger.net/burp/documentation/desktop/burp-at/skills>
- Burp AT, resultados: <https://portswigger.net/burp/documentation/desktop/burp-at/reviewing-findings>
- Burp AT, preço: <https://portswigger.net/burp/burp-at/pricing>
- IA e privacidade (Burp): <https://portswigger.net/burp/documentation/ai-features/trust>
- Burp Scanner, auditoria: <https://portswigger.net/burp/documentation/scanner/auditing>
- BChecks: <https://portswigger.net/burp/documentation/scanner/bchecks>
- Ataques exclusivos de HTTP/2: <https://portswigger.net/burp/documentation/desktop/http2/performing-http2-exclusive-attacks>
- Logins gravados (Burp): <https://portswigger.net/burp/documentation/scanner/authenticated-scanning/recorded-login-sequences>
- Relatórios do Burp Suite DAST: <https://portswigger.net/burp/documentation/dast/user-guide/reference/reports>
- Falsos positivos (Burp DAST): <https://portswigger.net/burp/documentation/dast/user-guide/working-with-scans/false-positives-best-practice>
- ZAP, recursos de IA: <https://www.zaproxy.org/docs/ai-features/>
- ZAP, autenticação com IA: <https://www.zaproxy.org/docs/desktop/addons/authentication-helper/ai-auth/>
- Nuclei: <https://github.com/projectdiscovery/nuclei> e <https://docs.projectdiscovery.io/tools/nuclei/overview>
- Nuclei Templates: <https://github.com/projectdiscovery/nuclei-templates>
- Interactsh: <https://github.com/projectdiscovery/interactsh>
- Caido, plugins e IA: <https://developer.caido.io/plugins/guides/ai.html>
- Caido, preço: <https://caido.io/pricing>
- Invicti, Proof-Based Scanning: <https://www.invicti.com/features/proof-based-scanning>
- Invicti, autenticação: <https://docs.invicti.com/ie-is/authentication-overview>
- Bright, exportação: <https://docs.brightsec.com/docs/exporting-a-scan>
- Acunetix, Login Sequence Recorder: <https://www.acunetix.com/support/docs/login-sequence-recorder-files-overview/>
- XBOW, benchmarks: <https://xbow.com/blog/benchmarks>
- XBOW no Hacker News: <https://news.ycombinator.com/item?id=44367548>
- PentestGPT: <https://arxiv.org/abs/2308.06782>
- hackingBuddyGPT: <https://arxiv.org/abs/2310.11409>
- EnIGMA: <https://arxiv.org/abs/2409.16165>
- OWASP Benchmark: <https://github.com/OWASP-Benchmark/Benchmark>
- ARTEX (README e arquitetura): <https://github.com/BaaRai/ARTEX>
- ARTEX, issues citadas: <https://github.com/BaaRai/ARTEX/issues/1528> e <https://github.com/BaaRai/ARTEX/issues/1399>
- ARTEX, avisos de segurança: <https://github.com/BaaRai/ARTEX/security/advisories>
- ARTEX, CHANGELOG (correções de segurança): <https://github.com/BaaRai/ARTEX/blob/main/CHANGELOG.md>
- Aikido, pentest com IA: <https://www.aikido.dev/attack/aipentest>
- Aikido, comparação com XBOW: <https://www.aikido.dev/blog/aikido-vs-xbow>
- Aikido, comparação com ARTEX: <https://www.aikido.dev/blog/aikido-vs-artex>
- Aikido, testes autenticados: <https://help.aikido.dev/pentests/configure-a-pentest/setting-up-authenticated-testing.md>
- Aikido, medidas de segurança: <https://help.aikido.dev/pentests/safety-measures>
- Aikido, preço: <https://www.aikido.dev/pricing>
- XBOW, plataforma: <https://xbow.com/platform>
- XBOW, classificação de vulnerabilidades: <https://docs.xbow.com/console/reference/vulnerability-classification/>
- XBOW, canários: <https://docs.xbow.com/console/how-to/validate-with-canaries/>
- XBOW, autenticação: <https://docs.xbow.com/console/reference/authentication-methods/>
- XBOW, confiança e segurança: <https://docs.xbow.com/console/get-started/trust-and-safety/>
- Experimento independente com o ARTEX: <https://vincenzoiozzo.com/blog/artex-harness-vs-model>
