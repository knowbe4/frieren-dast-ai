# Plano de melhoria — Frieren DAST-AI depois da 1.0.0

Branch: `docs/improvement-plan`, criada a partir de `upstream/main @ d07eb2c` (v1.0.0).
Data: 2026-12-16. Sucessor operacional de
[`PLAN_CYCLE3_BETTER_THAN_ARTEX.md`](PLAN_CYCLE3_BETTER_THAN_ARTEX.md); o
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

1. **Atualizar as dependências e auditar no CI.** O conjunto de execução travado no
   `uv.lock` tem 101 avisos de vulnerabilidade conhecida em 14 pacotes **[medido]**.
2. **Modo CI.** O desenho já está escrito no `ARCHITECTURE.md`, mas nenhum flag existe
   no CLI **[código]**. É a maior distância para o ZAP e para as plataformas comerciais.
3. **Verificações ativas declarativas.** Hoje uma verificação ativa nova exige um plugin
   Python; Burp e Nuclei usam arquivos de texto compartilháveis.
4. **Race conditions com sincronização de bytes.** O agente atual dispara as requisições
   juntas, sem garantir que cheguem juntas **[código]**.
5. **Relatórios e integrações.** Falta relatório HTML, mapeamento para OWASP Top 10 e
   saída para ferramentas de ticket **[código]**.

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
  passar por cima do escopo **[pesquisa]**. O Frieren tem `wrap_untrusted` nas chamadas,
  redação de evidências (`dast/utils/redact.py`), escolha de provedor e o `purpose_gate`
  **[código]**.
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

## 4. Plano de trabalho

### P0 — corrigir agora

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
  1. `dast-ai ci scan` que aceita OpenAPI ou HAR, sem proxy interativo. O parser de OpenAPI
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

1. **4.1** (dependências): pequeno e elimina um risco real.
2. **4.2** (modo CI): depende de 4.1 para o gate ficar estável.
3. **4.4** (race): correção contida em um agente.
4. **4.5** (relatórios): independente das anteriores.
5. **4.3** (verificações declarativas): maior, e beneficia do executor do modo CI.
6. **4.6, 4.7, 4.8**: após confirmar as hipóteses no código.
7. **P3** em paralelo, quando houver janela.

Antes de qualquer item que toque um oráculo, rodar o bench ao vivo na base atual; ele não
foi rodado para este plano.

## 7. Fontes

Pesquisa feita em 2026-12-16. As duas primeiras foram conferidas diretamente; as demais
vêm do relatório da pesquisa.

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
