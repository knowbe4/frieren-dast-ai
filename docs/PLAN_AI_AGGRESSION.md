# Plano — IA mais agressiva + camada determinística sem IA

Branch: `feat/ai-aggression-deterministic` (a partir de `develop` @ `ab214eb`)

Objetivo: **descobrir o máximo de problemas reais**, com a menor taxa de falso
positivos, e fazer tudo que não precisa de IA funcionar **sem** IA — mas
alimentando a IA com a melhor evidência possível quando ela está ligada.

## Princípios (o que "agressivo" significa aqui)

1. **Agressivo = cobertura, não ruído.** Cada probe novo termina em (a) prova
   determinística (`bypass_validation=True`) ou (b) no validador red-team
   existente. Nunca baixamos o threshold de confiança nem confirmamos por
   padrão sozinho.
2. **Determinístico primeiro.** Todo sinal que código consegue derivar (diff de
   status, header `Location`, callback OOB, diferencial de tempo, marcador de
   arquivo, assinatura de erro passiva) é calculado sem LLM, funciona com IA
   desligada e é entregue ao planner como evidência quando a IA está ligada.
3. **O código é dono da decisão.** O LLM propõe; gates determinísticos dispõem.
4. **Sem no-op silencioso.** Um toggle precisa fazer o que a UI diz; uma regra
   cujas chaves o motor não conhece precisa falhar em teste, não em produção.
5. **Atribuição ao baseline.** Evidência que a requisição original já continha
   não prova nada sobre o nosso payload.

## Baseline (antes de qualquer mudança)

- Ambiente: `.venv` idêntico ao `uv.lock` (0 diffs).
- `pytest tests/unit --ignore=tests/unit/test_spa_explorer.py` (comando do CI):
  **3213 passed**. Suíte completa: 3214 passed / 4 failed — as 4 são
  `BrowserType.launch: Executable doesn't exist` (Chromium do Playwright não
  instalado nesta máquina; o CI ignora esse arquivo).
- `ruff check .`: limpo.

## Achados da auditoria (evidência de código)

| # | Achado | Evidência | Impacto |
|---|---|---|---|
| A1 | 5 toggles do motor são mortos: `llm_planner`, `llm_validator`, `passive_enabled`, `passive_ai`, `active_enabled` | gravados em `runner.py:136-140` e `settings_routes.py:284-288`; nenhum leitor em `dast/ai`, `dast/scanners`, `dast/proxy/workers` (`run_active_checks` nunca repassa `use_llm_planner`) | operador desliga IA e ela continua rodando |
| A2 | SQLi error-based confirma com `bypass_validation=True` sem comparar com o baseline | `sqli_agent.py:274` — `error_re.search(resp.text)`; baseline capturado mas nunca comparado | **FP determinístico** quando o baseline já tem erro de banco |
| A3 | LFI confirma sem baseline nenhum | `file_read_agent.py:92` — `match_re.search(resp.text)` | **FP determinístico** quando a página já exibe o marcador |
| A4 | SSTI introspection confirma CRITICAL com regex amplo e sem baseline | `ssti_agent.py:39-59` — `(os\|sys\|builtins\|subprocess\|_thread)` casa "os" em "posts"; `2\.\d+\.\d+`; `(Linux\|Windows\|Mac OS)` | **FP determinístico crítico** em quase qualquer página |
| A5 | Regra passiva `unauthenticated-endpoint-accessible` nunca dispara | `unauthenticated_endpoint.yaml` usa `response_status_regex`, `request_header_absent`, `exclude_path_regex`, `exclude_content_type_regex`, `method` — nenhuma existe no motor (`passive_scanner.py:496-546`) | FN silencioso (1 de 91 regras) |
| A6 | Canary nunca cobre header/cookie/multipart | `coordinator.py:533` — `_send_canary_payload` devolve `None` fora de query/body/path, embora o adaptador extraia esses params | FN: injeção via header/cookie nunca gera sinal |
| A7 | SQLi booleano-cego não tem canary | `_CANARY_PAYLOADS["sqli"]` é só `'`; blind canary cobre só tempo/OOB | FN de despacho |
| A8 | Erro de banco/template no baseline é tratado como "sem sinal" | `coordinator.py:501` — padrão presente no baseline ⇒ não é sinal; planner então restringe agentes de injeção | FN: o endpoint mais provável de ser injetável é pulado |
| A9 | Probe-diff sem LLM não produz nada acionável | `probe_classifier.classify` ⇒ `_UNKNOWN` sem LLM; nada entra em `signal_map` | recurso opt-in inútil sem IA |
| A10 | Chamadas LLM internas de agentes ignoram os toggles | `idor`, `cross_session_idor`, `race_*`, `business_logic`, `mutator` chamam `bedrock_client` direto | modo "determinístico" vaza LLM |

## Fases

### Fase 1 — Fechar FP determinístico (pré-requisito de qualquer agressão)
- 1a SQLi error-based: confirmar só se o erro for **novo** vs baseline, ou se a
  mensagem de erro **citar o payload** perto da assinatura.
- 1b LFI: comparar **por assinatura individual** contra um baseline *lazy*
  (pedido só quando um probe casa); preservar o TP quando a request capturada
  já é um traversal.
- 1c SSTI introspection: detecção **diferencial** contra baseline + fronteiras
  de palavra nos probes jinja2/freemarker/EL.
- Testes: `tests/unit/test_baseline_attribution.py`.

### Fase 2 — Controles de IA reais
- 2a `llm_planner` → `Coordinator.run(use_llm_planner=…)` via `run_active_checks`.
- 2b `llm_validator` → `red_team.validate(llm_enabled=…)`: sem validador nunca
  auto-confirma; segura para revisão quando o padrão é forte (mesma semântica
  do ramo "AI unavailable").
- 2c `passive_enabled` / `passive_ai` respeitados pelo passive scanner.
- 2d `active_enabled` desligado ⇒ nenhum probe ativo (plugins, mining, agentes).
- 2e Gate por **propósito** no chokepoint do `bedrock_client`: propósito de
  planejamento segue o toggle do planner; propósito de veredito segue o do
  validador. Teste de deriva garante que todo propósito do pipeline de scan
  está classificado.
- Testes: `tests/unit/test_ai_feature_toggles.py`.

### Fase 3 — Motor passivo sem FN silenciosa
- 3a Implementar as 5 chaves mortas.
- 3b Teste de deriva: toda chave `match:`/`conditions:` dos YAML precisa ser
  suportada; toda regra precisa de ≥1 matcher suportado.
- Testes: `tests/unit/test_passive_rule_engine_coverage.py`.

### Fase 4 — Despacho mais agressivo (determinístico)
- 4a Canary em header/cookie.
- 4b Canary booleano-diferencial de SQLi (verdadeiro/falso + controle de jitter).
- 4c Canary de open redirect pelo header `Location` (host canário `.invalid`).
- 4d Probe-diff sem LLM: mapeamento determinístico (erro de interpretador ⇒
  sqli/ssti; marcador de avaliação ⇒ ssti).
- Testes: `tests/unit/test_canary_coverage.py`.

### Fase 5 — Evidência passiva alimenta a decisão
- 5a Erro de banco/template no baseline ⇒ sinal de despacho + nota ao planner
  (a confirmação continua protegida pela Fase 1).
- 5b `_FOLLOWUP_MAP`: `xxe→ssrf`, `jwt→auth_bypass`, `auth_bypass→idor`,
  `idor→bfla`.
- Testes: extensões de `test_evidence_router.py` / `test_coordinator_*`.

### Fase 6 — Validação em alvos reais (não só regressão)
Unidade prova que a lógica faz o que o teste descreve; não prova que o scanner
acha a vulnerabilidade que está lá, nem que ele não inventa uma que não está.
Por isso cada fase é medida de ponta a ponta no alvo real, pelo caminho de
produção (proxy → coordinator → agentes), com `tests/live/vuln_bench.py`:

- Laboratório nativo (sem Docker nesta máquina): **OWASP Juice Shop** (Node) e
  **VAmPI** (Python), em `127.0.0.1`, ground truth em `tests/live/ground_truth/`.
- Harness: login JWT do Juice Shop, endpoints com corpo JSON/header bearer,
  modo determinístico (`--deterministic`: planner e validador LLM desligados),
  relatório JSON por run para comparar antes/depois.
- Método: **baseline no código intacto primeiro**; depois re-medir a cada fase.
  Vale o que sobe recall (TP) sem subir FP; cada FN/FP é lido no log do scanner.
- Limite declarado: sem provedor de LLM configurado nesta máquina, o bench mede
  o motor determinístico. O loop com LLM real precisa de credenciais.

## Fora de escopo desta rodada (registrado para não perder)

- Prompt do planner/validador: só mexer com eval mensurável (`make evals`
  precisa de provedor real); nesta máquina não há credenciais.
- Copilot autônomo (`copilot/session.py`): já coberto pelas fases 5-A..5-C;
  recebe os ganhos indiretamente pela inteligência de sessão/evidence router.
- `tests/live/vuln_bench.py`: alvo real + provedor configurado.

## Critério de pronto

- Suíte CI verde (≥ 3213) e `ruff check .` limpo ao fim de cada fase.
- Cada fase tem teste que **falha antes** da correção e passa depois.
- Nenhuma mudança de comportamento com os toggles nos valores padrão, exceto
  onde um FP determinístico era produzido (Fase 1).

## Progresso (medido no alvo real)

| Item | Estado | Evidência |
|---|---|---|
| Fase 1 — atribuição ao baseline (SQLi/LFI/SSTI) | ✅ | `test_baseline_attribution.py` 16/16; FP determinístico removido |
| Fase 2 — toggles de IA reais | ✅ | `test_ai_feature_toggles.py` 11 passed |
| Fase 3 — motor passivo sem chave morta | ✅ | `test_passive_rule_engine_coverage.py`; 5 chaves implementadas + teste de deriva |
| Fase 4a — canary em header/cookie/multipart | ✅ | `test_canary_coverage.py` |
| Fase 4b — canary booleano-diferencial de SQLi | ✅ | `test_canary_coverage.py` (2 pares independentes + direção) |
| Fase 4c — canary de open redirect (`Location`) | ✅ | `test_canary_coverage.py`; `/redirect` do Juice Shop confirmado |
| Fase 4d — probe-diff sem LLM | ✅ | `classify_deterministic`; `test_probe_classifier.py` |
| Fase 5a — erro de interpretador no baseline vira sinal | ✅ | `test_coordinator_run.py::test_baseline_error_signature_becomes_dispatch_signal` |
| Fase 5b — `_FOLLOWUP_MAP` ampliado | ✅ | `test_evidence_router.py` (jwt/xxe/auth_bypass/idor→bfla) |
| Fase 6 — Juice Shop | ✅ | **TP=3 FN=0 FP=0 em 239s** (sqli, nosql, open_redirect) |

### Correções de estabilidade encontradas pelo bench (não previstas na auditoria)

1. **Agente auto-excluído envenenava o aprendizado do host.** O agente de open
   redirect, em endpoints sem parâmetro de redirecionamento, retornava `[]`
   sem enviar nenhum probe. O coordinator gravava isso como "attack type sem
   sinal" na session intelligence; após dois endpoints irrelevantes o tipo
   virava "consistentemente ineficaz" e era suprimido justamente no `/redirect`
   (FN). Agora `active_checks._send` conta probes por agente via
   `_CURRENT_AGENT` (contextvar) e o coordinator só grava "miss" quando
   `probe_count > 0` ou há observações. Teste:
   `tests/unit/test_self_gated_agents.py`.
2. **Import preguiçoso travava o event loop por ~30 min.** O `httpcore`
   importa `_synchronization` no primeiro `Response.aread()` dentro do proxy; o
   `stat()` desse import numa venv em virtiofs bloqueou o loop (dump capturado
   com watchdog). O import agora é aquecido no início do `ProxyRunner`
   (`runner.py`), fora do caminho de request.
3. **Bench media só os endpoints que dirige.** `ai_mode` ficava ligado e o
   listener ambiente escaneava as requisições auxiliares do harness (login,
   lookup de review), inflando runtime e produzindo o FP `jwt`. O bench agora
   roda com `ai_mode` off; `/api/scan` marca `ai_queued` e os agentes rodam.
4. **XSS em GET JSON.** Resposta JSON em GET não tem sink HTML nem guarda
   estado; o spray completo queimava o orçamento do endpoint. Agora só o
   canal cego/OOB é mantido.
5. **Porta do proxy no XssAgent.** O browser de confirmação usava 8080 fixo e
   falhava com `ERR_PROXY_CONNECTION_FAILED` em listeners não padrão; o
   coordinator injeta `target.proxy_port`.
6. **Crashes latentes.** `HostHeaderAgent` (`CheckTarget.path`) e `SstiAgent`
   (`DiscoveryContext.technologies`) quebravam em qualquer scan real; ambos
   corrigidos com testes de regressão.
7. **Dedup de findings por path.** A identidade `(host, attack_type, cwe,
   parameter)` fundia `sqli` e `sqli_blind` do DVWA; agora inclui o path.

### Revisão de precisão e alinhamento ao plano (pós-`d2e2139`)

Ajustes aplicados para fechar lacunas restantes do plano e remover riscos novos
de FP determinístico antes de rodar DVWA e VAmPI:

1. **Fase 2e / A10 concluída (`dast/ai/purpose_gate.py`).** Mapeados todos os
   propósitos internos de agentes (`mutator`, `payload_gen`, `payload_mutation`,
   `probe_classifier`, `bola_hint_probes`, `race_gate`, `chain_inventor`,
   `chain_planner` em `llm_planner`; `idor`, `idor_cross_session`,
   `bola_verdict`, `race_verdict`, `response_analyzer` em `llm_validator`;
   `graphql_validate` em `passive_ai`) + `NON_SCAN_PURPOSES` explícito e teste
   de deriva AST em `tests/unit/test_ai_feature_toggles.py`.
2. **Fase 2b alinhada (`dast/ai/red_team.py`, `dast/ai/coordinator.py`).**
   `red_team.validate(llm_enabled=…)` agora aplica o Stage 1 (`fp_filter`) e a
   mesma regra de `pattern_conf >= confidence_threshold` do ramo "AI
   unavailable" quando o validador LLM está desligado (em vez de pular
   `validate` e jogar todos os achados fracos/FPs em `review`).
3. **Hardening do `CsrfAgent` Check 4 (`dast/agents/csrf_agent.py`).**
   Restrito a `POST` (único método forjável por `<form>` sem preflight CORS),
   removendo `Authorization`/`X-Api-Key` e rebaixando `Content-Type` não-simples
   (ex.: `application/json`) para `text/plain` no replay cross-origin — preserva
   DVWA `/exec/` determinístico e elimina FPs em APIs JSON/Bearer com cookies
   acessórios.
4. **Hardening do `NosqlAgent` (`dast/agents/nosql_agent.py`).** Separado
   `_DETERMINISTIC_NOSQL_ERROR_RE` vs `_SOFT_NOSQL_ERROR_RE` (`CastError`,
   `ValidationError`, `unexpected token` não dão `bypass_validation=True`);
   removido `"n"` e `original`/`updated` de `_affected_count`, restrito apenas a
   payloads operadores.
5. **Regra passiva `unauthenticated-endpoint-accessible` (`confirmed: false`)**
   e teste de deriva em `test_passive_rule_engine_coverage.py` garantindo ≥1
   matcher primário por regra (Fase 3b).
6. **Fase 5a (`dast/ai/coordinator.py`) e Fase 4c.** `_BASELINE_ERROR_PATTERNS`
   agora inclui regex de erro de template para `ssti` (antes usava `\b79032091\b`),
   `signal_map` recebe `baseline_error_types` antes de montar `canary_summary`
   (sem contradição no prompt), e o canário HTTP 200 de `open_redirect` exige
   `meta-refresh` ou atribuição JS `location` em vez de reflexão pura no body.
7. **Fase 6 (`tests/live/vuln_bench.py`).** Adicionadas flags `--deterministic`
   (desliga toggles via `/api/scan-config`), `--json-out` (exporta relatório
   JSON por run para comparação antes/depois), rastreamento separado de
   `held_for_review` (`REV`) e pontuação de FP por endpoint (para suportar
   endpoints negativos de controle com `expect: []`).
8. **`SameSite` real via cookie jar (`session_store.py` → `check_target_adapter.py` → `csrf_agent.py`).**
   `SessionStore._ingest_cookies` agora preserva o atributo `sameSite` do
   `Set-Cookie` (ex.: emitido no `/login`) e o propaga em
   `CheckTarget.cookie_samesite`; `CsrfAgent._samesite_protects` consulta ambos
   (evita FP quando o cookie de sessão foi marcado `SameSite=Lax/Strict` no
   login, sem deixar um cookie acessório mascarar cookie de sessão desprotegido).
9. **Promoção de `confirmed` no passive scanner (`dast/plugins/passive_scanner.py`).**
   Regras heurísticas com `confirmed: false` (como `unauthenticated-endpoint-accessible`)
   permanecem `confirmed=False` sem IA e passam para `confirmed=True` quando a
   validação por IA confirma o achado.

### Upgrades determinísticos pós-revisão (4 pilares Frieren > ARTEX)

Implementados seguindo o princípio **determinístico primeiro / o código decide**:

1. **Closed-Question Judge (`dast/ai/schemas.py`, `dast/ai/red_team.py`).**
   `RED_TEAM_SCHEMA` agora exige 6 respostas booleanas factuais em `judge_answers`
   (`payload_reached_sink`, `response_context_allows_impact`,
   `differs_from_clean_or_safe_behavior`, `no_visible_mitigation`,
   `concrete_impact_evidenced`, `ambiguous_evidence`) e `_decide_from_judge()`
   computa a decisão final em Python (fail-closed), com fallback compatível para
   mocks legados.
2. **Guard determinístico anti-self-targeting (`dast/scanners/active_checks.py`, `dast/proxy/runner.py`).**
   Portas locais reservadas do próprio Frieren (`dashboard_port`, `proxy_port`)
   são registradas no startup e bloqueadas em `_send()` e no request hook de
   `_client()` (cobre também redirects 3xx), preservando alvos locais em outras
   portas (`:3000`, `:8081`, `:5001`). Testes: `tests/unit/test_self_targeting_guard.py`.
3. **Descoberta passiva de rotas JS + Source Maps (`dast/plugins/js_route_extractor.py`).**
   Extrai `fetch`, `axios.<method>`, literais de rotas API (`/api/`, `/rest/`,
   `/graphql`, `/admin/`, etc.) e `//# sourceMappingURL=...` de bundles JS sem
   enviar requests extras, alimentando `record_discovery_hit`; reporta `.js.map`
   expostos (200 com `sources` + `mappings`) como `CWE-540` determinístico.
   Testes: `tests/unit/test_js_route_extractor.py`.
4. **Oráculo determinístico multi-conta no `CrossSessionIdorAgent` (`dast/agents/cross_session_idor_agent.py`).**
   Adiciona controle não-autenticado (`401/403` vs endpoint público), validação
   de credenciais distintas, extração de resource IDs explícitos e prova JSON
   determinística de vazamento de ownership/PII (`bypass_validation=True`, zero
   chamadas LLM em casos provados; fallback LLM para respostas ambíguas).
   Testes: `tests/unit/test_cross_session_idor_agent.py`.

### Correções ao vivo no DVWA (FN 3 → 0 e FP 1 → 0)

5. **Short-circuit após prova determinística em `FileReadAgent` e `XssAgent`:**
   `dast/agents/file_read_agent.py` e `dast/agents/xss_agent.py` agora retornam
   imediatamente assim que um finding recebe `bypass_validation=True` (ex.: LFI
   confirmado em `page` ou XSS confirmado no browser em `name`), evitando que o
   loop de cookies/headers exceda o budget de 150s e descarte o finding já
   provado. Regressões: `tests/unit/test_file_read_agent.py`,
   `tests/unit/test_xss_agent.py`.
6. **Boolean SQLi ancorado com `clean_value` prefixado + anti-flash:**
   - `dast/agents/sqli_agent.py` e `dast/ai/coordinator.py`: pares com aspas
     também testam `<clean_value>' AND 1=1-- -` / `<clean_value>' AND 1=2-- -`
     (corrige queries `WHERE id = '$id'` como DVWA `sqli_blind`).
   - `dast/agents/sqli_agent.py`: reprodução em **ordem invertida** (`false`
     logo após `false`, depois `true`) + **condição independente**
     (`_derive_alt_boolean_pair`, ex.: `2=2` vs `2=3`) eliminam falsos positivos
     causados por flash messages one-shot de sessão concorrente (observado em
     DVWA `/vulnerabilities/xss_r/`). Regressões: `tests/unit/test_sqli_agent.py`.

### Verificação ao vivo na VM Linux (`glm-sandbox`, `--deterministic`, zero LLM)

- **Testes unitários:** `3336 passed, 0 failed` (`19.33s`)
- **Linter (`ruff check .`):** `All checks passed!`
- **Benchmarks ao vivo (mesmo snapshot, zero regressão):**

| Alvo | Label | TP | FN | FP | REV | Recall | Precision | Duração |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **DVWA** | `final_dvwa` | **6** | **0** | **0** | 0 | **100%** | **100%** | 771s |
| **OWASP Juice Shop** | `final_juiceshop` | **3** | **0** | **0** | 0 | **100%** | **100%** | 258s |
| **VAmPI** | `final_vampi` | **1** | **0** | **0** | 0 | **100%** | **100%** | 69s |
| **Total** | — | **10** | **0** | **0** | **0** | **100%** | **100%** | — |

> **Handoff executável (GLM / Claude):** veja [`docs/HANDOFF_CYCLE2.md`](HANDOFF_CYCLE2.md) para o resumo consolidado do que já foi feito, o que ficou bloqueado/pendente e o guia passo a passo das Frentes A, B-cont. e C.

### Otimizações iniciais do Ciclo 2 já commitadas (`2ae698d`)

7. **Mutator short-circuit + SSRF batch OOB polling + estabilidade de oráculo de status:**
   - `dast/ai/mutator.py`: checa `purpose_gate.is_enabled("mutator")` antes de montar
     prompt/ler `vuln_knowledge`/despachar thread (eliminou 133 avisos desperdiçados por
     rodada no DVWA).
   - `dast/agents/ssrf_agent.py`: gating do mutator restrito a respostas bloqueadas por WAF,
     short-circuit ao confirmar `bypass_validation=True` e espera OOB consolidada (um único
     `asyncio.sleep(1.5)` por parâmetro em vez de um sleep por payload).
   - `dast/agents/sqli_agent.py`: quando `direction[0] == "status"` (ex.: `200` vs `404`),
     a estabilidade é validada pelo status nas 3 passadas (primária, invertida e independente
     `2=2`/`2=3`), evitando descarte por banners transitórios de sessão no corpo HTML.
   - Verificação: **3.339 testes unitários** passando (`19.29s`), `ruff check .` limpo.

### Backlog detalhado — O que falta ser feito (guia executável)

Para continuar sem risco de regressão (sempre validar com `pytest` + `ruff` + gate ao vivo
`DVWA 6/6, Juice Shop 3/3, VAmPI 1/1, 0 FP`):

1. **Frente A — Validação ao vivo de IDOR multi-conta + descoberta passiva JS:**
   - `dast/proxy/api/browser_routes.py`: adicionar `POST /api/named-sessions` recebendo
     `{name, role, cookies, auth_headers}` para registrar `NamedSession` via HTTP sem browser.
   - `tests/live/vuln_bench.py`: suportar bloco opcional `secondary_auth` (autentica conta B e
     registra em `POST /api/named-sessions`) e `passive_assets` + `expect_discovered_routes`
     (requisita bundle JS pelo proxy e confere rotas em `/api/ai/suggestions`).
   - Criar `tests/live/ground_truth/juiceshop_pillars.yaml` (mantendo `juiceshop.yaml`
     original intocado como gate `3/3`) testando IDOR multi-conta em `/rest/basket/1` e
     extração passiva de rotas de `/main.js`.
2. **Frente B (continuação) — Reduzir tempo do DVWA (`771s → < 300s`):**
   - Medição nos logs de `frente_b_dvwa` mostrou que o teto de ~150s por endpoint no DVWA
     sob `qemu-binfmt` vem principalmente de ~400 requests/endpoint enviados por múltiplos
     agentes em paralelo sobre parâmetros secundários (`user-agent`, `security` cookie) —
     incluindo `cmdi_agent`, `nosql_agent` e `xss_agent` (OOB/blind) — além de dezenas de
     `302 Found` causados por fuzzing de cookies de controle.
   - Próximo passo recomendado: (a) isolar/limitar fuzzing de cookies que devolvem `302`
     repetidos (sessão/controle) via detecção dinâmica no `probe_common` ou `check_target_adapter`;
     (b) revisar budget/concorrência por agente secundário quando o endpoint já teve finding
     determinístico ou quando o parâmetro não mostra sinal no canary.
3. **Frente C — Novos oráculos determinísticos (`bypass_validation=True`):**
   - **Mass Assignment (`dast/agents/business_logic_agent.py`):** adicionar
     `_deterministic_mass_assignment_proof()` antes de `_llm_evaluate` para métodos mutadores
     (`POST`/`PUT`/`PATCH`) com resposta JSON 2xx onde um campo privilegiado/workflow mudou de
     valor real (`baseline_val != probe_val`, ex.: `role: "user" -> "admin"`,
     `is_admin: false -> true`) sem chaves de erro de validação; manter fallback para
     `_llm_evaluate` nos casos ambíguos.
   - **SSTI (`dast/agents/ssti_agent.py`):** exigir confirmação com uma segunda expressão
     aritmética independente no mesmo delimitador (ex.: `8887*8893 -> 79032091` +
     `9109*9127 -> 83137843`) e verificar que o resultado/erro de engine não existia no
     baseline antes de confirmar.
   - **JWT (`dast/agents/jwt_agent.py`):** após o precheck `unauth`, enviar 1 controle
     negativo com assinatura corrompida; se aceito, reportar precisamente
     `JWT Signature Not Verified` (`CWE-347`, `bypass_validation=True`) em vez de atribuir ao
     primeiro `weak_secret`/`alg:none`.
4. **Avaliação com LLM real (com credenciais configuradas):**
   - Medir o Closed-Question Judge (`red_team.py`) e o loop completo planner + validator com
     LLM real sobre o mesmo conjunto de benchmarks ao vivo e comparar recall/precisão/custo vs
     modo `--deterministic`.
5. **Limpeza de histórico antes de PR:**
   - Opcionalmente reorganizar o commit histórico `d2e2139` ("updates") antes de abrir PR para
     `develop`. Os novos commits pós-`d2e2139` (`66d5e61`, `24a3519`, `e74dfa9`, `2c666cd`,
     `2ae698d`) já estão separados de forma atômica.

