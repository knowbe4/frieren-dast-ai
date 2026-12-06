# Handoff Técnico — Ciclo Determinismo & Precisão (para GLM / Claude)

**Data:** 2026-12-06  
**Branch:** `feat/ai-aggression-deterministic` (base `develop @ ab214eb`, working tree limpo)  
**HEAD atual:** `f02af73` (6 commits atômicos acima de `d2e2139`, ainda sem push)  
**Objetivo do trabalho:** tornar o Frieren DAST-AI o mais **determinístico** possível para alimentar a inteligência da IA com evidência objetiva e minimizar tanto falsos positivos (FP) quanto falsos negativos (FN), com **zero regressão** validado em testes unitários + benchmarks ao vivo.

---

## 1. Ambiente de Execução & Comandos Canônicos (VM Linux `glm-sandbox`)

- O workspace `/Users/zer0/Documents/projetos/frieren-dast-ai` (macOS) é montado dentro da VM Tart Linux `glm-sandbox` em `/mnt/shared/frieren-dast-ai`.
- **Atenção:** `.venv` no workspace é **Linux aarch64** — nunca recriar nem rodar `.venv/bin/pytest` diretamente no macOS. Sempre executar na VM (ou via `tart exec glm-sandbox bash -lc "..."`).
- Alvos Docker já em execução na VM:
  - `http://127.0.0.1:3000` — OWASP Juice Shop
  - `http://127.0.0.1:8081` — DVWA (Apache/PHP rodando sob `qemu-binfmt x86_64`)
  - `http://127.0.0.1:5001` — VAmPI
- Script pronto de benchmark ao vivo na VM (configura `HOME` limpo, `PLAYWRIGHT_BROWSERS_PATH`, `LD_LIBRARY_PATH` do sysroot Playwright, `AWS_EC2_METADATA_DISABLED=true`, `DAST_DISABLE_DOTENV=1`, proxy `:18080`, dashboard `:18088` e teardown limpo):
  ```bash
  /tmp/opencode/lab/run_bench.sh dvwa <label> --deterministic --json-out /tmp/opencode/lab/runs/<label>/report.json
  /tmp/opencode/lab/run_bench.sh juiceshop <label> --deterministic --json-out /tmp/opencode/lab/runs/<label>/report.json
  /tmp/opencode/lab/run_bench.sh vampi <label> --deterministic --json-out /tmp/opencode/lab/runs/<label>/report.json
  ```
- Gate obrigatório de testes unitários e linter:
  ```bash
  cd /mnt/shared/frieren-dast-ai
  .venv/bin/pytest tests/unit --ignore=tests/unit/test_spa_explorer.py -q
  .venv/bin/ruff check .
  ```

---

## 2. O que JÁ FOI FEITO e VERIFICADO

### 2.1 Commits atômicos entregues (pós-`d2e2139`)

| Commit | Resumo | Principais arquivos |
|---|---|---|
| `66d5e61` | Classificação dos 38 `purpose="..."` em `purpose_gate.py` (+ teste AST de deriva); **Pilar 1 — Closed-Question Judge** (`judge_answers` com 6 booleanos + `_decide_from_judge()` fail-closed em Python); **Pilar 2 — Guard Anti-Self-Targeting** (`register_local_reserved_ports`, `is_self_targeting_url`, hook `httpx` para redirects 3xx); hardening de FP em CSRF Check 4 (`POST`-only, strip `Authorization`, downgrade `Content-Type`, propagação real de `SameSite`), NoSQL (erros determinísticos vs soft + `_affected_count` restrito a operadores), passive `unauthenticated_endpoint.yaml` (`confirmed: false` até validação AI) e `red_team.validate(..., llm_enabled=...)`. | `dast/ai/{purpose_gate,schemas,red_team}.py`, `dast/agents/{csrf,nosql}_agent.py`, `dast/plugins/passive_scanner.py`, `dast/passive_rules/auth/unauthenticated_endpoint.yaml`, `dast/proxy/{check_target_adapter,runner,session_store}.py`, `dast/scanners/active_checks.py`, `tests/unit/test_{ai_feature_toggles,red_team_validate,csrf_agent,nosql_agent,passive_rule_engine_coverage,passive_scanner,self_targeting_guard}.py` |
| `24a3519` | **Pilar 3 — Descoberta Passiva de Rotas JS + Source Maps (`.js.map`):** plugin `JsRouteExtractorPlugin` auto-carregado (`fetch`/`axios`/API literals, cap 30/bundle, `sourceMappingURL`, confirmação determinística `CWE-540` em `.js.map` exposto; `SessionStore._NOISE_EXTENSIONS` estreitado para `.css.map`). **Pilar 4 — Oráculo Determinístico Multi-Conta de IDOR/BOLA:** controle `unauth` (`401/403` vs rejeição de endpoint público), credenciais distintas, `_extract_resource_ids` (exclui `/api/me`), `_deterministic_idor_proof` em JSON (`bypass_validation=True`) + fallback LLM. | `dast/plugins/js_route_extractor.py`, `dast/agents/cross_session_idor_agent.py`, `tests/unit/test_{js_route_extractor,cross_session_idor_agent}.py` |
| `e74dfa9` | Correção dos 3 FNs + 1 FP medidos ao vivo no DVWA: short-circuit imediato em `FileReadAgent` e `XssAgent` após `bypass_validation=True`; prefixo de `clean_value` em pares booleanos SQLi com aspas (`WHERE id = '$id'`); reprodução em ordem invertida (`false` logo após `false`, depois `true`) + condição independente (`_derive_alt_boolean_pair`, `2=2`/`2=3`) no `SqliAgent`; canaries de `baseline_error_types` e open-redirect HTTP 200 estrito no `Coordinator`. | `dast/agents/{file_read,xss,sqli}_agent.py`, `dast/ai/coordinator.py`, `tests/unit/test_{file_read_agent,xss_agent,sqli_agent,canary_coverage,coordinator_run}.py` |
| `2c666cd` | Harness `tests/live/vuln_bench.py` com `--deterministic`, `--json-out`, contagem `REV` (`held_for_review`), FP por endpoint e registro dos resultados ao vivo em `docs/PLAN_AI_AGGRESSION.md`. | `tests/live/vuln_bench.py`, `docs/PLAN_AI_AGGRESSION.md` |
| `2ae698d` | Short-circuit imediato em `mutator.next_payload()` quando `purpose="mutator"` está desabilitado (eliminou 133 warnings/run no DVWA); `SsrfAgent` com mutator restrito a bloqueio real de WAF, short-circuit em `bypass_validation=True` e espera OOB consolidada (1 `sleep(1.5)` por parâmetro); ajuste em `SqliAgent` para não descartar oráculo booleano de status HTTP (`200` vs `404`) por variação transitória de tamanho/banner no corpo HTML. | `dast/ai/mutator.py`, `dast/agents/{ssrf,sqli}_agent.py`, `tests/unit/test_{mutator,ssrf_agent,sqli_agent}.py` |
| `f02af73` | Atualização completa de `docs/CHANGELOG.md`, `docs/PLAN_AI_AGGRESSION.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, `README.md` e `tests/live/README.md`. | `docs/*.md`, `README.md`, `tests/live/README.md` |

### 2.2 Resultados medidos e verificados na VM

- **Unitários (no commit `2ae698d` / HEAD):** `3.339 passed, 0 failed` (`19.29s`)
- **Linter (`ruff check .`):** `All checks passed!`
- **Benchmarks ao vivo em modo `--deterministic` (commit `2c666cd`, antes de `2ae698d`):**

| Alvo | Label | TP | FN | FP | REV | Recall | Precision | Duração |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **DVWA** | `final_dvwa` | **6** | **0** | **0** | 0 | **100%** | **100%** | 771s |
| **OWASP Juice Shop** | `final_juiceshop` | **3** | **0** | **0** | 0 | **100%** | **100%** | 258s |
| **VAmPI** | `final_vampi` | **1** | **0** | **0** | 0 | **100%** | **100%** | 69s |
| **Total** | — | **10** | **0** | **0** | **0** | **100%** | **100%** | — |

---

## 3. O que foi BLOQUEADO ou ficou PENDENTE de revalidação

### 3.1 Bloqueios encontrados nesta sessão
1. **Filtros automáticos de conteúdo do modelo anterior ao inspecionar logs HTTP crus:**
   - Ao ler saídas brutas de `proxy.stdout` contendo dezenas de URLs de probes de segurança lado a lado, o filtro de segurança do provedor disparou repetidamente, interrompendo o diagnóstico ao vivo e impedindo concluir as implementações das Frentes A, B-cont. e C na mesma sessão.
   - **Orientação para GLM/Claude:** no ambiente local/VM, prefira agregar contagens/métricas em JSON via scripts curtos (em vez de imprimir payloads brutos de log) quando estiver usando modelos com filtro restritivo, ou rode os diagnósticos diretamente na VM.
2. **Revalidação ao vivo pendente pós-`2ae698d` (PASSO 0 obrigatório):**
   - No run `frente_b_dvwa` (antes da correção de estabilidade de status-code incluída em `2ae698d`), o DVWA deu `TP=5, FN=1, FP=0` porque o endpoint `sqli_blind` teve status `200` vs `404` nas 3 passadas (`1=1/1=2`, invertida `1=2/1=1` e independente `2=2/2=3`), mas um banner transitório de sessão (`+81 bytes`) caiu na passada `2=2/2=3` e fez `_boolean_content_diffs` descartar o oráculo.
   - O commit `2ae698d` corrigiu isso (`is_status_oracle = direction[0] == "status"` + teste unitário `test_boolean_blind_status_oracle_tolerates_transient_body_banner`), mas **o benchmark ao vivo do DVWA ainda precisa ser re-executado sobre o HEAD atual** para confirmar novamente `TP=6, FN=0, FP=0`.
3. **Por que o DVWA ainda durou ~771s mesmo após `2ae698d`:**
   - Eliminar os 133 warnings de `mutator` e consolidar o `sleep(1.5)` do `SsrfAgent` zerou o desperdício de SSRF/mutator, porém **cada um dos 5 endpoints do DVWA ainda atingiu o teto de ~150s do `Coordinator`**.
   - Causa real observada nos logs de `frente_b_dvwa`: cada endpoint ainda dispara **~350–400 requests HTTP** (em ~0,35s/req sob `qemu-binfmt`) vindos de múltiplos agentes rodando em paralelo sobre parâmetros secundários (`user-agent` header e `security` cookie — especialmente `cmdi_agent`, `nosql_agent` e `xss_agent` blind/OOB), agravados por dezenas de `302 Found` quando cookies de controle (`security`) são fuzzados.
4. **Push remoto não executado:**
   - Todos os 6 commits novos (`66d5e61..f02af73`) estão apenas locais em `feat/ai-aggression-deterministic` aguardando decisão do usuário (e possível squash/reorganização do commit antigo `d2e2139` antes de abrir PR).

---

## 4. O que FALTA FAZER (Backlog Priorizado e Especificado)

Seguir estritamente a regra: **uma frente por vez → testes unitários + `ruff` → benchmark ao vivo na VM (zero regressão `10/10, 0 FP`) → commit atômico**.

### Passo 0 — Confirmar o HEAD atual (`f02af73`) ao vivo no DVWA
```bash
/tmp/opencode/lab/run_bench.sh dvwa verify_head_dvwa --deterministic --json-out /tmp/opencode/lab/runs/verify_head_dvwa/report.json
```
- **Critério de aceite:** `TP=6, FN=0, FP=0, REV=0` (`recall=100%, precision=100%`).

---

### Passo 1 — Frente C: Novos Oráculos Determinísticos (`bypass_validation=True`)

#### C.1 — Mass Assignment Determinístico (`dast/agents/business_logic_agent.py`)
- **Situação atual:** `BusinessLogicAgent` gera probes determinísticos (`_deterministic_probes`, `_response_informed_probes`), mas no Step 4 avalia 100% via `_llm_evaluate` (`purpose="bola_verdict"`, `bypass_validation=False`). Com `llm_validator=False`, retorna 0 findings mesmo diante de mutação JSON provada.
- **Implementação:**
  - Criar `_deterministic_mass_assignment_proof(probe, target, baseline_status, baseline_text, probe_status, probe_text) -> Optional[Tuple[str, str, str]]` rodando antes de `_llm_evaluate`:
    1. Só aplicar em métodos mutadores (`POST`, `PUT`, `PATCH`) e `test_type in ("mass_assignment", "privilege_escalation", "workflow_bypass")`.
    2. Exigir `200 <= baseline_status < 300` e `200 <= probe_status < 300`, ambos JSON válidos, e resposta do probe sem chaves de erro de validação (`error`, `errors`, `validation_errors`).
    3. Localizar `param_name` no JSON de resposta (top-level ou wrappers `data`, `user`, `account`, `profile`, `result`):
       - Valor no probe igual ao `probe_value` injetado (normalizando `bool`/`int`/`str`).
       - No baseline, o campo estava ausente (e `param_name` casa `_PRIVILEGE_FIELD_RE`) **ou** tinha valor diferente (`old_val != new_val`, ex.: `false -> true`, `"user" -> "admin"`, `"pending" -> "approved"`).
    4. Anti-eco: rejeitar se o endpoint apenas ecoa o body de entrada sem estrutura de entidade/recurso ou se o valor no baseline já era igual.
    5. Quando provado → retornar `AgentFinding(..., confirmed=True, bypass_validation=True)` com evidência `old -> new`. Caso ambíguo → manter fallback para `_llm_evaluate`.
- **Testes:** adicionar testes em `tests/unit/test_business_logic_agent.py` (confirmado sem LLM, rejeitado em 4xx/422, rejeitado quando valor não mudou, rejeitado em GET, fallback para LLM quando ambíguo).

#### C.2 — SSTI com Dupla Expressão Independente e Baseline Guard (`dast/agents/ssti_agent.py`)
- **Situação atual:** `_probe()` confirma `bypass_validation=True` ao ver `expected` (`79032091`) no corpo, sem validar que `expected` já não estava no baseline e sem confirmar uma segunda expressão aritmética independente. `_ENGINE_ERROR_RE` também pode disparar em páginas que já exibiam erro de template no baseline.
- **Implementação:**
  - Capturar baseline por parâmetro (lazy, uma vez por param, reutilizando o mecanismo já usado na fase de introspecção).
  - Se `expected` já existir no baseline, não confirmar.
  - Quando a 1ª expressão aritmética bater (ex.: `8887*8893 -> 79032091`), derivar uma 2ª expressão independente no mesmo delimitador (ex.: `9109*9127 -> 83137843` ou concatenação `dastchk2`), enviar e exigir que o 2º resultado apareça sem ecoar o payload bruto antes de retornar `bypass_validation=True`.
  - Para `_ENGINE_ERROR_RE`, só emitir `Template Engine Error Disclosure` se o erro não estava presente no baseline.
- **Testes:** atualizar/adicionar casos em `tests/unit/test_ssti_agent.py`.

#### C.3 — Controle Negativo de Assinatura Corrompida no JWT (`dast/agents/jwt_agent.py`)
- **Situação atual:** após checar `unauth`, testa variantes forjadas (`alg:none`, segredos fracos, `RS256->HS256`, `kid`). Se o servidor simplesmente ignorar assinaturas em qualquer JWT, o primeiro `weak_secret` ou `alg:none` é creditado falsamente.
- **Implementação:**
  - Após o precheck `unauth`, enviar **1 controle negativo** mantendo header e payload originais mas corrompendo os últimos caracteres da assinatura.
  - Se `_accepted(corrupt_resp, baseline_status, baseline_len)` for `True`: emitir imediatamente finding determinístico **`JWT Signature Not Verified`** (`CWE-347`, `severity="critical"`, `bypass_validation=True`) e encerrar os testes para aquele token.
  - Se o controle negativo for rejeitado e uma forja subsequente for aceita, a atribuição específica (`alg:none`, segredo fraco, `RS256->HS256`, `kid`) passa a ser 100% diferencial.
- **Testes:** adicionar casos em `tests/unit/test_jwt_agent.py`.

---

### Passo 2 — Frente A: Benchmarks Ao Vivo para IDOR Multi-Conta + Descoberta Passiva JS

1. **`dast/proxy/api/browser_routes.py`:**
   - Adicionar `POST /api/named-sessions` recebendo `{name, role, cookies, auth_headers}` e persistindo em `store.named_sessions[name] = NamedSession(...)` (e `DELETE /api/named-sessions/{name}` para limpeza).
   - Teste unitário validando registro via API e propagação até `CheckTarget.named_sessions` em `check_target_adapter.py`.
2. **`tests/live/vuln_bench.py`:**
   - Suportar bloco opcional `secondary_auth` na spec YAML: autentica conta B (reutilizando `_authenticate_juiceshop` / `_authenticate_dvwa` ou login genérico) e registra via `POST /api/named-sessions`.
   - Suportar `passive_assets` + `expect_discovered_routes` opcionais: baixa asset JS (ex.: `/main.js`) através do proxy e verifica em `GET /api/ai/suggestions` que as rotas esperadas foram extraídas passivamente pelo `JsRouteExtractorPlugin`.
   - Reportar descoberta passiva separadamente no output e no `report.json`, preservando intacta a pontuação `TP/FN/FP/REV` de findings ativos.
3. **Nova spec `tests/live/ground_truth/juiceshop_pillars.yaml`** (manter `juiceshop.yaml` original intocado como gate `3/3`):
   - Conta A (`admin@juice-sh.op`) vs Conta B (`jim@juice-sh.op` ou usuário criado via `/api/Users`) acessando `GET /rest/basket/1` → `expect: [idor]`.
   - `passive_assets: ["/main.js"]` + `expect_discovered_routes` verificando rotas `/rest/` / `/api/`.
4. **Validação ao vivo na VM:** rodar `juiceshop_pillars.yaml` em modo `--deterministic` + regressão completa nos 3 alvos padrão (`dvwa`, `juiceshop`, `vampi`).

---

### Passo 3 — Frente B (continuação): Reduzir DVWA de ~771s para `< 300s` sem regressão

- **Diagnóstico já medido:** cada endpoint do DVWA envia ~350–400 requests sobre parâmetros secundários (`user-agent`, cookie `security`), atingindo o teto de 150s do `Coordinator`. Além disso, fuzzar o cookie `security` dispara dezenas de `302 Found` e escreve flash messages na sessão compartilhada.
- **Linhas de ataque recomendadas (analisar e planejar antes de editar):**
  1. **Detecção dinâmica de cookie de sessão/controle:** se o primeiro probe num parâmetro `location == "cookie"` devolve `302` para login/index ou `Set-Cookie` rotacionando sessão, marcar esse cookie como não-fuzzável no escopo do scan atual (evita dezenas de `302` e evita poluir a sessão dos outros agentes concorrentes, sem hardcodar nomes específicos de benchmark).
  2. **Auditoria de agentes lentos por endpoint:** medir no log JSONL (por contagem agregada, sem imprimir payloads) quantas requests cada agente (`cmdi_agent`, `nosql_agent`, `xss_agent`, `file_read_agent`, `sqli_agent`, `ssti_agent`) envia por endpoint no DVWA, especialmente em parâmetros secundários (`header`/`cookie`) sem sinal no canary.
  3. **Critério rigoroso de aceite:** DVWA `< 300s` mantendo **`TP=6, FN=0, FP=0, REV=0`**, Juice Shop **`3/3, 0 FP`**, VAmPI **`1/1, 0 FP`**.

---

### Passo 4 — Avaliação com LLM Real & Preparação de PR

1. Quando houver credenciais de LLM configuradas fora da VM isolada, rodar os mesmos benchmarks **sem `--deterministic`** para medir o ganho do **Closed-Question Judge** (`red_team.py`) e do planner+validator em recall/precisão/latência/custo.
2. Antes de abrir PR para `develop`:
   - Revisar se vale fazer rebase interativo no commit antigo `d2e2139` ("updates") para separá-lo em commits temáticos (os 6 commits posteriores `66d5e61..f02af73` já estão limpos e atômicos).
   - Atualizar `docs/CHANGELOG.md`, `docs/ROADMAP.md` e `docs/PLAN_AI_AGGRESSION.md` a cada frente concluída.
