# Google SSO + Burp Suite Demo Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a standalone Python 3.9+ Google OIDC demo (`demo/google_sso.py`) that routes back-channel HTTPS calls through Burp Suite, verifies real Google-signed RS256 ID Tokens with `demo/mat_ma.py` + `demo/app.py:verify_id_token`, and displays decoded token + matched Google JWKS key details.

**Architecture:** Single standalone module `demo/google_sso.py` reusing `serve`/`cookie` from `demo/web.py`, `pkce_challenge`/`jwt_parts` from `demo/mat_ma.py`, and `verify_id_token` from `demo/app.py`. An injectable HTTP opener/transport allows full offline unit testing (valid Google-shaped RS256 token, tampered payload, CSRF `state` mismatch, `alg=none`, missing config, Burp TLS error) without hitting live Google servers.

**Tech Stack:** Python 3.9+ standard library (`http.server`, `urllib.request`, `ssl`, `argparse`, `json`, `secrets`, `hmac`, `unittest`), existing `demo/web.py`, `demo/mat_ma.py`, `demo/app.py`.

**Spec:** `docs/superpowers/specs/2026-12-28-google-sso-burp-demo-design.md`

## Global Constraints

- Python 3.9+ standard library only; zero external pip packages.
- Do not modify `demo/chay.py`, `demo/app.py`, `demo/idp.py`, or `demo/tan_cong.py`.
- Never hardcode `GOOGLE_CLIENT_ID` or `GOOGLE_CLIENT_SECRET` in source files.
- Listen on `http://localhost:9005` with `redirect_uri = http://localhost:9005/callback`.
- Support `--burp` (proxy `http://127.0.0.1:8080`) and `--burp-ca <pem_path>` for TLS verification through Burp Suite.

## Review Focus

- Missing `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` (neither env vars nor `demo/google_config.json`) must exit with a clear Vietnamese setup message, never a raw traceback.
- Running `--burp` without `--burp-ca` (or with wrong CA / Burp not running) causes `SSLError` or `URLError` on `POST /token` or `GET /certs`; the app must render a clear Vietnamese error page explaining whether Burp is closed or `--burp-ca` is missing.
- User clicks "Cancel" on Google consent screen (`GET /callback?error=access_denied&state=...`); the app must show a clean rejection page instead of crashing on missing `code`.
- Google ID Token payload tampered in Burp (e.g. changing `email` or `name` or setting `alg=none`) must be rejected by `verify_id_token` and shown clearly on the rejection page.
- `GET /callback` replayed with an already-used or mismatched `state` cookie must be rejected as CSRF.

---

### Task 1: Implement `demo/google_sso.py` and config example with unit tests

**Files:**
- Create: `demo/google_sso.py`
- Create: `demo/google_config.example.json`
- Test: `demo/test_google_sso.py`

**Interfaces:**
- Consumes:
  - `demo/mat_ma.py`: `pkce_challenge(verifier: str) -> str`, `jwt_parts(token: str)`
  - `demo/app.py`: `verify_id_token(token, jwks, issuer, client_id, nonce, now=None) -> dict`
  - `demo/web.py`: `serve(site, port)`, `cookie(name, value, max_age=None)`
- Produces:
  - `load_config(config_path: pathlib.Path | None = None, env: Mapping[str, str] | None = None) -> tuple[str, str]`
  - `build_http_client(proxy: str | None = None, cafile: str | None = None) -> Callable[[str, dict | None], dict]`
  - `GoogleSSOApp(client_id: str, client_secret: str, port: int = 9005, proxy: str | None = None, cafile: str | None = None, http_get_json: Callable | None = None)` with `.handle(r)`
  - CLI entrypoint `main(argv=None)` supporting `--port`, `--burp`, `--burp-ca`, `--config`, `--no-browser`

- [ ] **Step 1: Write the failing test suite in `demo/test_google_sso.py`**

Write `unittest` tests covering:
- `test_load_config_from_env_and_file_and_missing`: reads `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` from env, falls back to JSON file, raises `SystemExit` with Vietnamese message when missing.
- `test_login_redirects_to_google_with_oidc_pkce_params`: `GET /login` returns 302 to `https://accounts.google.com/o/oauth2/v2/auth` with `response_type=code`, `scope=openid email profile`, `client_id`, `redirect_uri=http://localhost:9005/callback`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, `prompt=select_account`, and sets `g_login` cookie.
- `test_callback_accepts_valid_google_rs256_token`: mocks Google `/token` and `/certs` using `rsa_generate` + `jwt_encode` (`iss="https://accounts.google.com"`, `aud=client_id`, matching `nonce`, valid `exp`, `name`, `email`), verifies `GET /callback` redirects to `/` with `g_session` cookie, and `GET /` displays user name, email, `kid`, `RS256`, and Google JWKS match.
- `test_callback_rejects_tampered_id_token_signature`: tampers payload of a real-shaped RS256 token (as done in Burp), verifies 400 rejection page contains `"chữ ký sai"`.
- `test_callback_rejects_alg_none`: sends `alg=none` token, verifies 400 rejection page contains `"alg không phải RS256"`.
- `test_callback_rejects_csrf_state_mismatch_and_replay`: wrong `state` or replayed callback returns 400 containing `"state không khớp"`.
- `test_callback_handles_google_error_param`: `GET /callback?error=access_denied&state=<valid>` returns 400 containing `"access_denied"`.
- `test_callback_handles_network_and_tls_errors`: mocked `http_get_json` raising `ssl.SSLCertVerificationError` or `urllib.error.URLError` returns 400 with Vietnamese hint about Burp / `--burp-ca`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m unittest demo/test_google_sso.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'google_sso'`)

- [ ] **Step 3: Create `demo/google_config.example.json` and implement `demo/google_sso.py`**

- Create `demo/google_config.example.json` with placeholder keys `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
- Implement `demo/google_sso.py`:
  - `load_config(config_path, env)`: checks env vars first, then `config_path` (default `demo/google_config.json`), raises `SystemExit` with clear Vietnamese instructions if either is missing or still placeholder.
  - `build_http_client(proxy, cafile)`: uses `urllib.request.ProxyHandler({"https": proxy, "http": proxy})` when `proxy` is set, and `ssl.create_default_context(cafile=cafile)` when `cafile` is set; returns `(url, form=None) -> dict`.
  - `GoogleSSOApp`: handles `/`, `/login`, `/callback`, `/logout` using `web.py` request interface (`r.route`, `r.query`, `r.cookies`, `r.redirect`, `r.page`). On successful verification via `app.verify_id_token`, stores `claims`, `header`, `matched_jwk` (`kid`, `kty`, `alg`, truncated `n`, `e`), and `raw_token` in session so `/` renders a clean, readable breakdown for non-technical viewers and professors.
  - `main(argv=None)`: parses `--port` (default 9005), `--burp`, `--burp-ca`, `--config`, `--no-browser`, starts server via `serve(app, port)`, prints clear URLs and opens browser unless `--no-browser`.

- [ ] **Step 4: Run tests and verify they pass**

Run: `python3 -m unittest demo/test_google_sso.py -v`
Expected: All tests PASS (OK).

- [ ] **Step 5: Verify existing demo & attack suite remain unbroken**

Run: `python3 demo/mat_ma.py && python3 demo/tan_cong.py`
Expected: `mat_ma.py: tất cả kiểm tra đều đạt` and all 11/11 attacks blocked cleanly.

---

### Task 2: Document Google Cloud OAuth + Burp Suite setup & 2-phase demo script in `demo/README.md`

**Files:**
- Modify: `demo/README.md`

**Interfaces:**
- Consumes: CLI flags and URLs from `demo/google_sso.py` (`python3 google_sso.py --burp --burp-ca burp.pem`, `http://localhost:9005`, `http://localhost:9005/callback`).

- [ ] **Step 1: Append section `## Demo thực tế với Google SSO + Burp Suite` to `demo/README.md`**

Include:
1. 4 short steps to create a free Google Cloud OAuth 2.0 Web Client ID with Authorized redirect URI `http://localhost:9005/callback` and save credentials via env vars or `demo/google_config.json` (explicitly noting not to commit/submit `google_config.json`).
2. Command to export Burp CA certificate (`curl -x http://127.0.0.1:8080 http://burp/cert -o burp.der && openssl x509 -inform der -in burp.der -out burp.pem`) and start `python3 google_sso.py --burp --burp-ca burp.pem`.
3. Concise 2-phase live demo script (Phase 1: inspect `GET /o/oauth2/v2/auth` + intercept `POST /token` response to show real Google `id_token` + verify RS256 via `mat_ma.py`; Phase 2: tamper payload in Burp response → rejected as `chữ ký sai`).

- [ ] **Step 2: Sanity-check CLI help and README links**

Run: `python3 demo/google_sso.py --help`
Expected: Displays `--port`, `--burp`, `--burp-ca`, `--config`, `--no-browser` matching `demo/README.md`.
