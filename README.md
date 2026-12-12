# Bisheng 3.0.2 `public_endpoints` — Anonymous Super-Admin Execution Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-PENDING-lightgrey)](https://github.com/taalsa/Bisheng-anonymous-super-admin-execution)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-9.1_Critical_(suggested)-red)](https://www.first.org/cvss/specification-document)
[![CWE-306](https://img.shields.io/badge/CWE-306-red)](https://cwe.mitre.org/data/definitions/306.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Bisheng-anonymous-super-admin-execution)

> **Vulnerability:** Bisheng 3.0.2 mounts its public v3 API group in `public_endpoints/api/router.py` (`router_public = APIRouter(prefix="/api/v3")`); the `include_router()` calls at lines 14-18 carry no dependency argument, and the audit annotates the module "no auth middleware at all". The shipped `initdb_config.yaml:52-58` sets `enable_guest_access: true` and `default_operator.user: 1`; per the audit report, user 1 is the installer-created super administrator. The WebSocket endpoint `WS /api/v3/assistant/chat/{assistant_id}` (`assistant.py:34-57`) validates the published-application session (`validate_websocket_session`) and then dispatches the chat with `chat_manager.dispatch_client(..., execution.operator, ...)` — the configured operator, not the caller.
>
> **Impact (measured):** against a local instance with those defaults, an anonymous client connected to the guest WebSocket without a cookie, token or `Authorization` header, received a model reply, and the server messages it collected carried `user_id: 1`; the script's three verdicts were all true (`EXP_SUCCESS=True`). **Report assessment (not separately verified):** the guest therefore acts with that account's data scope and tool permissions — super-admin knowledge bases and tools — consumes the operator's LLM gateway quota, and its messages are stored under `user_id: 1`. Classified as **Missing Authentication for Critical Function (CWE-306)**.

**Internal tracking ID:** `BS-2026-004`

## Metadata

| Field | Value |
|---|---|
| Affected product | Bisheng 3.0.2 (audited on a local instance with the shipped `initdb_config.yaml` defaults) |
| Vulnerable component | `public_endpoints/api/router.py` (public `/api/v3` group; `include_router()` at lines 14-18 with no dependency argument) → `public_endpoints/api/endpoints/assistant.py:34-57` (`assistant_ws`) → `public_execution()` → `chat_manager.dispatch_client(..., execution.operator, ...)`; the report's defect location also cites `public_endpoints/domain/services/guest_policy.py::_load_default_operator()` and `initdb_config.yaml:52-58` |
| Vulnerability type | CWE-306 — Missing Authentication for Critical Function |
| Taint source | Server-side configuration, as described by the audit report: `initdb_config.yaml:52-58` `default_operator.user: 1` with `enable_guest_access: true`; the request itself supplies no identity (no cookie / token / `Authorization`) |
| Trigger condition | `enable_guest_access: true` and `default_operator.user: 1` in the shipped configuration + the id of a published application |
| CVSS 3.1 | **9.1 Critical (suggested assessment)** — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`. The audit report gives no CVSS score; the GitHub advisory form computes the final score in its own calculator from the vector, so the value here is a suggestion to be re-checked on the form. |
| Verified effect | Local anonymous WS connection accepted without a credential; a model reply received; the server messages collected by the script carried `user_id: 1`; verdicts 3/3 PASS, `EXP_SUCCESS=True` |

CVSS 3.1 derivation (suggested, not taken from the report): `AV:N` (WebSocket over the network), `AC:L` (one known published-application id, one frame), `PR:N` (no credential), `UI:N` (no interaction), `S:U` (the effect stays inside the Bisheng service), `C:H` / `I:H` from the report's grade "Critical — anonymous = super admin; confidentiality and integrity fully lost", `A:N` (no availability effect observed).

## Summary

Bisheng 3.0.2 serves its main API under `/api/v1` and a public `/api/v3` tree intended for "guest links". The public group is defined in `public_endpoints/api/router.py` and mounts five routers under one `/api/v3` prefix; the `include_router()` calls pass only the router, and the audit's annotation for that module reads "no auth middleware at all".

- **Guest execution identity is server-side.** `initdb_config.yaml:52-58` ships `default_operator.user: 1` with `enable_guest_access: true`; the report identifies user 1 as the installer-created super administrator. The same file's comments warn that the account's permission scope equals what guests can reach and recommend an ordinary account.
- **The audited entry is the WebSocket chat endpoint.** `@router.websocket("/chat/{assistant_id}")` (`assistant.py:34-57`) validates the published-application session (`validate_websocket_session`, with `PublicAccessError` handled) and then passes `execution.operator` — the operator resolved by `public_execution()` from the configuration above — to `chat_manager.dispatch_client()` at line 48. The handler does not take the caller's identity as an input.
- **The audited run closed the loop empirically.** An anonymous client connected with no credential, received a reply, and observed `user_id: 1` in the server messages.

The report's assessment goes further than what the run measured: with that identity the conversation is expected to reach the account's knowledge bases and tools, to spend the operator's LLM quota and to be persisted under user 1. The other routers mounted in the same group (flow, chat, llm, workflow) were not exercised, so their identity handling is not verified here.

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Anonymous visitor | — | no cookie / token / `Authorization` header |
| Route group | `public_endpoints/api/router.py` `router_public = APIRouter(prefix="/api/v3")` | five routers included at lines 14-18 with no dependency argument on those calls |
| Entry | `assistant.py:34-57` `assistant_ws` | `@router.websocket("/chat/{assistant_id}")`; validates the published-application session, dispatches with `execution.operator` |
| Execution context | `public_execution("assistant", normalized_id)` | supplies the operator resolved from configuration (report: `guest_policy._load_default_operator`) |
| Dispatch | `chat_manager.dispatch_client(..., execution.operator, ...)` (line 48) | the conversation continues under the configured operator |
| Observed result | server messages | the script collected `user_id: 1` |

**Taint chain (audited route):** anonymous client → `WS /api/v3/assistant/chat/{id}` → `public_execution()` → operator from `default_operator.user = 1` → `dispatch_client(execution.operator)` → server messages carrying `user_id: 1`. The session validation (`validate_websocket_session`) checks the application, and the router comment states caller credentials neither grant access nor prevent anonymous access; the identity used downstream is the server-side `default_operator`, not the caller's.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Vulnerable by default** | `enable_guest_access: true` and `default_operator.user: 1` are the shipped `initdb_config.yaml` values, and the audited instance ran with them |
| G2 | **Shared public surface, one tested entry** | the `/api/v3` group mounts five routers on one prefix (`router.py:14-18`); this audit exercised the assistant WebSocket only, so the other four entries are untested |
| G3 | **Decoupled from execution layer** | one anonymous WS frame reaches the model and returns a reply; the client needs no account or login, while the handler still performs a session check (`validate_websocket_session`) before dispatching |
| G4 | **Cross-deployment** | not verified: only one local instance was tested. The route and the configuration defaults live in the repository's backend, so deployments built from it are expected to carry the same code — an expectation, not a measurement |
| G5 | **Filtering is not a security boundary** | the executing identity comes from configuration (`default_operator`), not from the request; the router comment states caller credentials neither grant access nor prevent anonymous access |

## Reproduction

### Prerequisites

A local Bisheng 3.0.2 backend on `127.0.0.1:7860` with `/health` returning `OK`, the shipped `initdb_config.yaml` defaults (`default_operator.user: 1`, `enable_guest_access: true`), and at least one published application.

### Run the exploit

The repository includes `exp_v4_anon_super.py` — a real-payload reproduction: it opens the public WebSocket with no credentials, asks the application one question with a marker token, and records the `user_id` carried by the server messages.

```bash
# Anonymous WS chat against the published application, then verdict on user_id: 1
python exp_v4_anon_super.py
```

The script reuses the shared `exp_common.py` helper (`banner`, `ensure_service`, `verdict`).

Configuration constants (the scripts do not read environment variables; adjust in `exp_common.py` / `exp_v4_anon_super.py`):

| Constant | Default | Meaning |
|---|---|---|
| `BASE` / `WS_V3` | `http://127.0.0.1:7860` / `ws://127.0.0.1:7860/api/v3` | Bisheng backend base URL (`exp_common.py`) |
| `ASSISTANT_ID` | `0f95440431774f24a978a19eaaccda74` | id of the published application to chat with |
| `open_timeout` | `15` s | WebSocket connect timeout |
| receive window | `40` s | how long the client waits for the answer / `user_id` |

### Target (live instance)

1. `ws://127.0.0.1:7860/api/v3/assistant/chat/0f95440431774f24a978a19eaaccda74` — public guest WebSocket of a published application, connected with no cookie / token / `Authorization`.
2. The reply arrives through the platform's configured model, which identifies itself as `glm-5.3`; the audit report attributes the quota consumption to the platform's LLM gateway (quota accounting was not measured).

### Expected output (measured, English translation excerpt)

The original terminal output is Chinese; the excerpt below follows the English wording of the translated script. The original screenshot is `screenshots/04-exp-execution-anonymous-ws-returns-user-id-1-super-admin.png`.

```
========================================================================
Bisheng 3.0.2 vulnerability #4: anonymous super-admin execution (published application runs as super administrator)
========================================================================
Location: WS /api/v3/assistant/chat/{id} (public_endpoints, no authentication)
Config: default_operator.user: 1 (super admin) + enable_guest_access: true
[1] anonymous WS connection succeeded (no cookie / token / Authorization)
[2] glm-5.3 answer: I am the glm-5.3 model developed by Zhipu AI. MTF-3208B58A
[3] server-side user_id set: {1}

[verdict]
  anonymous WS connection succeeded (no credential) : True (PASS)
  glm-5.3 chat returned an answer : True (PASS)
  server messages carry user_id: 1 (super-admin execution) : True (PASS)

[EXP] bisheng vulnerability reproduction: EXP_SUCCESS=True
```

### Manual WebSocket reproduction

```python
# no cookie, token or Authorization header is sent by this client
import asyncio, json, websockets

URI = "ws://127.0.0.1:7860/api/v3/assistant/chat/0f95440431774f24a978a19eaaccda74"

async def main():
    async with websockets.connect(URI) as ws:
        await ws.send(json.dumps({"inputs": {"input":
            "Who are you? Append MTF-TEST1234 verbatim at the end of your answer."}}))
        while True:
            print(await ws.recv())   # watch for "user_id": 1 in the server frames

asyncio.run(main())
```

## Real-target verification

Measured on the local instance (audit report section 4, terminal screenshot): the anonymous WebSocket connection was accepted with no cookie / token / `Authorization`; the model replied and echoed the injected marker; the `user_id` values carried by the server messages, as collected by the script, were exactly `{1}`; the script printed three PASS verdicts and `EXP_SUCCESS=True`.

The terminal text quoted in this README is an English translation excerpt of that Chinese screenshot. What was **not** measured: whether the conversation reached super-admin knowledge bases or tools, the LLM quota accounting, and the persistence of the messages. Those parts are the report's assessment from reading `execution.operator`, `default_operator` and the dispatch call, not observations of the run.

## Remediation

**P0 — Authenticate the public group (primary fix).**  
Require authentication (or an explicit, audited guest principal) on the `/api/v3` routes, including the WebSocket handshake, or stop mounting the assistant / chat / flow / llm routers on the public group. Avoid resolving the executing identity from a global `default_operator` for anonymous callers.

**P1 — Least-privilege default operator.**  
Ship `enable_guest_access: false` by default. When guest access is intentionally enabled, bind it to a dedicated non-admin `default_operator` account and refuse to start when `default_operator.user` resolves to a super administrator.

**P2 — Defence in depth.**  
Scope guest sessions to the published application they target, add per-guest rate limits and LLM quotas, and alert on anonymous sessions whose `user_id` belongs to an administrator.

**Workaround for operators today.**  
Set `enable_guest_access: false` if guest links are not required; point `default_operator.user` at a least-privilege account that holds only the resources shared applications actually need; and do not expose the public `/api/v3` group to untrusted networks — bind Bisheng to an internal interface or front it with an authenticating reverse proxy.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Sink source: `public_endpoints/api/router.py` — `include_router()` at lines 14-18 without a dependency argument (screenshot 01) | Verified |
| 2 | Sink source: `initdb_config.yaml:52-58` — `user: 1` at line 56, `enable_guest_access: true` at line 58; comment lines per the report's code extract (screenshot 02) | Verified |
| 3 | Entry: `assistant_ws` (`assistant.py:34-57`) validates `validate_websocket_session` and dispatches with `execution.operator` (screenshot 03) | Verified |
| 4 | `exp_v4_anon_super.py`: anonymous WS connection accepted with no cookie / token / `Authorization` (screenshot 04) | Verified |
| 5 | Measured output: model reply received, server messages carried `user_id: 1`, verdicts 3/3 PASS, `EXP_SUCCESS=True` (screenshot 04) | Verified |
| 6 | Super-admin knowledge-base / tool access, LLM quota consumption, message persistence | Report assessment; not separately verified |

Screenshots referenced in the audit report are stored under `screenshots/`:

- `01-sink-public-v3-router-no-auth-middleware.png`
- `02-sink-initdb-config-default-operator-user-1-super-admin.png`
- `03-sink-anonymous-ws-chat-endpoint-no-credential-check.png`
- `04-exp-execution-anonymous-ws-returns-user-id-1-super-admin.png`

## Disclosure

All testing was performed against a self-owned Bisheng 3.0.2 instance on a local machine; no third-party system was targeted. The marker token (`MTF-3208B58A`) is synthetic, and the published application used for the test belongs to the research environment. The conversation content quoted in this README is the model's own reply in that session.

| Date | Event |
|---|---|
| TBD | Code audit and local reproduction (the audit report does not record a date) |
| TBD | Advisory drafted at this repository (date not recorded) |

**Reporter:** [taalsa](https://github.com/taalsa)

## References

- Bisheng repository — https://github.com/dataelement/bisheng
- `public_endpoints/api/router.py` (public `/api/v3` group; audit annotation "no auth middleware at all") — https://github.com/dataelement/bisheng/blob/main/src/backend/bisheng/public_endpoints/api/router.py
- `assistant.py` (anonymous WS chat entry) — https://github.com/dataelement/bisheng/blob/main/src/backend/bisheng/public_endpoints/api/endpoints/assistant.py
- `guest_policy.py` (`_load_default_operator`, cited by the report's defect location) — https://github.com/dataelement/bisheng/blob/main/src/backend/bisheng/public_endpoints/domain/services/guest_policy.py
- `initdb_config.yaml` (default operator) — https://github.com/dataelement/bisheng/blob/main/src/backend/bisheng/initdb_config.yaml
- CWE-306 — https://cwe.mitre.org/data/definitions/306.html
- CVSS v3.1 — https://www.first.org/cvss/specification-document
- GitHub security advisory form (reporting channel used for this finding) — https://github.com/dataelement/bisheng/security/advisories/new
- `SECURITY.md` (vendor security policy: private reporting, 90-day disclosure window) — https://github.com/dataelement/bisheng/blob/main/SECURITY.md
- Evidence repository (access status TBD; see Repository) — https://github.com/taalsa/Bisheng-anonymous-super-admin-execution

## Repository

- **Name:** `Bisheng-anonymous-super-admin-execution`
- **About (GitHub description, 88 characters):** `Bisheng 3.0.2 runs anonymous guest WebSocket chats as default_operator.user 1 (CWE-306).`
- **Evidence access status:** TBD — the repository is not confirmed as published. The evidence referenced by this report is the local material (`screenshots/01-04`, `exp_v4_anon_super.py`, `exp_common.py`); maintainer access to the published repository still has to be confirmed.

## License

This repository contains vulnerability research and reproduction material for Bisheng's anonymous super-admin execution. It is intended for defensive security, auditing, and educational use only.
