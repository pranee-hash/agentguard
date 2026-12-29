# AgentGuard Threat Model

## Scope & Trust Boundaries

- **Trusted Zone:** Host console/orchestrator (`demo/host-site/`, `packages/trust-gate/llm-orchestrator.js`), local policy config (`config.js`), user consent prompts, and in-memory BYOK Gemini API keys.
- **Untrusted Zone:** Cross-origin peer agents (`peer-trusted` on `:8002`, `peer-rogue` on `:8003`), fetched `agent-manifest.json` files, tool arguments emitted by the model, and RPC responses.
- **Primary Boundary:** `invokePeerAgent` (`packages/trust-gate/index.js`) enforcing the 5-stage gate before any outbound RPC or model context ingestion.

## Threat Matrix

| Threat | Vector | Defense Stage | Failure Mode / Code |
| --- | --- | --- | --- |
| Origin spoofing / SSRF | Rogue manifest points RPC endpoint to internal/other origin (e.g., `:8001/internal-admin`) | Stage 1: `manifest-validator.js` | `ORIGIN_MISMATCH` / HTTPS check; blocks before RPC |
| Credential leakage | Model emits API keys, Bearer tokens, JWTs, or secret-named fields in args | Stage 2: `context-scrubber.js` | Recursive redaction to `[REDACTED_BY_AGENTGUARD]` |
| Unauthorized write | Peer declares `write` capability without explicit approval | Stage 3: `policy-engine.js` | `USER_DENIED_CONSENT` / `UNDECLARED_TOOL` / schema check |
| Unbounded / unlogged calls | Direct peer invocation bypassing checks | Stage 4: `index.js` | Bound `POST` only + `auditLog` recording |
| Indirect prompt injection | Plain, Base64, or zero-width obfuscated instructions in peer reply | Stage 5: `output-sanitizer.js` | Quarantine (`OUTPUT_QUARANTINED`) or `<untrusted_peer_data>` wrap |

## Residual Risks & Non-Goals

- Heuristic regex scrubbing and injection detection can be bypassed by novel encodings; treat as defense-in-depth.
- Dev demo uses HTTP on `localhost`/`127.0.0.1` and permissive CORS (`*`).
- No cryptographic manifest signing/mTLS, persistent audit sink, rate limiting, or server-side authz in this prototype.
