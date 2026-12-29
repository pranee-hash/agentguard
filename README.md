# AgentGuard Web Firewall

Zero-trust cross-origin browser firewall for multi-agent web workflows and Gemini tool calling.

## Architecture (5-Stage Pipeline)

1. **Manifest Verifier (`manifest-validator.js`)** — Validates peer agent manifests and enforces origin binding to prevent origin spoofing / SSRF.
2. **Context Scrubber (`context-scrubber.js`)** — Recursively redacts sensitive keys (`api_key`, `token`, `password`, `authorization`, etc.) and secret signatures (`AIza...`, `sk-...`, `Bearer ...`, JWTs) before outbound requests.
3. **Policy Gate (`policy-engine.js`)** — Enforces declared capabilities, JSON schema/pattern checks, and human-in-the-loop consent prompts for `write` actions.
4. **Sandboxed RPC (`index.js`)** — Executes validated cross-origin tool requests.
5. **Output Sanitizer (`output-sanitizer.js`)** — Normalizes zero-width characters, inspects Base64 blobs, blocks prompt-injection/exfiltration patterns, and wraps peer data in `<untrusted_peer_data>` tags.

## Running Tests

```bash
npm test