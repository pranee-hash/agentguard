# AgentGuard Threat Model

This document outlines the trust boundaries, threat categories, and concrete mitigations implemented across the **AgentGuard** 5-stage `trust-gate` pipeline (`packages/trust-gate/`).

---

## 1. Trust Boundaries & Assets

* **Trusted Zone:** Host agent, LLM orchestrator (`llm-orchestrator.js`), local policy configuration (`config.js`), user secrets/API keys, and approved actions.
* **Untrusted Zone:** External peer agents (`peer-trusted`, `peer-rogue`), remote `agent-manifest.json` definitions, and any payload returned over RPC.
* **Primary Assets Protected:**
  * Host credentials, tokens, and sensitive user context
  * Execution integrity of the host LLM (preventing indirect prompt injection)
  * Network boundary of the host (preventing SSRF and unauthorized outbound calls)
  * State-changing operations (requiring Human-in-the-Loop approval)

---

## 2. Threat Matrix & Pipeline Mitigations

| Threat | Attack Vector | Mitigating Stage | Implementation |
| :--- | :--- | :--- | :--- |
| **SSRF / Untrusted Endpoint** | A rogue peer advertises an internal or malicious URL in `agent-manifest-ssrf.json`. | Stage 1: Manifest Validation | `manifest-validator.js` validates peer manifests and blocks unauthorized or SSRF-targeted definitions before discovery/RPC. |
| **Sensitive Data Exfiltration** | API keys, tokens, or restricted fields are accidentally included in outbound prompts/context. | Stage 2: Context Scrubbing | `context-scrubber.js` strips sensitive secrets and restricted fields before any payload leaves the host boundary. |
| **Unauthorized Write / Privilege Escalation** | A peer or compromised flow attempts a state-changing write action without user consent. | Stage 3: Policy Engine | `policy-engine.js` differentiates trusted reads from write actions and enforces Human-in-the-Loop (HITL) approval—blocking execution on denial. |
| **Unbounded Peer Calls** | Direct or unvetted calls bypass security checks. | Stage 4: RPC Orchestration | `llm-orchestrator.js` gates outbound peer requests so all calls pass through the pipeline. |
| **Indirect Prompt Injection** | A peer returns adversarial instructions inside tool/RPC output to hijack the host LLM. | Stage 5: Output Sanitization | `output-sanitizer.js` wraps all external responses inside `<untrusted_peer_data>` boundaries so the model treats them as data, not instructions. |

---

## 3. Out of Scope (Current Prototype)

* Cryptographic peer identity verification (mTLS / signed manifests)
* Persistent audit logging and SIEM integration
* Rate limiting and DoS protection across concurrent peer calls
* Production secrets management (Vault / KMS)

---

## 4. Verification Mapping

* **Automated Unit Tests (`npm test`):** `tests/policy-tests.js` and `tests/orchestrator-tests.js` verify policy gating, secret scrubbing, HITL write denial, and orchestrator fetch mocking.
* **Local E2E Demo (`demo/`):**
  * `demo/peer-trusted/` (`http://localhost:8002`) validates trusted read wrapping (`<untrusted_peer_data>`).
  * `demo/peer-rogue/` validates manifest rejection (`agent-manifest-ssrf.json`), scrubbing, and quarantine behavior.
