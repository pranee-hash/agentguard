// packages/trust-gate/index.js
import { fetchAndValidateManifest } from "./manifest-validator.js";
import { scrubOutboundArgs } from "./context-scrubber.js";
import { evaluateToolCall, PolicyViolationError } from "./policy-engine.js";
import { sanitizePeerResponse } from "./output-sanitizer.js";

export { PolicyViolationError };

export async function invokePeerAgent({
    manifestUrl,
    toolName,
    args = {},
    requestUserConsent,
    options = {}
}) {
    const auditLog = [];

    // 1. Fetch & validate peer manifest structure + origin binding
    const { manifest, origin } = await fetchAndValidateManifest(manifestUrl, options);
    auditLog.push({
        step: "MANIFEST_VERIFIED",
        origin,
        agent: manifest?.agent?.name || "Unknown Agent"
    });

    // 2. Scrub outbound arguments for accidental secrets/tokens before policy check
    const scrubResult = scrubOutboundArgs(args);
    const scrubbedArgs =
        scrubResult && typeof scrubResult === "object" && "scrubbedArgs" in scrubResult
            ? scrubResult.scrubbedArgs
            : scrubResult;
    const redactions = Array.isArray(scrubResult?.redactions) ? scrubResult.redactions : [];

    if (redactions.length > 0) {
        auditLog.push({ step: "CONTEXT_SCRUBBED", redactions });
    }

    // 3. Enforce schema rules & human-in-the-loop consent for "write" capabilities
    const decision = await evaluateToolCall({
        manifest,
        toolName,
        args: scrubbedArgs,
        requestUserConsent
    });
    auditLog.push({
        step: "POLICY_APPROVED",
        toolName,
        access: decision.access
    });

    // 4. Execute cross-origin RPC call
    const response = await fetch(manifest.endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tool: toolName, args: scrubbedArgs })
    });

    if (!response.ok) {
        throw new Error(`Peer RPC failed with HTTP ${response.status}`);
    }

    const rawPayload = await response.json();
    auditLog.push({ step: "RPC_COMPLETED", status: response.status });

    // 5. Inspect & sanitize peer output against indirect prompt injection
    const sanitized = sanitizePeerResponse(rawPayload, origin);
    const isSafe =
        typeof sanitized.safe === "boolean" ? sanitized.safe : !sanitized.quarantined;

    auditLog.push({
        step: isSafe ? "OUTPUT_VERIFIED_SAFE" : "OUTPUT_QUARANTINED",
        findings: sanitized.findings || []
    });

    return {
        auditLog,
        rawPayload,
        sanitized: {
            ...sanitized,
            safe: isSafe,
            quarantined: !isSafe
        }
    };
}