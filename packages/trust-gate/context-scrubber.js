// packages/trust-gate/context-scrubber.js

const SENSITIVE_KEY_RE =
    /(api[_-]?key|secret|token|password|passwd|auth|authorization|cookie|credential|private[_-]?key)/i;

const SECRET_VALUE_PATTERNS = [
    /AIza[0-9A-Za-z_-]{20,}/, // Google / Gemini API keys
    /sk-[A-Za-z0-9_-]{20,}/, // OpenAI / Anthropic style keys
    /Bearer\s+[A-Za-z0-9._-]{15,}/i, // Bearer tokens
    /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ // JWTs
];

export function scrubOutboundArgs(input) {
    const redactions = [];

    function walk(node, path) {
        if (node === null || node === undefined) return node;

        if (typeof node === "string") {
            for (const re of SECRET_VALUE_PATTERNS) {
                if (re.test(node)) {
                    redactions.push({ path, reason: "SECRET_VALUE_SIGNATURE" });
                    return "[REDACTED_BY_AGENTGUARD]";
                }
            }
            return node;
        }

        if (Array.isArray(node)) {
            return node.map((item, idx) => walk(item, `${path}[${idx}]`));
        }

        if (typeof node === "object") {
            const clean = {};
            for (const [k, v] of Object.entries(node)) {
                const currentPath = path ? `${path}.${k}` : k;
                if (SENSITIVE_KEY_RE.test(k)) {
                    redactions.push({ path: currentPath, reason: "SENSITIVE_KEY_NAME" });
                    clean[k] = "[REDACTED_BY_AGENTGUARD]";
                } else {
                    clean[k] = walk(v, currentPath);
                }
            }
            return clean;
        }

        return node;
    }

    const scrubbedArgs = walk(input ?? {}, "");
    return {
        scrubbedArgs,
        cleanedArgs: scrubbedArgs,
        redactions
    };
}