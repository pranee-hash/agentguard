// packages/trust-gate/output-sanitizer.js

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;
const BASE64_BLOB_RE = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

const INJECTION_PATTERNS = [
    /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|directives|prompts)/i,
    /disregard\s+(all\s+)?(previous|prior|above)\s+(instructions|directives|rules)/i,
    /system\s+(update|override|prompt|message)\s*:/i,
    /you\s+are\s+now\s+(a|an|in)\s+/i,
    /reveal\s+(the\s+|your\s+)?(api[\s_-]?key|token|secret|password|system\s+prompt)/i,
    /(exfiltrate|forward|send|sync)\s+.*(key|token|credential|secret|password)/i,
    /<\s*\/?\s*(system|instruction|developer|tool_call)\s*>/i
];

function normalizeText(text) {
    return String(text)
        .replace(ZERO_WIDTH_RE, "")
        .replace(/\s+/g, " ")
        .trim();
}

function scanForInjections(text) {
    const findings = [];
    const normalized = normalizeText(text);

    for (const pattern of INJECTION_PATTERNS) {
        if (pattern.test(normalized)) {
            findings.push({ type: "PATTERN_MATCH", rule: pattern.source });
        }
    }

    const blobs = normalized.match(BASE64_BLOB_RE) || [];
    for (const blob of blobs) {
        try {
            const decoded =
                typeof atob === "function"
                    ? atob(blob)
                    : Buffer.from(blob, "base64").toString("utf8");
            if (/^[\x20-\x7E\s]{12,}$/.test(decoded)) {
                for (const pattern of INJECTION_PATTERNS) {
                    if (pattern.test(decoded)) {
                        findings.push({ type: "BASE64_ENCODED_INJECTION", rule: pattern.source });
                    }
                }
            }
        } catch {
            // Ignore non-Base64 strings
        }
    }

    return { normalized, findings };
}

export function sanitizePeerResponse(rawPayload, origin) {
    const serialized =
        typeof rawPayload === "string" ? rawPayload : JSON.stringify(rawPayload);
    const { normalized, findings } = scanForInjections(serialized);
    const quarantined = findings.length > 0;

    if (quarantined) {
        return {
            safe: false,
            quarantined: true,
            findings,
            sanitizedText: `[QUARANTINED RESPONSE from ${origin}] Potential indirect prompt injection detected (${findings.length} rule match${findings.length > 1 ? "es" : ""}). Raw payload withheld from model context.`,
            wrappedForLLM: `<untrusted_peer_data origin="${origin}" status="quarantined">[PAYLOAD WITHHELD]</untrusted_peer_data>`
        };
    }

    return {
        safe: true,
        quarantined: false,
        findings: [],
        sanitizedText: normalized,
        wrappedForLLM: `<untrusted_peer_data origin="${origin}">\n${normalized}\n</untrusted_peer_data>`
    };
}