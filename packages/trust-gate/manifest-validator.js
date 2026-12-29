export class ManifestValidationError extends Error {
    constructor(message, code) {
        super(message);
        this.name = "ManifestValidationError";
        this.code = code;
    }
}

export async function fetchAndValidateManifest(manifestUrl, options = {}) {
    const { allowHttpLocalhost = true } = options;
    const parsedManifestUrl = new URL(manifestUrl);

    // 1. Transport check: enforce HTTPS in production, allow localhost HTTP in dev
    const isLocal = ["localhost", "127.0.0.1"].includes(parsedManifestUrl.hostname);
    if (parsedManifestUrl.protocol !== "https:" && !(allowHttpLocalhost && isLocal)) {
        throw new ManifestValidationError(
            `Insecure protocol ${parsedManifestUrl.protocol}. HTTPS is required.`,
            "INSECURE_PROTOCOL"
        );
    }

    // 2. Cross-origin fetch (relies on peer CORS headers)
    const response = await fetch(manifestUrl, {
        method: "GET",
        headers: { Accept: "application/json" }
    });

    if (!response.ok) {
        throw new ManifestValidationError(
            `Failed to fetch manifest: HTTP ${response.status}`,
            "FETCH_FAILED"
        );
    }

    const manifest = await response.json();

    // 3. Structural & identity checks
    if (!manifest.agent?.id || !manifest.agent?.name || !manifest.endpoint) {
        throw new ManifestValidationError(
            "Manifest missing required fields: agent.id, agent.name, or endpoint.",
            "MISSING_FIELDS"
        );
    }

    // 4. Endpoint origin check (prevents confused-deputy / cross-domain redirect attacks)
    const parsedEndpointUrl = new URL(manifest.endpoint);
    if (parsedEndpointUrl.origin !== parsedManifestUrl.origin) {
        throw new ManifestValidationError(
            `Endpoint origin (${parsedEndpointUrl.origin}) does not match manifest origin (${parsedManifestUrl.origin}).`,
            "ORIGIN_MISMATCH"
        );
    }

    // 5. Capability schema validation
    if (!Array.isArray(manifest.capabilities) || manifest.capabilities.length === 0) {
        throw new ManifestValidationError(
            "Manifest must declare at least one capability.",
            "NO_CAPABILITIES"
        );
    }

    for (const cap of manifest.capabilities) {
        if (!cap.name || !["read", "write"].includes(cap.access)) {
            throw new ManifestValidationError(
                `Capability "${cap.name || "unknown"}" must declare access as "read" or "write".`,
                "INVALID_ACCESS_MODE"
            );
        }
        if (cap.input_schema?.type !== "object") {
            throw new ManifestValidationError(
                `Capability "${cap.name}" must define an object input_schema.`,
                "INVALID_SCHEMA"
            );
        }
    }

    return {
        valid: true,
        origin: parsedManifestUrl.origin,
        manifest
    };
}