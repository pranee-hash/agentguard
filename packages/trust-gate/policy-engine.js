// packages/trust-gate/policy-engine.js

export class PolicyViolationError extends Error {
    constructor(message, code) {
        super(message);
        this.name = "PolicyViolationError";
        this.code = code;
    }
}

export function validateArgsAgainstSchema(args, schema = {}) {
    if (!args || typeof args !== "object" || Array.isArray(args)) {
        throw new PolicyViolationError("Tool arguments must be a JSON object.", "INVALID_ARGS_TYPE");
    }

    const required = schema.required || [];
    for (const reqKey of required) {
        if (!(reqKey in args) || args[reqKey] === undefined || args[reqKey] === "") {
            throw new PolicyViolationError(
                `Missing required argument: "${reqKey}".`,
                "MISSING_REQUIRED_ARG"
            );
        }
    }

    const allowedProps = schema.properties || {};
    if (schema.additionalProperties === false) {
        for (const key of Object.keys(args)) {
            if (!(key in allowedProps)) {
                throw new PolicyViolationError(
                    `Unexpected argument "${key}" rejected by strict schema.`,
                    "EXTRA_PROPERTY_BLOCKED"
                );
            }
        }
    }

    for (const [key, val] of Object.entries(args)) {
        const propSpec = allowedProps[key];
        if (propSpec?.type === "string" && typeof val !== "string") {
            throw new PolicyViolationError(`Argument "${key}" must be a string.`, "TYPE_MISMATCH");
        }
        if (propSpec?.pattern && typeof val === "string") {
            const re = new RegExp(propSpec.pattern);
            if (!re.test(val)) {
                throw new PolicyViolationError(
                    `Argument "${key}" failed pattern check (${propSpec.pattern}).`,
                    "PATTERN_MISMATCH"
                );
            }
        }
    }
}

export async function evaluateToolCall({ manifest, toolName, args, requestUserConsent }) {
    const capability = (manifest.capabilities || []).find((c) => c.name === toolName);
    if (!capability) {
        throw new PolicyViolationError(
            `Tool "${toolName}" is not declared in manifest.`,
            "UNDECLARED_TOOL"
        );
    }

    validateArgsAgainstSchema(args, capability.input_schema);

    if (capability.access === "write") {
        if (typeof requestUserConsent !== "function") {
            throw new PolicyViolationError(
                `Write capability "${toolName}" requires a consent handler.`,
                "CONSENT_HANDLER_MISSING"
            );
        }
        const approved = await requestUserConsent({
            agentName: manifest.agent?.name || "Unknown Agent",
            endpoint: manifest.endpoint,
            toolName,
            access: capability.access,
            description: capability.description || "State-changing external action",
            args
        });

        if (!approved) {
            throw new PolicyViolationError(
                `User denied consent for write action "${toolName}".`,
                "USER_DENIED_CONSENT"
            );
        }
    }

    return { allowed: true, access: capability.access };
}