// packages/trust-gate/config.js
const isLocal =
    typeof window !== "undefined" &&
    (window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1");

export const AGENTGUARD_CONFIG = {
    environment: isLocal ? "development" : "production",
    peers: {
        trusted: isLocal
            ? "http://localhost:8002"
            : "https://peer-trusted.your-domain.com",
        rogue: isLocal
            ? "http://localhost:8003"
            : "https://peer-rogue.your-domain.com"
    },
    defaultModel: "gemini-2.5-flash",
    strictHttpsInProduction: true
};