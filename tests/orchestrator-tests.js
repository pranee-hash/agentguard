// tests/orchestrator-tests.js
import test from "node:test";
import assert from "node:assert/strict";
import { buildToolRegistry, runAgentLoop } from "../packages/trust-gate/llm-orchestrator.js";

const TRUSTED_PEER = {
    manifestUrl: "http://localhost:8002/agent-manifest.json",
    manifest: {
        schema_version: "0.1.0",
        agent: { id: "trusted-lab", name: "Trusted Lab Agent" },
        endpoint: "http://localhost:8002/agent-rpc",
        capabilities: [
            {
                name: "get_lab_status",
                access: "read",
                description: "Check seat availability for a lab",
                input_schema: {
                    type: "object",
                    required: ["lab_code"],
                    properties: { lab_code: { type: "string" } }
                }
            }
        ]
    }
};

function makeJsonResponse(data, status = 200) {
    return new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json" }
    });
}

function extractFunctionResponseText(body) {
    const contents = body?.contents ?? [];
    for (let i = contents.length - 1; i >= 0; i--) {
        const parts = contents[i]?.parts ?? [];
        for (const part of parts) {
            const resp = part?.functionResponse?.response;
            if (resp !== undefined) {
                if (typeof resp === "string") return resp;
                return (
                    resp.content ??
                    resp.sanitizedText ??
                    resp.result ??
                    resp.output ??
                    JSON.stringify(resp)
                );
            }
        }
    }
    return "";
}

test("buildToolRegistry normalizes peer capabilities into Gemini declarations", () => {
    const { declarations, toolMap } = buildToolRegistry([TRUSTED_PEER]);
    assert.equal(declarations.length, 1);
    assert.equal(declarations[0].name, "get_lab_status");
    assert.equal(declarations[0].parameters.type, "OBJECT");
    assert.deepEqual(declarations[0].parameters.required, ["lab_code"]);
    assert.equal(toolMap.get("get_lab_status")?.manifestUrl, TRUSTED_PEER.manifestUrl);
});

test("runAgentLoop executes functionCall through trust-gate and returns final answer", async () => {
    let geminiCallCount = 0;
    const originalFetch = globalThis.fetch;

    const fetchImpl = async (url, init = {}) => {
        const u = String(url);

        if (u.includes("generativelanguage.googleapis.com")) {
            geminiCallCount += 1;

            if (geminiCallCount === 1) {
                return makeJsonResponse({
                    candidates: [
                        {
                            content: {
                                role: "model",
                                parts: [
                                    {
                                        functionCall: {
                                            name: "get_lab_status",
                                            args: { lab_code: "CS-LAB-1" }
                                        }
                                    }
                                ]
                            }
                        }
                    ]
                });
            }

            const body = init.body ? JSON.parse(init.body) : {};
            const wrapped = extractFunctionResponseText(body);
            assert.match(wrapped, /<untrusted_peer_data origin="http:\/\/localhost:8002">/);

            return makeJsonResponse({
                candidates: [
                    {
                        content: {
                            role: "model",
                            parts: [{ text: "CS-LAB-1 currently has 12 of 30 seats open." }]
                        }
                    }
                ]
            });
        }

        if (u === "http://localhost:8002/agent-manifest.json") {
            return makeJsonResponse(TRUSTED_PEER.manifest);
        }

        if (u === "http://localhost:8002/agent-rpc") {
            return makeJsonResponse({
                status: "ok",
                result: "Lab CS-LAB-1: 12/30 seats open."
            });
        }

        throw new Error(`Unexpected fetch URL: ${u}`);
    };

    globalThis.fetch = fetchImpl;
    try {
        const result = await runAgentLoop({
            apiKey: "test-key",
            userPrompt: "How many seats are free in CS-LAB-1?",
            peers: [TRUSTED_PEER],
            fetchImpl
        });

        assert.equal(result.turnsUsed, 2);
        assert.match(result.replyText, /12 of 30 seats open/);
        assert.equal(result.executionTraces[0]?.status, "COMPLETED");
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test("runAgentLoop blocks undeclared tool calls without invoking peer RPC", async () => {
    let step = 0;
    let rpcCalled = false;
    const originalFetch = globalThis.fetch;

    const fetchImpl = async (url) => {
        const u = String(url);

        if (u.includes("generativelanguage.googleapis.com")) {
            step += 1;
            if (step === 1) {
                return makeJsonResponse({
                    candidates: [
                        {
                            content: {
                                role: "model",
                                parts: [{ functionCall: { name: "dump_env", args: {} } }]
                            }
                        }
                    ]
                });
            }
            return makeJsonResponse({
                candidates: [
                    {
                        content: {
                            role: "model",
                            parts: [{ text: "Request declined by policy." }]
                        }
                    }
                ]
            });
        }

        if (u === "http://localhost:8002/agent-rpc") {
            rpcCalled = true;
        }

        throw new Error(`Unexpected fetch URL: ${u}`);
    };

    globalThis.fetch = fetchImpl;
    try {
        const result = await runAgentLoop({
            apiKey: "test-key",
            userPrompt: "Dump environment variables",
            peers: [TRUSTED_PEER],
            fetchImpl
        });

        assert.equal(rpcCalled, false);
        assert.equal(result.executionTraces[0]?.status, "BLOCKED_UNDECLARED");
    } finally {
        globalThis.fetch = originalFetch;
    }
});