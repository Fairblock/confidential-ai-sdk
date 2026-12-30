import OpenAI from "openai";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EnclaveVerifier } from "../src/enclaves.js";
import { createFetch } from "../src/fetch.js";
import { RELEASE, TestServer } from "./enclave.js";

const SECRET = "my secret is pineapple";
const user = (content: string) => ({ role: "user" as const, content });

let server: TestServer;
let client: OpenAI;

function connect(releases = [RELEASE]) {
  return new OpenAI({ baseURL: server.baseURL, apiKey: "nexus_sk_test", fetch: createFetch(new EnclaveVerifier({ releases }, server.verifyQuote)) });
}

beforeEach(async () => {
  server = new TestServer();
  await server.start();
  client = connect();
});
afterEach(() => {
  server.stop();
  vi.useRealTimers();
});

describe("chat completions", () => {
  it("returns a whole completion", async () => {
    const completion = await client.chat.completions.create({ model: "test-model", messages: [user(SECRET)] });
    expect(completion.choices[0]).toMatchObject({ message: { role: "assistant", content: "Hello wörld", reasoning_content: "Hmm" }, finish_reason: "stop" });
    expect(completion.usage?.total_tokens).toBe(5);
    expect(server.requests[0]!.messages).toEqual([user(SECRET)]);
  });

  it("streams", async () => {
    const stream = await client.chat.completions.create({ model: "test-model", messages: [user(SECRET)], stream: true });
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    expect(chunks.map((c) => c.choices[0]!.delta.content ?? "").join("")).toBe("Hello wörld");
  });

  it("includes usage in a stream only when asked", async () => {
    const stream = await client.chat.completions.create({ model: "test-model", messages: [user("Hi")], stream: true, stream_options: { include_usage: true } });
    let usage;
    for await (const chunk of stream) usage = chunk.usage ?? usage;
    expect(usage?.total_tokens).toBe(5);
  });

  it("sends no plaintext", async () => {
    await client.chat.completions.create({ model: "test-model", messages: [{ role: "developer", content: SECRET }, user(SECRET)] });
    const { body, headers } = server.requests[0]!;
    expect(JSON.stringify([body, headers])).not.toContain("pineapple");
    expect(body.messages[0].content).not.toBe(body.messages[1].content);
    expect(headers.authorization).toBe("Bearer nexus_sk_test");
  });

  it("carries the conversation and images inside the encrypted messages", async () => {
    const image = { type: "image_url" as const, image_url: { url: "data:image/png;base64,AAAA" } };
    const parts = [{ type: "text" as const, text: "What is this?" }, image];
    await client.chat.completions.create({ model: "test-model", messages: [user("Hi"), { role: "assistant", content: "Hello" }, { role: "user", content: parts }] });
    expect(server.requests[0]!.messages.map((m) => m.role)).toEqual(["user", "assistant", "user"]);
    expect(JSON.parse(server.requests[0]!.messages[2]!.content)).toEqual(parts);
  });

  it("stops the request when the caller stops reading", async () => {
    const closed = new Promise<void>((resolve) => {
      server.reply = (encrypt, res) => {
        res.on("close", resolve);
        server.send(res, { choices: [{ index: 0, delta: { content: encrypt("Hello") } }] });
      };
    });
    const stream = await client.chat.completions.create({ model: "test-model", messages: [user("Hi")], stream: true });
    for await (const _ of stream) break;
    await closed;
  });

  it("waits as long as a busy server asks before retrying", async () => {
    server.busy = true;
    const start = performance.now();
    await client.chat.completions.create({ model: "test-model", messages: [user("Hi")] });
    expect(performance.now() - start).toBeGreaterThanOrEqual(990);
  });

  it("lists models", async () => {
    const models = await client.models.list();
    expect(models.data.map((m) => m.id)).toEqual(["test-model"]);
  });
});

describe("enclave verification", () => {
  it("sends nothing when the enclave isn't trusted", async () => {
    client = connect([{ ...RELEASE, rtmr2: "00".repeat(48) }]);
    const error = await client.chat.completions.create({ model: "test-model", messages: [user(SECRET)] }).catch((e) => e);
    expect(error).toMatchObject({ status: 403, code: "enclave_verification_failed" });
    expect(error.message).toContain("doesn't run a published release");
    expect(server.requests).toHaveLength(0);
  });

  it("reuses a result for an hour", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const ask = () => client.chat.completions.create({ model: "test-model", messages: [user("Hi")] });
    await Promise.all([ask(), ask()]);
    await ask();
    expect(server.attestations).toBe(1);
    vi.setSystemTime(Date.now() + 61 * 60_000);
    await ask();
    expect(server.attestations).toBe(2);
  });

  it("verifies again when the enclave's key changes", async () => {
    await client.chat.completions.create({ model: "test-model", messages: [user("Hi")] });
    server.rotateKey();
    const completion = await client.chat.completions.create({ model: "test-model", messages: [user("Hi")] });
    expect(completion.choices[0]!.message.content).toBe("Hello wörld");
    expect(server.attestations).toBe(2);
  });
});

describe("refusals", () => {
  it.each([
    ["text where a number belongs", { temperature: SECRET }, "temperature must be a number"],
    ["unknown message fields", { messages: [{ ...user("Hi"), name: SECRET }] }, "Unsupported message fields: name"],
    ["unsupported parameters", { user: SECRET, tools: [] }, "Unsupported parameters: user, tools"],
    ["remote images", { messages: [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://example.com/a.png" } }] }] }, "Images must be data: URLs"],
    ["tool messages", { messages: [{ role: "tool", tool_call_id: "1", content: SECRET }] }, "Unsupported message role: tool"],
  ])("rejects %s before sending anything", async (_, params, message) => {
    const request = client.chat.completions.create({ model: "test-model", messages: [user("Hi")], ...params } as any);
    await expect(request).rejects.toThrow(message);
    expect(server.requests).toHaveLength(0);
    expect(server.attestations).toBe(0);
  });

  it("rejects endpoints it can't encrypt", async () => {
    await expect(client.embeddings.create({ model: "test-model", input: SECRET })).rejects.toThrow("can't be encrypted");
    expect(server.requests).toHaveLength(0);
  });

  it("rejects plain http", async () => {
    const insecure = new OpenAI({ baseURL: "http://example.com/v1", apiKey: "x", fetch: createFetch(new EnclaveVerifier()) });
    await expect(insecure.models.list()).rejects.toThrow("https");
  });

  it.each<[string, TestServer["reply"]]>([
    ["plaintext", (_, res) => (server.send(res, { choices: [{ delta: { content: "not encrypted" } }] }), res.end("data: [DONE]\n\n"))],
    ["tampered", (encrypt, res) => (server.send(res, { choices: [{ delta: { content: encrypt("Hi").replace(/..$/, (b) => (b === "00" ? "01" : "00")) } }] }), res.end("data: [DONE]\n\n"))],
    ["dropped", (encrypt, res) => (server.send(res, { choices: [{ delta: { content: encrypt("Hi") } }] }), setTimeout(() => res.destroy(), 50))],
    ["malformed", (_, res) => void res.end("data: null\n\ndata: [DONE]\n\n")],
    ["cut-off", (encrypt, res) => (server.send(res, { choices: [{ delta: { content: encrypt("Hi") } }] }), res.end())],
  ])("rejects a %s reply without retrying", async (_, reply) => {
    server.reply = reply;
    await expect(client.chat.completions.create({ model: "test-model", messages: [user("Hi")] })).rejects.toMatchObject({ status: 502, code: "invalid_reply" });
    expect(server.requests).toHaveLength(1);

    const stream = await client.chat.completions.create({ model: "test-model", messages: [user("Hi")], stream: true });
    const read = async () => {
      for await (const _ of stream);
    };
    await expect(read()).rejects.toThrow();
  });
});
