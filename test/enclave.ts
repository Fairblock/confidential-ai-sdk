import { createCipheriv, createDecipheriv, createECDH, createHash, hkdfSync, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { keccak_256 } from "@noble/hashes/sha3";
import type { VerifiedQuote } from "../src/attestation.js";
import type { Release } from "../src/releases.js";

const sha = (algorithm: string, ...parts: (string | Uint8Array)[]) => parts.reduce((h, p) => h.update(p), createHash(algorithm)).digest();
const deriveKey = (secret: Buffer) => Buffer.from(hkdfSync("sha256", secret, "", "ecdsa_encryption", 32));

const COMPOSE = "services: {}";
const COMPOSE_HASH = sha("sha256", COMPOSE);
const EVENT_TYPE = Buffer.from([1, 0, 0, 8]);
const DIGEST = sha("sha384", EVENT_TYPE, ":compose-hash:", COMPOSE_HASH);
const register = (n: number) => Buffer.alloc(48, n);

export const RELEASE: Release = {
  name: "test-release",
  composeHash: COMPOSE_HASH.toString("hex"),
  mrtd: register(1).toString("hex"),
  rtmr0: register(2).toString("hex"),
  rtmr1: register(3).toString("hex"),
  rtmr2: register(4).toString("hex"),
};

export type Reply = (encrypt: (text: string) => string, res: ServerResponse) => void;

/** A stand-in for the API and the enclave behind it. */
export class TestServer {
  #key = createECDH("secp256k1");
  #nonce = "";
  #server = createServer((req, res) => void this.#handle(req, res));
  attestations = 0;
  busy = false;
  requests: { headers: IncomingMessage["headers"]; body: any; messages: { role: string; content: string }[] }[] = [];
  reply: Reply = (encrypt, res) => {
    this.send(res, { choices: [{ index: 0, delta: { role: "assistant", reasoning_content: encrypt("Hmm") } }] });
    this.send(res, { choices: [{ index: 0, delta: { content: encrypt("Hello ") } }] });
    this.send(res, { choices: [{ index: 0, delta: { content: encrypt("wörld") }, finish_reason: "stop" }] });
    this.send(res, { choices: [], usage: { prompt_tokens: 3, completion_tokens: 2, total_tokens: 5 }, cost: { usd: 0.001 } });
    res.end("data: [DONE]\n\n");
  };

  constructor() {
    this.rotateKey();
  }

  get baseURL() {
    return `http://localhost:${(this.#server.address() as AddressInfo).port}/v1`;
  }

  start = () => new Promise<void>((resolve) => this.#server.listen(0, "localhost", resolve));
  stop = () => {
    this.#server.closeAllConnections();
    this.#server.close();
  };
  rotateKey = () => void this.#key.generateKeys();
  send = (res: ServerResponse, chunk: object) => void res.write(`data: ${JSON.stringify({ id: "chat-1", created: 1, ...chunk })}\n\n`);

  verifyQuote = async (): Promise<VerifiedQuote> => ({
    status: "UpToDate",
    reportData: Buffer.concat([keccak_256(this.#key.getPublicKey().subarray(1)).subarray(12), Buffer.alloc(12), Buffer.from(this.#nonce, "hex")]),
    tdAttributes: Buffer.alloc(8),
    mrTd: register(1),
    rtMr0: register(2),
    rtMr1: register(3),
    rtMr2: register(4),
    rtMr3: sha("sha384", Buffer.alloc(48), DIGEST),
  });

  #encryptFor(clientKey: string) {
    return (text: string) => {
      const ephemeral = createECDH("secp256k1");
      ephemeral.generateKeys();
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", deriveKey(ephemeral.computeSecret(clientKey, "hex")), iv);
      return Buffer.concat([ephemeral.getPublicKey(), iv, cipher.update(text, "utf8"), cipher.final(), cipher.getAuthTag()]).toString("hex");
    };
  }

  #decrypt(payload: string) {
    const bytes = Buffer.from(payload, "hex");
    const decipher = createDecipheriv("aes-256-gcm", deriveKey(this.#key.computeSecret(bytes.subarray(0, 65))), bytes.subarray(65, 77));
    decipher.setAuthTag(bytes.subarray(-16));
    return Buffer.concat([decipher.update(bytes.subarray(77, -16)), decipher.final()]).toString("utf8");
  }

  async #handle(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url!, "http://localhost");
    const json = (status: number, body: object) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (url.pathname === "/v1/models") return json(200, { data: [{ id: "test-model" }] });
    if (url.pathname === "/v1/attestation") {
      this.attestations++;
      this.#nonce = url.searchParams.get("nonce")!;
      return json(200, {
        model: url.searchParams.get("model"),
        signing_algo: "ecdsa",
        signing_public_key: this.#key.getPublicKey("hex"),
        intel_quote: "00",
        service_capabilities: { tee_only: true },
        attestation: {
          evidence: {
            app_compose: COMPOSE,
            event_log: [{ imr: 3, event_type: 0x08000001, digest: DIGEST.toString("hex"), event: "compose-hash", event_payload: COMPOSE_HASH.toString("hex") }],
          },
        },
      });
    }

    if (this.busy) {
      this.busy = false;
      return void res.writeHead(429, { "retry-after": "1" }).end(JSON.stringify({ error: "Too many requests" }));
    }
    let text = "";
    for await (const chunk of req) text += chunk;
    if (req.headers["x-venice-tee-model-pub-key"] !== this.#key.getPublicKey("hex")) {
      return json(400, { error: "Unknown public key", type: "enclave_key_rejected" });
    }
    const body = JSON.parse(text);
    this.requests.push({ headers: req.headers, body, messages: body.messages.map((m: any) => ({ role: m.role, content: this.#decrypt(m.content) })) });
    res.writeHead(200, { "content-type": "text/event-stream" });
    this.reply(this.#encryptFor(req.headers["x-venice-tee-client-pub-key"] as string), res);
  }
}
