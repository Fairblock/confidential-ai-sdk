import { ReplyKey } from "./encryption.js";
import { EnclaveVerifier, type EnclaveOptions } from "./enclaves.js";
import { ConfidentialAIError, errorFrom, ReplyError } from "./errors.js";
import { decryptReply, toCompletion, toEventStream } from "./reply.js";
import { encryptRequest, parseRequest, type ChatRequest } from "./request.js";

const CHAT_PATH = "/chat/completions";
const LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

export type ConfidentialFetchOptions = EnclaveOptions;
export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

function toErrorResponse(error: ConfidentialAIError): Response {
  const { message, code, status, retryAfter } = error;
  const headers = new Headers();
  if (retryAfter) headers.set("retry-after", retryAfter);
  // The OpenAI SDK retries server errors by default, which would charge for the same reply again.
  if (error instanceof ReplyError) headers.set("x-should-retry", "false");
  return Response.json({ error: { message, type: code, code, param: null } }, { status, headers });
}

function checkOrigin(url: URL): void {
  if (url.protocol !== "https:" && !LOCAL_HOSTS.includes(url.hostname)) {
    throw new ConfidentialAIError("The API must be reached over https", "insecure_url");
  }
}

async function parseBody(request: Request): Promise<ChatRequest> {
  let body: unknown;
  try {
    body = await request.json();
  } catch (cause) {
    request.signal.throwIfAborted();
    throw new ConfidentialAIError("The request body must be JSON", "invalid_request", 400, { cause });
  }
  return parseRequest(body);
}

async function chat(request: Request, enclaves: EnclaveVerifier): Promise<Response> {
  const url = new URL(request.url);
  const baseURL = url.origin + url.pathname.slice(0, -CHAT_PATH.length);
  const chatRequest = await parseBody(request);
  const abort = new AbortController();
  const signal = AbortSignal.any([request.signal, abort.signal]);

  const send = async () => {
    const enclave = await enclaves.get(baseURL, chatRequest.model, request.headers.get("authorization"));
    signal.throwIfAborted();
    const replyKey = new ReplyKey();
    const headers = new Headers(request.headers);
    headers.delete("content-length");
    headers.set("content-type", "application/json");
    headers.set("x-venice-tee-client-pub-key", replyKey.publicKey);
    headers.set("x-venice-tee-model-pub-key", enclave.publicKey);
    headers.set("x-venice-tee-signing-algo", "ecdsa");
    const body = encryptRequest(chatRequest, enclave.publicKey);
    const response = await fetch(url, { method: "POST", headers, body, signal, redirect: "error" });
    if (response.ok) return { response, replyKey };

    const error = await errorFrom(response);
    if (error.code === "enclave_key_rejected") await enclaves.forget(baseURL, enclave);
    throw error;
  };

  // An enclave gets a new key when it restarts. The rejected request wasn't processed, so verify again and resend.
  const { response, replyKey } = await send().catch((error) => {
    if (error instanceof ConfidentialAIError && error.code === "enclave_key_rejected") return send();
    throw error;
  });
  if (!response.body || !response.headers.get("content-type")?.startsWith("text/event-stream")) {
    throw new ReplyError("The server didn't send a reply stream");
  }

  const chunks = decryptReply(response.body, chatRequest.model, replyKey, signal);
  if (!chatRequest.stream) return Response.json(await toCompletion(chunks));
  return new Response(
    toEventStream(chunks, chatRequest.includeUsage, () => abort.abort()),
    { headers: { "content-type": "text/event-stream" } },
  );
}

export function createFetch(enclaves: EnclaveVerifier): Fetch {
  return async (input, init) => {
    const request = new Request(input, init);
    try {
      const url = new URL(request.url);
      checkOrigin(url);
      if (request.method === "POST" && url.pathname.endsWith(CHAT_PATH)) return await chat(request, enclaves);
      if (request.method !== "GET") {
        throw new ConfidentialAIError(`${request.method} ${url.pathname} isn't supported because it can't be encrypted`, "unsupported_endpoint");
      }
      const response = await fetch(request, { redirect: "error" });
      return response.ok ? response : toErrorResponse(await errorFrom(response));
    } catch (error) {
      // The OpenAI SDK reports a thrown error as a connection failure and hides the reason.
      if (error instanceof ConfidentialAIError) return toErrorResponse(error);
      throw error;
    }
  };
}

/**
 * Creates a `fetch` for the OpenAI SDK that verifies the model's enclave, encrypts messages to it
 * and decrypts the reply.
 */
export function confidentialFetch(options: ConfidentialFetchOptions = {}): Fetch {
  return createFetch(new EnclaveVerifier(options));
}
