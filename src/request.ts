import { encrypt } from "./encryption.js";
import { ConfidentialAIError } from "./errors.js";

const DEFAULT_MAX_TOKENS = 4096;
const PARAMETERS = new Set(["model", "messages", "stream", "stream_options", "max_tokens", "max_completion_tokens", "temperature", "top_p"]);
const MESSAGE_FIELDS = new Set(["role", "content", "refusal", "reasoning_content"]);
const ROLES = new Set(["system", "user", "assistant"]);

interface Message {
  role: string;
  content: string;
}

export interface ChatRequest {
  model: string;
  messages: Message[];
  maxTokens: number;
  sampling: { temperature?: number; top_p?: number };
  stream: boolean;
  includeUsage: boolean;
}

const invalid = (message: string) => new ConfidentialAIError(message, "invalid_request");
const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const isSet = (value: unknown) => value !== undefined && value !== null;

function rejectUnknown(object: Record<string, unknown>, known: Set<string>, kind: string): void {
  const unknown = Object.keys(object).filter((key) => isSet(object[key]) && !known.has(key));
  if (unknown.length) throw invalid(`Unsupported ${kind}: ${unknown.join(", ")}`);
}

// These are sent unencrypted, so nothing but a number may pass.
function parseNumber(body: Record<string, unknown>, name: string): number | undefined {
  const value = body[name] ?? undefined;
  if (value !== undefined && (typeof value !== "number" || !Number.isFinite(value))) throw invalid(`${name} must be a number`);
  return value;
}

function parseContent(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content) || !content.length) throw invalid("Message content must be text or a list of text and image parts");
  for (const part of content) {
    if (part?.type !== "text" && part?.type !== "image_url") throw invalid(`Unsupported content part: ${part?.type}`);
    // A remote image would be fetched outside the encrypted message.
    if (part.type === "image_url" && !String(part.image_url?.url).startsWith("data:")) throw invalid("Images must be data: URLs");
  }
  if (content.every((part) => part.type === "text")) return content.map((part) => part.text).join("\n");
  return JSON.stringify(content);
}

function parseMessage(message: unknown): Message {
  if (!isObject(message)) throw invalid("Each message must be an object");
  const role = message.role === "developer" ? "system" : String(message.role);
  if (!ROLES.has(role)) throw invalid(`Unsupported message role: ${role}`);
  rejectUnknown(message, MESSAGE_FIELDS, "message fields");
  return { role, content: parseContent(message.content) };
}

export function parseRequest(body: unknown): ChatRequest {
  if (!isObject(body)) throw invalid("The request body must be a JSON object");
  rejectUnknown(body, PARAMETERS, "parameters");
  if (typeof body.model !== "string" || !body.model) throw invalid("A model is required");
  if (!Array.isArray(body.messages) || !body.messages.length) throw invalid("At least one message is required");

  return {
    model: body.model,
    messages: body.messages.map(parseMessage),
    maxTokens: parseNumber(body, "max_completion_tokens") ?? parseNumber(body, "max_tokens") ?? DEFAULT_MAX_TOKENS,
    sampling: { temperature: parseNumber(body, "temperature"), top_p: parseNumber(body, "top_p") },
    stream: body.stream === true,
    includeUsage: isObject(body.stream_options) && body.stream_options.include_usage === true,
  };
}

export function encryptRequest(request: ChatRequest, publicKey: string): string {
  return JSON.stringify({
    model: request.model,
    messages: request.messages.map(({ role, content }) => ({ role, content: encrypt(content, publicKey) })),
    max_tokens: request.maxTokens,
    ...request.sampling,
    stream: true,
    stream_options: { include_usage: true },
  });
}
