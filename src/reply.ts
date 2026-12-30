import type { ReplyKey } from "./encryption.js";
import { ReplyError } from "./errors.js";

interface Delta {
  role?: string;
  content?: string;
  reasoning_content?: string;
}

interface Choice {
  index: number;
  delta: Delta;
  finish_reason: string | null;
}

export interface Chunk {
  id: string;
  object: string;
  created: number;
  model: string;
  choices: Choice[];
  usage?: unknown;
  cost?: unknown;
}

async function* readEvents(body: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let buffer = "";
  for await (const bytes of body) {
    buffer += decoder.decode(bytes, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop()!;
    for (const line of lines) {
      if (line.startsWith("data:")) yield line.slice(5).trim();
    }
  }
  if (buffer.startsWith("data:")) yield buffer.slice(5).trim();
}

function decryptDelta(delta: Record<string, unknown>, key: ReplyKey): Delta {
  const text = (value: unknown) => (value === "" ? "" : key.decrypt(value));
  const reasoning = delta.reasoning_content ?? delta.reasoning;
  return {
    ...(typeof delta.role === "string" && { role: delta.role }),
    ...(delta.content != null && { content: text(delta.content) }),
    ...(reasoning != null && { reasoning_content: text(reasoning) }),
  };
}

function parseChunk(data: string, model: string, key: ReplyKey): Chunk {
  const raw = JSON.parse(data);
  if (raw.error) throw new ReplyError(String(raw.error.message ?? "The reply failed"), String(raw.error.type ?? "reply_failed"));
  return {
    id: raw.id,
    object: "chat.completion.chunk",
    created: raw.created,
    model,
    choices: (raw.choices ?? []).map((choice: any) => ({
      index: choice.index ?? 0,
      delta: decryptDelta(choice.delta ?? {}, key),
      finish_reason: choice.finish_reason ?? null,
    })),
    ...(raw.usage && { usage: raw.usage }),
    ...(raw.cost && { cost: raw.cost }),
  };
}

export async function* decryptReply(body: ReadableStream<Uint8Array>, model: string, key: ReplyKey, signal: AbortSignal): AsyncGenerator<Chunk> {
  try {
    for await (const data of readEvents(body)) {
      if (data === "[DONE]") return;
      yield parseChunk(data, model, key);
    }
  } catch (cause) {
    signal.throwIfAborted();
    if (cause instanceof ReplyError) throw cause;
    throw new ReplyError("The reply was interrupted or malformed", undefined, { cause });
  }
  throw new ReplyError("The reply was cut off");
}

export async function toCompletion(chunks: AsyncIterable<Chunk>) {
  let last: Chunk | undefined;
  let content = "";
  let reasoning = "";
  let finishReason: string | null = null;
  let usage: unknown;
  let cost: unknown;
  for await (const chunk of chunks) {
    last = chunk;
    usage = chunk.usage ?? usage;
    cost = chunk.cost ?? cost;
    const choice = chunk.choices[0];
    content += choice?.delta.content ?? "";
    reasoning += choice?.delta.reasoning_content ?? "";
    finishReason = choice?.finish_reason ?? finishReason;
  }
  if (!last) throw new ReplyError("The reply was empty");
  return {
    id: last.id,
    object: "chat.completion",
    created: last.created,
    model: last.model,
    choices: [
      {
        index: 0,
        message: { role: "assistant", content, refusal: null, ...(reasoning && { reasoning_content: reasoning }) },
        finish_reason: finishReason,
        logprobs: null,
      },
    ],
    usage,
    cost,
  };
}

export function toEventStream(chunks: AsyncGenerator<Chunk>, includeUsage: boolean, onCancel: () => void): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream({
    async pull(controller) {
      for (;;) {
        const { value: chunk, done } = await chunks.next();
        if (done) {
          controller.enqueue(encoder.encode("data: [DONE]\n\n"));
          controller.close();
          return;
        }
        // OpenAI sends the usage chunk, which has no choices, only to callers that ask for it.
        if (!chunk.choices.length && !includeUsage) continue;
        controller.enqueue(encoder.encode(`data: ${JSON.stringify(chunk)}\n\n`));
        return;
      }
    },
    cancel() {
      onCancel();
      chunks.return(undefined).catch(() => {});
    },
  });
}
