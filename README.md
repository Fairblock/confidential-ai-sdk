# @fairblock/confidential-ai

End-to-end encrypted chat completions for the [OpenAI SDK](https://github.com/openai/openai-node).

Messages are encrypted on your machine, and only the verified enclave holds the key to read them. Replies are encrypted to a one-time key that stays on your machine.

## Usage

```sh
npm install openai @fairblock/confidential-ai
```

```js
import OpenAI from "openai";
import { confidentialFetch } from "@fairblock/confidential-ai";

const client = new OpenAI({
  baseURL: "https://confidential-ai.fairblock.network/v1",
  apiKey: process.env.NEXUS_API_KEY,
  fetch: confidentialFetch(),
});

const completion = await client.chat.completions.create({
  model: "e2ee-glm-5-3-p",
  messages: [{ role: "user", content: "Hello" }],
});

console.log(completion.choices[0].message.content);
```

Streaming works as usual with `stream: true`. Requires Node.js 20.3 or later. API keys belong on a server, so browsers aren't supported.

## What is supported

- `chat.completions.create` with `model`, `messages`, `stream`, `stream_options`, `max_tokens`, `max_completion_tokens`, `temperature` and `top_p`. `max_tokens` defaults to 4096.
- Text messages, and images as `data:` URLs for models with vision.
- `models.list`

Anything else, such as tools or embeddings, is rejected before it leaves your machine.

## Verification

The first request to a model verifies its enclave, and the result is reused for an hour. Nothing is sent unless all of these hold:

- Intel's signature on the hardware report is valid, and the platform is up to date.
- The report was made for this request and covers the encryption key.
- The enclave isn't in debug mode.
- Its code and operating system match a [release published by Phala](https://github.com/Dstack-TEE/private-ai-gateway/releases).
- The gateway reports that it forwards messages only to other enclaves. Unlike the checks above, this one isn't covered by Intel's signature.

Releases are read from GitHub, so by default you trust what Phala publishes there. To accept only releases you have reviewed yourself, pass them in:

```js
confidentialFetch({ releases: [{ name, composeHash, mrtd, rtmr0, rtmr1, rtmr2 }] });
```

## Limits

The server can still see the model, message roles, message sizes, token counts and timing. Replies are encrypted but not signed, so a malicious server could replace a reply with one of its own. It could not read the original. The SDK verifies the enclave that receives your messages, but can't prove which model answered.

## Errors

Failures reach you as OpenAI SDK errors with a `code`:

| Code | Meaning |
| --- | --- |
| `enclave_verification_failed` | A check failed and nothing was sent |
| `releases_unavailable` | GitHub couldn't be reached |
| `invalid_request` | The request uses something that isn't supported |
| `invalid_reply` | The reply was cut off or couldn't be decrypted. It isn't retried, because you may have been charged |
| `insufficient_balance` | Add Confidential Credits |
| `key_limit` | The API key reached its spending limit |

An error in the middle of a stream is thrown while you read it.

## Development

```sh
npm install
npm test
npm run build
```

## License

Apache-2.0. See [LICENSE](LICENSE).
