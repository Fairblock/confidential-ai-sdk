export class ConfidentialAIError extends Error {
  override name = "ConfidentialAIError";
  retryAfter: string | null = null;

  constructor(
    message: string,
    readonly code: string,
    readonly status = 400,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

export class VerificationError extends ConfidentialAIError {
  override name = "VerificationError";

  constructor(message: string, options?: ErrorOptions) {
    super(`Enclave verification failed: ${message}`, "enclave_verification_failed", 403, options);
  }
}

/** A problem with a reply the server has already sent and charged for. */
export class ReplyError extends ConfidentialAIError {
  override name = "ReplyError";

  constructor(message: string, code = "invalid_reply", options?: ErrorOptions) {
    super(message, code, 502, options);
  }
}

export async function errorFrom(response: Response): Promise<ConfidentialAIError> {
  const body = (await response.json().catch(() => null)) as { error?: unknown; type?: unknown } | null;
  const message = typeof body?.error === "string" ? body.error : `Request failed with status ${response.status}`;
  const code = typeof body?.type === "string" ? body.type : "api_error";
  const error = new ConfidentialAIError(message, code, response.status);
  error.retryAfter = response.headers.get("retry-after");
  return error;
}
