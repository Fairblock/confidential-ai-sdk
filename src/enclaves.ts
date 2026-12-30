import { randomBytes } from "node:crypto";
import { getCollateralAndVerify } from "@phala/dcap-qvl";
import { checkAttestation, type AttestationDocument, type Enclave, type VerifiedQuote } from "./attestation.js";
import { isHex } from "./encryption.js";
import { errorFrom, VerificationError } from "./errors.js";
import { fetchReleases, type Release } from "./releases.js";

const REUSE_ENCLAVE_MS = 60 * 60 * 1000;
const REUSE_RELEASES_MS = 10 * 60 * 1000;

export type QuoteVerifier = (quote: Uint8Array, collateralUrl: string) => Promise<VerifiedQuote>;

export interface EnclaveOptions {
  /** Accept only these gateway releases instead of the ones Phala publishes on GitHub. */
  releases?: readonly Release[];
}

export async function verifyQuote(quote: Uint8Array, collateralUrl: string): Promise<VerifiedQuote> {
  try {
    const { status, report } = await getCollateralAndVerify(quote, collateralUrl, { signal: AbortSignal.timeout(30_000) });
    const td = report.asTd10();
    if (!td) throw new Error(`expected a TDX report, got ${report.type}`);
    const { reportData, tdAttributes, mrTd, rtMr0, rtMr1, rtMr2, rtMr3 } = td;
    return { status, reportData, tdAttributes, mrTd, rtMr0, rtMr1, rtMr2, rtMr3 };
  } catch (cause) {
    throw new VerificationError(`Intel's signature couldn't be checked (${(cause as Error).message})`, { cause });
  }
}

export class EnclaveVerifier {
  readonly #enclaves = new Map<string, { enclave: Promise<Enclave>; expiresAt: number }>();
  readonly #trustedReleases: readonly Release[] | undefined;
  #published: { releases: readonly Release[]; expiresAt: number } | undefined;
  readonly #verifyQuote: QuoteVerifier;

  constructor({ releases }: EnclaveOptions = {}, quoteVerifier: QuoteVerifier = verifyQuote) {
    this.#trustedReleases = releases;
    this.#verifyQuote = quoteVerifier;
  }

  /** Returns the model's verified enclave, reusing a recent result. Failures are never reused. */
  get(baseURL: string, model: string, authorization: string | null): Promise<Enclave> {
    const id = `${baseURL} ${model}`;
    const known = this.#enclaves.get(id);
    if (known && known.expiresAt > Date.now()) return known.enclave;

    const enclave = this.#verify(baseURL, model, authorization);
    const entry = { enclave, expiresAt: Date.now() + REUSE_ENCLAVE_MS };
    this.#enclaves.set(id, entry);
    enclave.catch(() => {
      if (this.#enclaves.get(id) === entry) this.#enclaves.delete(id);
    });
    return enclave;
  }

  /** Drops the enclave, unless a newer check has already replaced it. */
  async forget(baseURL: string, enclave: Enclave): Promise<void> {
    const id = `${baseURL} ${enclave.model}`;
    const known = this.#enclaves.get(id);
    if (known && (await known.enclave.catch(() => null)) === enclave && this.#enclaves.get(id) === known) this.#enclaves.delete(id);
  }

  async #releases(): Promise<readonly Release[]> {
    if (this.#trustedReleases) return this.#trustedReleases;
    if (!this.#published || this.#published.expiresAt <= Date.now()) {
      this.#published = { releases: await fetchReleases(), expiresAt: Date.now() + REUSE_RELEASES_MS };
    }
    return this.#published.releases;
  }

  async #verify(baseURL: string, model: string, authorization: string | null): Promise<Enclave> {
    const nonce = randomBytes(32).toString("hex");
    const response = await fetch(`${baseURL}/attestation?${new URLSearchParams({ model, nonce })}`, {
      headers: authorization ? { authorization } : {},
      redirect: "error",
      signal: AbortSignal.timeout(60_000),
    });
    if (!response.ok) throw await errorFrom(response);

    const doc = (await response.json()) as AttestationDocument | null;
    if (!doc || !isHex(doc.intel_quote)) throw new VerificationError("the attestation has no hardware report");
    const [quote, releases] = await Promise.all([this.#verifyQuote(Buffer.from(doc.intel_quote, "hex"), `${baseURL}/pccs`), this.#releases()]);
    return checkAttestation(doc, quote, model, nonce, releases);
  }
}
