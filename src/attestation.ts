import { createHash } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3";
import { isHex, normalizePublicKey } from "./encryption.js";
import { VerificationError } from "./errors.js";
import type { Release } from "./releases.js";

// dstack's event type for entries it measures into RTMR3 at boot.
const RUNTIME_EVENT = 0x08000001;
const ACCEPTED_TCB_STATUSES = ["UpToDate", "SWHardeningNeeded"];

/** The fields of an Intel-verified TDX quote that the checks use. */
export interface VerifiedQuote {
  status: string;
  reportData: Uint8Array;
  tdAttributes: Uint8Array;
  mrTd: Uint8Array;
  rtMr0: Uint8Array;
  rtMr1: Uint8Array;
  rtMr2: Uint8Array;
  rtMr3: Uint8Array;
}

export interface Enclave {
  model: string;
  publicKey: string;
  release: string;
}

export interface AttestationDocument {
  model?: unknown;
  signing_algo?: unknown;
  signing_public_key?: unknown;
  intel_quote?: unknown;
  service_capabilities?: { tee_only?: unknown };
  attestation?: { evidence?: { quote?: unknown; event_log?: unknown; app_compose?: unknown } };
}

interface BootEvent {
  imr: number;
  event_type: number;
  digest: string;
  event: string;
  event_payload: string;
}

const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const sha = (algorithm: "sha256" | "sha384", ...parts: (Uint8Array | string)[]) => {
  const hash = createHash(algorithm);
  for (const part of parts) hash.update(part);
  return hash.digest();
};

function fromHex(value: unknown, field: string): Buffer {
  if (value !== "" && !isHex(value)) throw new VerificationError(`${field} is not valid hex`);
  return Buffer.from(value, "hex");
}

function parseBootEvents(log: unknown): BootEvent[] {
  let events = log;
  if (typeof log === "string") {
    try {
      events = JSON.parse(log);
    } catch (cause) {
      throw new VerificationError("the boot log is not valid JSON", { cause });
    }
  }
  const isEvent = (e: Partial<BootEvent> | null) => typeof e?.imr === "number" && typeof e.event_type === "number" && typeof e.event === "string";
  if (!Array.isArray(events) || !events.every(isEvent)) throw new VerificationError("the boot log is malformed");
  return events;
}

/** Replays the boot log against RTMR3 and returns the hash of the code that was started. */
function measuredCodeHash(log: unknown, rtMr3: Uint8Array): string {
  const type = Buffer.alloc(4);
  type.writeUInt32LE(RUNTIME_EVENT);

  let register: Buffer = Buffer.alloc(48);
  let ready = false;
  const codeHashes: string[] = [];
  for (const entry of parseBootEvents(log).filter((e) => e.imr === 3)) {
    const payload = fromHex(entry.event_payload, "a boot event payload");
    const digest = sha("sha384", type, ":", entry.event, ":", payload);
    if (entry.event_type !== RUNTIME_EVENT || !digest.equals(fromHex(entry.digest, "a boot event digest"))) {
      throw new VerificationError(`boot event "${entry.event}" doesn't match its digest`);
    }
    register = sha("sha384", register, digest);
    if (entry.event === "system-ready") ready = true;
    // After system-ready the running code can add events of its own, so later ones prove nothing.
    if (entry.event === "compose-hash" && !ready) codeHashes.push(toHex(payload));
  }

  if (!register.equals(rtMr3)) throw new VerificationError("the boot log doesn't match the hardware report");
  const [codeHash, ...others] = codeHashes;
  if (!codeHash || others.length) throw new VerificationError("the boot log must measure the code exactly once");
  return codeHash;
}

function attestedPublicKey(doc: AttestationDocument, reportData: Uint8Array, nonce: string): string {
  if (doc.signing_algo !== "ecdsa") throw new VerificationError("unsupported key type");
  let publicKey: string;
  try {
    publicKey = normalizePublicKey(String(doc.signing_public_key));
  } catch (cause) {
    throw new VerificationError("the enclave's public key is invalid", { cause });
  }
  // Report data: the key's Ethereum address, 12 zero bytes, then the nonce.
  const address = keccak_256(Buffer.from(publicKey, "hex").subarray(1)).subarray(12);
  const expected = Buffer.concat([address, Buffer.alloc(12), Buffer.from(nonce, "hex")]);
  if (!expected.equals(reportData)) throw new VerificationError("the hardware report doesn't cover this key and nonce");
  return publicKey;
}

/** Checks everything about an attestation except Intel's signature, which `quote` must already have passed. */
export function checkAttestation(doc: AttestationDocument, quote: VerifiedQuote, model: string, nonce: string, releases: readonly Release[]): Enclave {
  if (!ACCEPTED_TCB_STATUSES.includes(quote.status)) throw new VerificationError(`the platform's security status is ${quote.status}`);
  if (((quote.tdAttributes[0] ?? 1) & 1) !== 0) throw new VerificationError("the enclave runs in debug mode");
  if (doc.model !== model) throw new VerificationError("the attestation is for a different model");
  if (doc.service_capabilities?.tee_only !== true) throw new VerificationError("the gateway may forward messages outside an enclave");
  const publicKey = attestedPublicKey(doc, quote.reportData, nonce);

  const evidence = doc.attestation?.evidence;
  if (typeof evidence?.app_compose !== "string") throw new VerificationError("the attestation doesn't include the enclave's code");
  const composeHash = measuredCodeHash(evidence.event_log, quote.rtMr3);
  if (toHex(sha("sha256", evidence.app_compose)) !== composeHash) throw new VerificationError("the reported code isn't the code that was started");

  const release = releases.find(
    (r) =>
      r.composeHash === composeHash &&
      r.mrtd === toHex(quote.mrTd) &&
      r.rtmr0 === toHex(quote.rtMr0) &&
      r.rtmr1 === toHex(quote.rtMr1) &&
      r.rtmr2 === toHex(quote.rtMr2),
  );
  if (!release) throw new VerificationError("the enclave doesn't run a published release");
  return { model, publicKey, release: release.name };
}
