import { describe, expect, it } from "vitest";
import { checkAttestation, type AttestationDocument, type VerifiedQuote } from "../src/attestation.js";
import { VerificationError } from "../src/errors.js";
import gateway from "./fixtures/gateway-releases.json" with { type: "json" };
import recorded from "./fixtures/phala-gateway.json" with { type: "json" };

const releases = gateway.releases.map(({ release, compose_hash, os }) => ({ name: release, composeHash: compose_hash, ...os }));

// Field offsets in a TDX v4 quote, whose report starts after a 48-byte header.
const bytes = Buffer.from(recorded.intel_quote, "hex").subarray(48);
const field = (offset: number, length: number) => Buffer.from(bytes.subarray(offset, offset + length));
const quote = (): VerifiedQuote => ({
  status: "UpToDate",
  tdAttributes: field(120, 8),
  mrTd: field(136, 48),
  rtMr0: field(328, 48),
  rtMr1: field(376, 48),
  rtMr2: field(424, 48),
  rtMr3: field(472, 48),
  reportData: field(520, 64),
});

type Doc = AttestationDocument & typeof recorded;
const check = (change: (doc: any, quote: VerifiedQuote) => void = () => {}, { nonce = recorded.nonce, trusted = releases } = {}) => {
  const doc = structuredClone(recorded) as Doc;
  const verified = quote();
  change(doc, verified);
  return checkAttestation(doc, verified, recorded.model, nonce, trusted);
};

const events = (doc: any): any[] => {
  const { evidence } = doc.attestation;
  if (typeof evidence.event_log === "string") evidence.event_log = JSON.parse(evidence.event_log);
  return evidence.event_log.filter((e: any) => e.imr === 3);
};

describe("checkAttestation", () => {
  it("accepts a recorded attestation", () => {
    expect(check()).toMatchObject({ model: recorded.model, release: releases[0]!.name });
  });

  it.each<[string, Parameters<typeof check>, string]>([
    ["an outdated platform", [(_, q) => (q.status = "OutOfDate")], "OutOfDate"],
    ["debug mode", [(_, q) => (q.tdAttributes[0]! |= 1)], "debug mode"],
    ["another model", [(d) => (d.model = "other")], "different model"],
    ["a gateway that may leave the enclave", [(d) => (d.service_capabilities.tee_only = false)], "outside an enclave"],
    ["a missing capability", [(d) => delete d.service_capabilities], "outside an enclave"],
    ["a replayed report", [undefined, { nonce: "00".repeat(32) }], "key and nonce"],
    ["a key off the curve", [(d) => (d.signing_public_key = `04${"11".repeat(64)}`)], "public key is invalid"],
    ["different code", [(d) => (d.attestation.evidence.app_compose += " ")], "isn't the code"],
    ["an edited boot event", [(d) => (events(d)[0].event_payload += "00")], "match its digest"],
    ["a missing boot event", [(d) => (events(d), d.attestation.evidence.event_log.pop())], "boot log"],
    ["an unpublished release", [undefined, { trusted: [] }], "published release"],
    ["a different OS image", [(_, q) => (q.mrTd[0]! ^= 1)], "published release"],
    ["an empty document", [(d) => Object.keys(d).forEach((k) => delete d[k])], "different model"],
  ])("rejects %s", (_, args, message) => {
    expect(() => check(...args)).toThrow(VerificationError);
    expect(() => check(...args)).toThrow(message);
  });
});
