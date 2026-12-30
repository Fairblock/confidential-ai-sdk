import { createCipheriv, createDecipheriv, createECDH, ECDH, hkdfSync, randomBytes } from "node:crypto";
import { ReplyError } from "./errors.js";

const CURVE = "secp256k1";
const PUBLIC_KEY_LENGTH = 65;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const HEADER_LENGTH = PUBLIC_KEY_LENGTH + IV_LENGTH;

export const isHex = (value: unknown): value is string => typeof value === "string" && value.length % 2 === 0 && /^[0-9a-f]+$/i.test(value);

function deriveKey(ecdh: ECDH, publicKey: Uint8Array): Uint8Array {
  return new Uint8Array(hkdfSync("sha256", ecdh.computeSecret(publicKey), "", "ecdsa_encryption", 32));
}

/** Returns the key as uncompressed lowercase hex. Throws if it isn't a point on the curve. */
export function normalizePublicKey(key: string): string {
  const hex = key.replace(/^0x/i, "").toLowerCase();
  const uncompressed = hex.length === 128 ? `04${hex}` : hex;
  if (!/^04[0-9a-f]{128}$/.test(uncompressed)) throw new Error("not an uncompressed secp256k1 key");
  return ECDH.convertKey(uncompressed, CURVE, "hex", "hex", "uncompressed") as string;
}

/** Payload layout: ephemeral public key, IV, ciphertext, tag. */
export function encrypt(plaintext: string, publicKey: string): string {
  const ephemeral = createECDH(CURVE);
  const ephemeralPublicKey = ephemeral.generateKeys();
  const iv = randomBytes(IV_LENGTH);
  const cipher = createCipheriv("aes-256-gcm", deriveKey(ephemeral, Buffer.from(publicKey, "hex")), iv);
  return Buffer.concat([ephemeralPublicKey, iv, cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]).toString("hex");
}

export class ReplyKey {
  readonly #ecdh = createECDH(CURVE);
  readonly publicKey = this.#ecdh.generateKeys("hex", "uncompressed");

  decrypt(payload: unknown): string {
    if (!isHex(payload) || payload.length < (HEADER_LENGTH + TAG_LENGTH) * 2) {
      throw new ReplyError("The server sent a reply that isn't encrypted");
    }
    const bytes = Buffer.from(payload, "hex");
    try {
      const key = deriveKey(this.#ecdh, bytes.subarray(0, PUBLIC_KEY_LENGTH));
      const decipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(PUBLIC_KEY_LENGTH, HEADER_LENGTH), { authTagLength: TAG_LENGTH });
      decipher.setAuthTag(bytes.subarray(-TAG_LENGTH));
      const plaintext = Buffer.concat([decipher.update(bytes.subarray(HEADER_LENGTH, -TAG_LENGTH)), decipher.final()]);
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
    } catch (cause) {
      throw new ReplyError("The reply couldn't be decrypted", undefined, { cause });
    }
  }
}
