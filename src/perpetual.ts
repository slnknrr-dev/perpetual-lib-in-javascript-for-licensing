// perpetual.ts — sign → checkLicense → encodePayload → signPayload → keyText · verify → findBody → decode → decodePayload → Ed25519 → product → revoked
// · covers · publicKey / newSecret (format and step order: PERPETUAL_SPEC §2–§7)
import { ed25519 } from "@noble/curves/ed25519.js";
import { decode, encode } from "./base64url";
import type { Day } from "./day";

export const VERSION = 1;
/** "perpetual license v1" 0x00 */
export const CONTEXT = new TextEncoder().encode("perpetual license v1\0");
export const SIG_LEN = 64;
export const MIN_PAYLOAD = 17;
export const MAX_PRODUCT = 64;
export const MAX_NAME = 200;
export const MAX_TEXT = 1024;
const MAX_DAY = 0xffff_ffff;

const PREFIX_RE = /^[a-z0-9]{1,32}\.$/;
const PRODUCT_RE = /^[a-z0-9._-]{1,64}$/;

export type License = {
  kid: number;
  product: string;
  id: number;
  issued: Day;
  updatesUntil: Day;
  name: string;
};

export type VerifyError = "malformed" | "unknown_key" | "forged" | "wrong_product" | "revoked";
export type Verified = { ok: true; license: License } | { ok: false; error: VerifyError };

export type VerifyOptions = {
  /** e.g. "fastpro1." */
  prefix: string;
  /** the product this program is, e.g. "fast-pro" */
  product: string;
  /** public keys by kid */
  keys: ReadonlyMap<number, Uint8Array> | Readonly<Record<number, Uint8Array>>;
  /** license ids revoked by this release */
  revoked?: Iterable<number>;
};

const utf8 = new TextEncoder();
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const isU8 = (n: number) => Number.isInteger(n) && n >= 0 && n <= 0xff;
const isU32 = (n: number) => Number.isInteger(n) && n >= 0 && n <= MAX_DAY;

export function isPrefix(p: string): boolean {
  return PREFIX_RE.test(p);
}

/** At most `max` bytes of UTF-8, cut at a character boundary (SPEC §5). */
export function truncateName(name: string, max = MAX_NAME): Uint8Array {
  const b = utf8.encode(name);
  if (b.length <= max) return b;
  let end = max;
  while (end > 0 && (b[end]! & 0xc0) === 0x80) end--;
  return b.slice(0, end);
}

/** Raw field layout, no rule checks: the vector generator builds broken payloads with it. */
export function encodePayloadRaw(f: { version: number; kid: number; product: Uint8Array; id: number; issued: number; updatesUntil: number; name: Uint8Array }): Uint8Array {
  const out = new Uint8Array(1 + 1 + 1 + f.product.length + 12 + 1 + f.name.length);
  const dv = new DataView(out.buffer);
  let o = 0;
  out[o++] = f.version;
  out[o++] = f.kid;
  out[o++] = f.product.length;
  out.set(f.product, o); o += f.product.length;
  dv.setUint32(o, f.id, true); o += 4;
  dv.setUint32(o, f.issued, true); o += 4;
  dv.setUint32(o, f.updatesUntil, true); o += 4;
  out[o++] = f.name.length;
  out.set(f.name, o);
  return out;
}

/** Payload of a license that passes the issue rules (SPEC §5); throws otherwise. */
export function encodePayload(l: License): Uint8Array {
  if (!isU8(l.kid)) throw new Error("kid: 0–255");
  if (!PRODUCT_RE.test(l.product)) throw new Error("product: 1–64 of [a-z0-9._-]");
  if (!isU32(l.id)) throw new Error("id: u32");
  if (!isU32(l.issued) || !isU32(l.updatesUntil)) throw new Error("days: u32");
  if (l.updatesUntil < l.issued) throw new Error("updatesUntil before issued");
  if (!l.name.isWellFormed()) throw new Error("name: lone surrogate, not encodable as UTF-8");
  return encodePayloadRaw({ version: VERSION, kid: l.kid, product: utf8.encode(l.product), id: l.id, issued: l.issued, updatesUntil: l.updatesUntil, name: truncateName(l.name) });
}

export function decodePayload(p: Uint8Array): License | null {
  if (p.length < MIN_PAYLOAD || p[0] !== VERSION) return null;
  const kid = p[1]!;
  const plen = p[2]!;
  if (plen < 1 || plen > MAX_PRODUCT || p.length < 3 + plen + 13) return null;
  const product = String.fromCharCode(...p.subarray(3, 3 + plen));
  if (!PRODUCT_RE.test(product)) return null;
  const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
  let o = 3 + plen;
  const id = dv.getUint32(o, true); o += 4;
  const issued = dv.getUint32(o, true); o += 4;
  const updatesUntil = dv.getUint32(o, true); o += 4;
  const nlen = p[o++]!;
  if (nlen > MAX_NAME || p.length !== o + nlen) return null;
  let name: string;
  try {
    name = strictUtf8.decode(p.subarray(o));
  } catch {
    return null;
  }
  return { kid, product, id, issued, updatesUntil, name };
}

const signed = (payload: Uint8Array) => {
  const m = new Uint8Array(CONTEXT.length + payload.length);
  m.set(CONTEXT);
  m.set(payload, CONTEXT.length);
  return m;
};

export function signPayload(payload: Uint8Array, secret: Uint8Array): Uint8Array {
  return ed25519.sign(signed(payload), secret);
}

export function keyText(prefix: string, payload: Uint8Array, signature: Uint8Array): string {
  const all = new Uint8Array(payload.length + signature.length);
  all.set(payload);
  all.set(signature, payload.length);
  return prefix + encode(all);
}

/** The key text for a license. `secret`: the 32-byte Ed25519 seed of `license.kid`. */
export function sign(license: License, secret: Uint8Array, prefix: string): string {
  if (!isPrefix(prefix)) throw new Error("prefix: 1–32 of [a-z0-9] and a dot");
  if (secret.length !== 32) throw new Error("secret: 32 bytes");
  const payload = encodePayload(license);
  return keyText(prefix, payload, signPayload(payload, secret));
}

/** SPEC §6, steps in order: the first failure is the error. */
export function verify(text: string, opts: VerifyOptions): Verified {
  const fail = (error: VerifyError): Verified => ({ ok: false, error });
  const compact = text.replace(/[ \t\r\n]/g, "");
  if (utf8.encode(compact).length > MAX_TEXT) return fail("malformed"); // UTF-8 bytes, not UTF-16 units: SPEC §6 step 1
  const at = compact.indexOf(opts.prefix);
  if (opts.prefix === "" || at < 0) return fail("malformed");
  const bytes = decode(compact.slice(at + opts.prefix.length));
  if (!bytes || bytes.length < SIG_LEN + MIN_PAYLOAD) return fail("malformed");
  const payload = bytes.subarray(0, bytes.length - SIG_LEN);
  const sig = bytes.subarray(bytes.length - SIG_LEN);
  const license = decodePayload(payload);
  if (!license) return fail("malformed");
  const pub = opts.keys instanceof Map ? opts.keys.get(license.kid) : (opts.keys as Record<number, Uint8Array>)[license.kid];
  if (!pub) return fail("unknown_key");
  let good = false;
  try {
    good = ed25519.verify(sig, signed(payload), pub, { zip215: false });
  } catch {
    good = false;
  }
  if (!good) return fail("forged");
  if (license.product !== opts.product) return fail("wrong_product");
  if (opts.revoked) for (const r of opts.revoked) if (r === license.id) return fail("revoked");
  return { ok: true, license };
}

/** The key works in a version released on `released` (SPEC §7). */
export const covers = (license: License, released: Day): boolean => released <= license.updatesUntil;

export const publicKey = (secret: Uint8Array): Uint8Array => ed25519.getPublicKey(secret);

export const newSecret = (): Uint8Array => crypto.getRandomValues(new Uint8Array(32));
