// build-vectors.ts — buildVectors(): keys · sign · sign_errors · verify · days · covers (PERPETUAL_SPEC §9). Deterministic: fixed seeds, Ed25519.
import { decode, encode } from "../src/base64url";
import { dayFromYmd, formatDay } from "../src/day";
import {
  covers, encodePayload, encodePayloadRaw, keyText, publicKey, sign, signPayload, verify, MAX_NAME, type License, type VerifyError,
} from "../src/perpetual";

export const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const utf8 = (s: string) => new TextEncoder().encode(s);
const seed = (byte: number) => new Uint8Array(32).fill(byte);

/** Vector keys only: never use these seeds for real keys. */
export const SEEDS: Record<number, Uint8Array> = { 1: seed(0x07), 2: seed(0x2a), 3: seed(0x99) };
const PUB = Object.fromEntries(Object.entries(SEEDS).map(([k, s]) => [k, publicKey(s)])) as Record<number, Uint8Array>;
/** Verifiers in the vectors trust kid 1 and 2; kid 3 is a key nobody trusts. */
const TRUSTED = [1, 2];

const PREFIX = "demo1.";
const PRODUCT = "demo-app";
const D = (s: string) => dayFromYmd(...(s.split("-").map(Number) as [number, number, number]))!;
const ISSUED = D("2026-12-07");
const UNTIL = D("2027-12-07");

const lic = (o: Partial<License>): License => ({ kid: 1, product: PRODUCT, id: 1, issued: ISSUED, updatesUntil: UNTIL, name: "Example Ltd", ...o });

type Json = Record<string, unknown>;
const licJson = (l: License): Json => ({ kid: l.kid, product: l.product, id: l.id, issued: l.issued, updates_until: l.updatesUntil, name: l.name });

const L = 2n ** 252n + 27742317777372353535851937790883648493n;

function signCases() {
  const cases: [string, License][] = [
    ["basic", lic({})],
    ["kid_2", lic({ kid: 2, id: 2 })],
    ["name_cyrillic", lic({ id: 3, name: "Ольга Петрова" })],
    ["name_georgian", lic({ id: 4, name: "ნინო ბერიძე" })],
    ["name_empty", lic({ id: 5, name: "" })],
    ["name_200_bytes", lic({ id: 6, name: "n".repeat(MAX_NAME) })],
    // 199 ASCII + a 2-byte letter = 201 bytes: the letter does not fit and is dropped whole
    ["name_truncated_at_char", lic({ id: 7, name: "n".repeat(MAX_NAME - 1) + "ж" })],
    // 198 ASCII + a 4-byte emoji = 202 bytes → 198
    ["name_truncated_4byte", lic({ id: 8, name: "n".repeat(MAX_NAME - 2) + "🙂" })],
    ["one_day_window", lic({ id: 9, updatesUntil: ISSUED })],
    ["max_numbers", lic({ id: 0xffff_ffff, issued: 0, updatesUntil: 0xffff_ffff })],
    ["product_chars", lic({ id: 10, product: "a.b_c-9" })],
  ];
  return cases.map(([name, l]) => {
    const payload = encodePayload(l);
    const key = sign(l, SEEDS[l.kid]!, PREFIX);
    const out = verify(key, { prefix: PREFIX, product: l.product, keys: PUB });
    if (!out.ok) throw new Error(`sign case ${name} does not verify`);
    return { case: name, input: licJson(l), prefix: PREFIX, payload: hex(payload), key, license: licJson(out.license) };
  });
}

function signErrors() {
  const cases: [string, License, string][] = [
    ["product_upper", lic({ product: "Demo" }), PREFIX],
    ["product_empty", lic({ product: "" }), PREFIX],
    ["product_65", lic({ product: "p".repeat(65) }), PREFIX],
    ["until_before_issued", lic({ updatesUntil: ISSUED - 1 }), PREFIX],
    ["kid_256", lic({ kid: 256 }), PREFIX],
    ["id_negative", lic({ id: -1 }), PREFIX],
    ["prefix_no_dot", lic({}), "demo1"],
    ["prefix_upper", lic({}), "Demo1."],
    ["prefix_33", lic({}), "p".repeat(33) + "."],
  ];
  return cases.map(([name, l, prefix]) => {
    let threw = false;
    try {
      sign(l, SEEDS[1]!, prefix);
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`sign error case ${name} was accepted`);
    return { case: name, input: licJson(l), prefix };
  });
}

/** Signs any payload bytes with a vector key: for keys that are well signed but broken inside. */
const rawKey = (fields: Partial<Parameters<typeof encodePayloadRaw>[0]>, signer = 1) => {
  const p = encodePayloadRaw({
    version: 1, kid: 1, product: utf8(PRODUCT), id: 1, issued: ISSUED, updatesUntil: UNTIL, name: utf8("Example Ltd"), ...fields,
  });
  return { payload: p, key: keyText(PREFIX, p, signPayload(p, SEEDS[signer]!)) };
};

function verifyCases() {
  const base = sign(lic({}), SEEDS[1]!, PREFIX);
  const body = base.slice(PREFIX.length);
  const bytes = decode(body)!;
  const swap = (b: Uint8Array) => PREFIX + encode(b);
  const flip = (i: number) => { const c = bytes.slice(); c[i]! ^= 0x01; return swap(c); };

  // a key whose byte length % 3 ≠ 0, so its last symbol has unused bits
  let tail = "";
  let odd = sign(lic({ name: "Example Ltd" }), SEEDS[1]!, PREFIX);
  while (decode(odd.slice(PREFIX.length))!.length % 3 === 0) { tail += "x"; odd = sign(lic({ name: "Example Ltd" + tail }), SEEDS[1]!, PREFIX); }
  const ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = ALPH.indexOf(odd.at(-1)!);
  const dirtyTail = odd.slice(0, -1) + ALPH[last ^ 1];

  // S + L: same signature value, non-canonical encoding
  const sig = bytes.slice(bytes.length - 64);
  let s = 0n;
  for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(sig[32 + i]!);
  s += L;
  const big = bytes.slice();
  for (let i = 0; i < 32; i++) { big[bytes.length - 32 + i] = Number(s & 0xffn); s >>= 8n; }

  const otherProduct = sign(lic({ product: "other-app" }), SEEDS[1]!, PREFIX);
  const kid2 = sign(lic({ kid: 2, id: 2 }), SEEDS[2]!, PREFIX);
  const kid3 = sign(lic({ kid: 3, id: 3 }), SEEDS[3]!, PREFIX);
  const claimsKid1 = rawKey({ kid: 1 }, 2).key; // signed by kid 2's key, says kid 1

  type C = { case: string; text: string; product?: string; trusted?: number[]; revoked?: number[]; prefix?: string };
  const cases: C[] = [
    { case: "ok", text: base },
    { case: "ok_kid_2", text: kid2 },
    { case: "ok_wrapped_lines", text: base.match(/.{1,40}/g)!.join("\r\n") },
    { case: "ok_spaces_tabs", text: "  " + base.slice(0, 20) + " \t " + base.slice(20) + "\n" },
    { case: "ok_label_before", text: "License: " + base },
    { case: "ok_other_prefix_inside_label", text: "old: x1. new: " + base },
    { case: "ok_revoked_list_without_this_id", text: base, revoked: [2, 3] },
    { case: "ok_unicode_name", text: sign(lic({ id: 3, name: "Ольга Петрова" }), SEEDS[1]!, PREFIX) },
    { case: "malformed_empty", text: "" },
    { case: "malformed_no_prefix", text: body },
    { case: "malformed_other_prefix", text: "other1." + body },
    { case: "malformed_prefix_case", text: "DEMO1." + body },
    { case: "malformed_padding", text: base + "=" },
    { case: "malformed_plus", text: base.slice(0, 30) + "+" + base.slice(31) },
    { case: "malformed_slash", text: base.slice(0, 30) + "/" + base.slice(31) },
    { case: "malformed_nbsp_inside", text: base.slice(0, 30) + " " + base.slice(30) },
    { case: "malformed_length_mod4_1", text: swap(bytes) + "A" },
    { case: "malformed_unused_bits", text: dirtyTail },
    { case: "malformed_cut", text: base.slice(0, -10) },
    { case: "malformed_too_short", text: PREFIX + encode(bytes.slice(0, 64 + 16)) },
    { case: "malformed_too_long", text: "x".repeat(1100) + base },
    // the limit counts UTF-8 bytes: 400 × "ж" = 800 bytes fits, 450 × "ж" = 900 bytes (588 UTF-16 units) does not
    { case: "ok_unicode_label_under_limit", text: "ж".repeat(400) + base },
    { case: "malformed_unicode_label_over_limit", text: "ж".repeat(450) + base },
    { case: "malformed_version_2", text: rawKey({ version: 2 }).key },
    { case: "malformed_version_0", text: rawKey({ version: 0 }).key },
    { case: "malformed_product_empty", text: rawKey({ product: new Uint8Array() }).key },
    { case: "malformed_product_upper", text: rawKey({ product: utf8("Demo-app") }).key },
    { case: "malformed_product_65", text: rawKey({ product: utf8("p".repeat(65)) }).key },
    { case: "malformed_name_201", text: rawKey({ name: utf8("n".repeat(201)) }).key },
    { case: "malformed_name_bad_utf8", text: rawKey({ name: new Uint8Array([0x45, 0xc3, 0x28]) }).key },
    { case: "malformed_name_overlong_utf8", text: rawKey({ name: new Uint8Array([0xc0, 0xaf]) }).key },
    { case: "malformed_name_surrogate_utf8", text: rawKey({ name: new Uint8Array([0xed, 0xa0, 0x80]) }).key },
    {
      case: "malformed_trailing_byte",
      text: (() => { const r = rawKey({}); const p = new Uint8Array([...r.payload, 0]); return keyText(PREFIX, p, signPayload(p, SEEDS[1]!)); })(),
    },
    { case: "unknown_key_kid_3", text: kid3 },
    { case: "unknown_key_kid_2_not_trusted", text: kid2, trusted: [1] },
    { case: "forged_sig_bit", text: flip(bytes.length - 1) },
    { case: "forged_r_bit", text: flip(bytes.length - 64) },
    { case: "forged_id_bit", text: flip(1 + 1 + 1 + PRODUCT.length) },
    { case: "forged_wrong_signer", text: claimsKid1 },
    { case: "forged_s_not_canonical", text: swap(big) },
    { case: "wrong_product", text: otherProduct },
    // step order: key and signature are checked before the product
    { case: "unknown_key_before_product", text: sign(lic({ kid: 2, product: "other-app" }), SEEDS[2]!, PREFIX), trusted: [1] },
    { case: "forged_before_product", text: (() => { const b = decode(otherProduct.slice(PREFIX.length))!; b[b.length - 1]! ^= 1; return swap(b); })() },
    { case: "revoked", text: base, revoked: [1] },
    { case: "wrong_product_before_revoked", text: otherProduct, revoked: [1] },
  ];

  return cases.map((c) => {
    const prefix = c.prefix ?? PREFIX;
    const product = c.product ?? PRODUCT;
    const trusted = c.trusted ?? TRUSTED;
    const revoked = c.revoked ?? [];
    const keys = new Map(trusted.map((k) => [k, PUB[k]!]));
    const r = verify(c.text, { prefix, product, keys, revoked });
    const want = c.case.startsWith("ok") ? "ok" : (["malformed", "unknown_key", "forged", "wrong_product", "revoked"] as VerifyError[]).find((e) => c.case.startsWith(e))!;
    const got = r.ok ? "ok" : r.error;
    if (got !== want) throw new Error(`verify case ${c.case}: want ${want}, got ${got}`);
    return { case: c.case, text: c.text, prefix, product, trusted, revoked, expect: got, ...(r.ok ? { license: licJson(r.license) } : {}) };
  });
}

function dayCases() {
  const dates = ["1970-01-01", "1970-01-02", "1970-12-31", "1972-02-29", "2000-02-29", "2000-03-01", "2024-02-29", "2026-12-07", "2100-02-28", "2100-03-01", "9999-12-31"];
  const out = dates.map((s) => ({ ymd: s, day: D(s) }));
  for (const o of out) if (formatDay(o.day) !== o.ymd) throw new Error(`day ${o.ymd}`);
  const bad = ["1969-12-31", "2023-02-29", "2100-02-29", "2026-13-01", "2026-04-31", "2026-00-10", "10000-01-01"];
  return { valid: out, invalid: bad };
}

function coversCases() {
  const l = lic({});
  return [
    { released: UNTIL - 1 }, { released: UNTIL }, { released: UNTIL + 1 }, { released: 0 },
  ].map((c) => ({ updates_until: l.updatesUntil, released: c.released, released_ymd: formatDay(c.released), expect: covers(l, c.released) }));
}

export function buildVectors() {
  return {
    perpetual: {
      format: "perpetual v1",
      spec: "PERPETUAL_SPEC.md",
      context_hex: hex(utf8("perpetual license v1\0")),
      keys: Object.entries(SEEDS).map(([kid, s]) => ({ kid: Number(kid), seed: hex(s), public: hex(PUB[Number(kid)]!) })),
      sign: signCases(),
      sign_errors: signErrors(),
      verify: verifyCases(),
      days: dayCases(),
      covers: coversCases(),
    },
  };
}
