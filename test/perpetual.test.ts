// perpetual.test.ts — vectors on disk == buildVectors() · every vector re-runs from the file · base64url and day round-trips · API edges
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { buildVectors, hex } from "../tools/build-vectors";
import {
  base64urlDecode, base64urlEncode, covers, dayFromYmd, dayOf, formatDay, newSecret, parseDay, publicKey, sign, truncateName, verify, ymdOfDay,
  type License,
} from "../src/index";

const disk = JSON.parse(readFileSync(join(import.meta.dir, "..", "vectors", "perpetual.json"), "utf8"));
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const keyOf = (kid: number) => unhex(disk.keys.find((k: { kid: number }) => k.kid === kid).public);
const seedOf = (kid: number) => unhex(disk.keys.find((k: { kid: number }) => k.kid === kid).seed);
type J = { kid: number; product: string; id: number; issued: number; updates_until: number; name: string };
const fromJson = (j: J): License => ({ kid: j.kid, product: j.product, id: j.id, issued: j.issued, updatesUntil: j.updates_until, name: j.name });

describe("vectors", () => {
  test("perpetual.json matches buildVectors()", () => expect(disk).toEqual(JSON.parse(JSON.stringify(buildVectors().perpetual))));
  test("build is deterministic", () => expect(JSON.stringify(buildVectors())).toBe(JSON.stringify(buildVectors())));
  test("public keys match seeds", () => { for (const k of disk.keys) expect(hex(publicKey(unhex(k.seed)))).toBe(k.public); });
});

describe("sign vectors", () => {
  for (const c of disk.sign) {
    test(c.case, () => {
      const key = sign(fromJson(c.input), seedOf(c.input.kid), c.prefix);
      expect(key).toBe(c.key);
      expect(hex(base64urlDecode(key.slice(c.prefix.length))!.slice(0, -64))).toBe(c.payload);
    });
  }
  for (const c of disk.sign_errors) test(`rejects ${c.case}`, () => expect(() => sign(fromJson(c.input), seedOf(1), c.prefix)).toThrow());
});

describe("verify vectors", () => {
  for (const c of disk.verify) {
    test(c.case, () => {
      const r = verify(c.text, { prefix: c.prefix, product: c.product, keys: new Map(c.trusted.map((k: number) => [k, keyOf(k)])), revoked: c.revoked });
      if (c.expect === "ok") expect(r).toEqual({ ok: true, license: fromJson(c.license) });
      else expect(r).toEqual({ ok: false, error: c.expect });
    });
  }
});

describe("days and covers", () => {
  for (const d of disk.days.valid) test(d.ymd, () => { expect(parseDay(d.ymd)).toBe(d.day); expect(formatDay(d.day)).toBe(d.ymd); });
  for (const s of disk.days.invalid) test(`invalid ${s}`, () => expect(parseDay(s)).toBeNull());
  test("every day 1970–2400 round-trips", () => {
    const end = dayFromYmd(2400, 12, 31)!;
    for (let day = 0; day <= end; day++) { const [y, m, d] = ymdOfDay(day); expect(dayFromYmd(y, m, d)).toBe(day); }
  });
  test("dayOf is UTC", () => expect(dayOf(new Date("2026-12-07T23:59:59Z"))).toBe(parseDay("2026-12-07")!));
  for (const c of disk.covers) test(`covers ${c.released_ymd}`, () => expect(covers({ updatesUntil: c.updates_until } as License, c.released)).toBe(c.expect));
});

describe("base64url", () => {
  test("round-trips 0..64 bytes", () => {
    for (let n = 0; n <= 64; n++) {
      const b = crypto.getRandomValues(new Uint8Array(n));
      expect(base64urlDecode(base64urlEncode(b))).toEqual(b);
    }
  });
  test("RFC 4648 test vectors without padding", () => {
    const t: [string, string][] = [["", ""], ["f", "Zg"], ["fo", "Zm8"], ["foo", "Zm9v"], ["foob", "Zm9vYg"], ["fooba", "Zm9vYmE"], ["foobar", "Zm9vYmFy"]];
    for (const [s, e] of t) expect(base64urlEncode(new TextEncoder().encode(s))).toBe(e);
  });
  test("strict", () => {
    for (const bad of ["Zh", "Zm9=", "Z", "Zm+v", "Zm/v", "Zm9 "]) expect(base64urlDecode(bad)).toBeNull();
  });
});

describe("api", () => {
  test("new secret signs and verifies", () => {
    const s = newSecret();
    const l: License = { kid: 9, product: "x", id: 1, issued: 1, updatesUntil: 2, name: "N" };
    expect(verify(sign(l, s, "x1."), { prefix: "x1.", product: "x", keys: { 9: publicKey(s) } })).toEqual({ ok: true, license: l });
  });
  test("lone surrogate in name is refused", () => {
    expect(() => sign({ kid: 1, product: "x", id: 1, issued: 1, updatesUntil: 1, name: "a\ud800" }, seedOf(1), "x1.")).toThrow();
  });
  test("truncateName keeps whole characters", () => {
    expect(new TextDecoder().decode(truncateName("ж".repeat(101)))).toBe("ж".repeat(100));
    expect(truncateName("🙂🙂", 7).length).toBe(4);
  });
  test("empty prefix never matches", () => expect(verify(disk.verify[0].text, { prefix: "", product: "demo-app", keys: { 1: keyOf(1) } })).toEqual({ ok: false, error: "malformed" }));
});
