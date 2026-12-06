// index.ts — public API: sign · verify · covers · publicKey · newSecret · days (PERPETUAL_SPEC)
export {
  sign, verify, covers, publicKey, newSecret, isPrefix, truncateName,
  encodePayload, decodePayload, encodePayloadRaw, signPayload, keyText,
  VERSION, CONTEXT, SIG_LEN, MIN_PAYLOAD, MAX_PRODUCT, MAX_NAME, MAX_TEXT,
} from "./perpetual";
export type { License, VerifyError, Verified, VerifyOptions } from "./perpetual";
export { dayFromYmd, ymdOfDay, dayOf, formatDay, parseDay, MIN_YEAR, MAX_YEAR } from "./day";
export type { Day } from "./day";
export { encode as base64urlEncode, decode as base64urlDecode } from "./base64url";
