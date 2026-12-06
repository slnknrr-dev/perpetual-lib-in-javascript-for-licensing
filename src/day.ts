// day.ts — dayFromYmd / ymdOfDay (Hinnant's days_from_civil, civil_from_days) · dayOf(Date) · formatDay / parseDay (SPEC §8)

/** Days since 1970-01-01 UTC. */
export type Day = number;

export const MIN_YEAR = 1970;
export const MAX_YEAR = 9999;

function daysIn(y: number, m: number): number {
  if (m === 2) return y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28;
  return m === 4 || m === 6 || m === 9 || m === 11 ? 30 : 31;
}

/** null when there is no such day or the year is outside 1970–9999. */
export function dayFromYmd(y: number, m: number, d: number): Day | null {
  if (![y, m, d].every(Number.isInteger)) return null;
  if (y < MIN_YEAR || y > MAX_YEAR || m < 1 || m > 12 || d < 1 || d > daysIn(y, m)) return null;
  const yy = m <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const mp = (m + 9) % 12;
  const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

export function ymdOfDay(day: Day): [number, number, number] {
  const z = day + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return [yoe + era * 400 + (m <= 2 ? 1 : 0), m, d];
}

/** The UTC day of a moment. */
export const dayOf = (t: Date): Day => Math.floor(t.getTime() / 86_400_000);

export function formatDay(day: Day): string {
  const [y, m, d] = ymdOfDay(day);
  return `${String(y).padStart(4, "0")}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
}

/** `YYYY-MM-DD` → day, or null. */
export function parseDay(s: string): Day | null {
  const r = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s.trim());
  return r ? dayFromYmd(Number(r[1]), Number(r[2]), Number(r[3])) : null;
}
