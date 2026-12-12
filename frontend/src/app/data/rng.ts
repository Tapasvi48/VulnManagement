/** Deterministic PRNG so the seeded demo data is the same on every load. */
export function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
export type Rng = () => number;
export const pick = <T,>(r: Rng, arr: readonly T[]): T => arr[Math.floor(r() * arr.length)];
export const int = (r: Rng, min: number, max: number) => Math.floor(r() * (max - min + 1)) + min;
export const chance = (r: Rng, p: number) => r() < p;
export function sample<T>(r: Rng, arr: readonly T[], n: number): T[] {
  const copy = arr.slice();
  const out: T[] = [];
  while (out.length < n && copy.length) out.push(copy.splice(Math.floor(r() * copy.length), 1)[0]);
  return out;
}
/** Anchor "now" for demo data so relative ages stay sensible. */
export const NOW = Date.now();
export const DAY = 86_400_000;
export const daysAgo = (d: number) => new Date(NOW - d * DAY).toISOString();
export const daysFromNow = (d: number) => new Date(NOW + d * DAY).toISOString();
