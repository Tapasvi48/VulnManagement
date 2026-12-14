/**
 * Tiny in-browser store for the demo console.
 *
 * Each domain creates its own slice with `createSlice(key, seed)`. A slice is seeded once,
 * persisted to localStorage (when the browser allows it), and read in components with the
 * returned hook. Slices are independent so feature areas never step on each other.
 */
import { useSyncExternalStore } from "react";

const PREFIX = "tsuvm.v2.";
/** Live mode keeps its browser-only data apart from the demo's. */
const LIVE_PREFIX = "tsuvm.v2.live.";
const registry: Slice<unknown>[] = [];

/**
 * Live mode (a backend is connected). Every slice says what it holds in live mode (`opts.live`):
 * - backend slices (listed in the `seeds` given to setLiveMode by live/sync.ts) start from an empty
 *   "live seed", are filled from the API and are never written to localStorage;
 * - "live local" slices (`live: () => seed`) are browser-only records and settings that must not
 *   show demo records: they start from their live seed (empty, or neutral defaults with no people
 *   or organizations) and persist under their own prefix, so demo and live data never mix and what
 *   the user creates in live mode survives a reload;
 * - "shared" slices (connection settings, UI preferences) are the same in both modes.
 */
const liveSeeds = new Map<string, () => unknown>();
let liveMode = false;
export function setLiveMode(on: boolean, seeds: Record<string, () => unknown> = {}) {
  liveMode = on;
  liveSeeds.clear();
  if (on) for (const [k, f] of Object.entries(seeds)) liveSeeds.set(k, f);
  // Slices already read in the other mode start over.
  registry.forEach((s) => (s as Slice<unknown> & { _drop(): void })._drop());
}
export function isLiveMode() { return liveMode; }
export function isLiveKey(key: string) { return liveMode && liveSeeds.has(key); }

function load<T>(key: string, prefix = PREFIX): T | undefined {
  try {
    const raw = window.localStorage.getItem(prefix + key);
    return raw ? (JSON.parse(raw) as T) : undefined;
  } catch {
    return undefined;
  }
}
function save(key: string, value: unknown, prefix = PREFIX) {
  try {
    window.localStorage.setItem(prefix + key, JSON.stringify(value));
  } catch {
    /* quota or private mode: keep in memory only */
  }
}

export interface Slice<T> {
  key: string;
  get(): T;
  set(next: T | ((prev: T) => T)): void;
  reset(): void;
  subscribe(fn: () => void): () => void;
  /** React hook: the slice's current value. */
  use(): T;
  /** React hook with a selector (re-renders on reference change of the selected value). */
  useSelect<R>(sel: (v: T) => R): R;
}

/**
 * What a slice holds in live mode: "shared" = the same value as in demo mode (connection settings,
 * UI preferences); "seed" = starts from the demo seed (generic configuration with no demo people,
 * organizations or records) but is saved apart from the demo's; a function = its live seed (empty
 * records, or neutral defaults), saved apart from the demo's. Backend slices also give a live seed;
 * live/sync.ts then supplies theirs.
 */
export type LiveSpec<T> = "shared" | "seed" | (() => T);
export interface SliceOpts<T> {
  /** Set false for large derived seed data that is cheap to regenerate. */
  persist?: boolean;
  live: LiveSpec<T>;
}

export function createSlice<T>(key: string, seed: () => T, opts: SliceOpts<T>): Slice<T> {
  const persist = opts.persist !== false;
  const liveSeed = opts.live === "shared" || opts.live === "seed" ? seed : opts.live;
  let value: T | undefined;
  const listeners = new Set<() => void>();
  /** Backend slice in live mode: never saved. */
  const backed = () => liveMode && liveSeeds.has(key);
  /** Storage prefix in the current mode (null = not saved). */
  const prefix = () => (!persist || backed() ? null : liveMode && opts.live !== "shared" ? LIVE_PREFIX : PREFIX);
  const fresh = (): T => (backed() ? (liveSeeds.get(key)!() as T) : liveMode ? liveSeed() : seed());
  const ensure = (): T => {
    if (value === undefined) { const p = prefix(); value = (p ? load<T>(key, p) : undefined) ?? fresh(); }
    return value;
  };
  const slice: Slice<T> = {
    key,
    get: ensure,
    set(next) {
      const prev = ensure();
      value = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
      const p = prefix();
      if (p) save(key, value, p);
      listeners.forEach((l) => l());
    },
    reset() {
      value = fresh();
      const p = prefix();
      if (p) try { window.localStorage.removeItem(p + key); } catch { /* ignore */ }
      listeners.forEach((l) => l());
    },
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    use() {
      return useSyncExternalStore(slice.subscribe, ensure, ensure);
    },
    useSelect<R>(sel: (v: T) => R) {
      return useSyncExternalStore(slice.subscribe, () => sel(ensure()), () => sel(ensure()));
    },
  };
  (slice as Slice<T> & { _drop(): void })._drop = () => { if (value !== undefined) { value = undefined; listeners.forEach((l) => l()); } };
  registry.push(slice as Slice<unknown>);
  return slice;
}

/** Restore every slice to its seed (Avatar menu → Reset demo data). */
export function resetAll() {
  registry.forEach((s) => s.reset());
}

/** Small helpers for array-of-records slices. */
export function upsert<T extends { id: string }>(slice: Slice<T[]>, item: T) {
  slice.set((list) => {
    const i = list.findIndex((x) => x.id === item.id);
    if (i === -1) return [item, ...list];
    const copy = list.slice();
    copy[i] = item;
    return copy;
  });
}
export function patch<T extends { id: string }>(slice: Slice<T[]>, id: string, changes: Partial<T>) {
  slice.set((list) => list.map((x) => (x.id === id ? { ...x, ...changes } : x)));
}
export function remove<T extends { id: string }>(slice: Slice<T[]>, id: string) {
  slice.set((list) => list.filter((x) => x.id !== id));
}
export function uid(prefix = "id") {
  return `${prefix}-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
}
