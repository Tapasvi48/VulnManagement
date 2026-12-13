/**
 * Tiny in-browser store for the demo console.
 *
 * Each domain creates its own slice with `createSlice(key, seed)`. A slice is seeded once,
 * persisted to localStorage (when the browser allows it), and read in components with the
 * returned hook. Slices are independent so feature areas never step on each other.
 */
import { useSyncExternalStore } from "react";

const PREFIX = "tsuvm.v2.";
const registry: Slice<unknown>[] = [];

/**
 * Live mode (a backend is connected): slices whose data comes from the API start from an empty
 * "live seed" instead of the demo seed, and are never written to localStorage, so demo data and
 * backend data never mix. Local-only slices keep their demo seed and persistence.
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

function load<T>(key: string): T | undefined {
  try {
    const raw = window.localStorage.getItem(PREFIX + key);
    return raw ? (JSON.parse(raw) as T) : undefined;
  } catch {
    return undefined;
  }
}
function save(key: string, value: unknown) {
  try {
    window.localStorage.setItem(PREFIX + key, JSON.stringify(value));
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
 * @param persist set false for large derived seed data that is cheap to regenerate.
 */
export function createSlice<T>(key: string, seed: () => T, opts: { persist?: boolean } = {}): Slice<T> {
  const persist = opts.persist !== false;
  let value: T | undefined;
  const listeners = new Set<() => void>();
  const live = () => liveMode && liveSeeds.has(key);
  const ensure = (): T => {
    if (value === undefined) value = live() ? (liveSeeds.get(key)!() as T) : (persist ? load<T>(key) : undefined) ?? seed();
    return value;
  };
  const slice: Slice<T> = {
    key,
    get: ensure,
    set(next) {
      const prev = ensure();
      value = typeof next === "function" ? (next as (p: T) => T)(prev) : next;
      if (persist && !live()) save(key, value);
      listeners.forEach((l) => l());
    },
    reset() {
      if (live()) { value = liveSeeds.get(key)!() as T; listeners.forEach((l) => l()); return; }
      value = seed();
      try { window.localStorage.removeItem(PREFIX + key); } catch { /* ignore */ }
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
