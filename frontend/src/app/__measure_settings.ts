import { assetsSlice, vulnsSlice, scoreAll, DEFAULT_RISK } from "./data/core";
export function run() {
  const s1 = scoreAll(vulnsSlice.get(), assetsSlice.get(), { ...DEFAULT_RISK });
  return JSON.stringify({ p: s1.filter((x) => x.score.prioritized).length, pOpen: s1.filter((x) => x.status !== "resolved" && x.score.prioritized).length, risks: Object.fromEntries(s1.map((x) => [x.id, +x.score.risk.toFixed(6)])) });
}
