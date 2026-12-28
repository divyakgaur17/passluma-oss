import {
  buildVaultSearchIndex,
  filterAndSortVaultItems,
} from "./dist/index.js";

const ITEM_COUNT = 1000;
const ITEMS = Array.from({ length: ITEM_COUNT }, (_, idx) => ({
  itemId: `bench_${String(idx).padStart(4, "0")}`,
  revision: 1,
  plaintext: {
    schema: 1,
    title: idx % 50 === 0 ? `Cloud Admin ${idx}` : `Account ${idx} Workspace`,
    url: `https://service-${idx % 40}.example.test/login`,
    username: `member.${idx}@example.test`,
    password: "synthetic-benchmark-value",
    notes: idx % 17 === 0 ? "production staging team" : "standard login",
    favorite: idx % 12 === 0,
    custom: [],
    updatedAt: new Date(1_795_000_000_000 + idx * 1000).toISOString(),
  },
}));

const indexStart = performance.now();
const index = buildVaultSearchIndex(ITEMS);
const indexMs = performance.now() - indexStart;

const queries = [
  "cloud admin",
  "member.777",
  "service-19",
  "staging",
  "account 99",
  "",
];

const timings = [];
for (let round = 0; round < 50; round++) {
  for (const query of queries) {
    const start = performance.now();
    filterAndSortVaultItems(index, {
      query,
      filter: round % 2 === 0 ? "all" : "favorites",
      sort: "updated",
    });
    timings.push(performance.now() - start);
  }
}

timings.sort((a, b) => a - b);
const avg = timings.reduce((sum, x) => sum + x, 0) / timings.length;
const p95 = timings[Math.floor(timings.length * 0.95)] ?? 0;
const max = timings[timings.length - 1] ?? 0;

console.log(
  JSON.stringify(
    {
      items: ITEM_COUNT,
      indexBuildMs: Number(indexMs.toFixed(3)),
      queriesRun: timings.length,
      avgSearchMs: Number(avg.toFixed(3)),
      p95SearchMs: Number(p95.toFixed(3)),
      maxSearchMs: Number(max.toFixed(3)),
    },
    null,
    2,
  ),
);
