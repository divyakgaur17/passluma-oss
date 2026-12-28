import { performance } from "node:perf_hooks";
import { argon2idAsync } from "@noble/hashes/argon2.js";

const password = new TextEncoder().encode("correct horse battery staple vault");
const salt = new Uint8Array(16).fill(0x42);

async function measure(label, options) {
  const start = performance.now();
  const out = await argon2idAsync(password, salt, {
    ...options,
    dkLen: 32,
    version: 0x13,
  });
  const elapsedMs = performance.now() - start;
  out.fill(0);
  console.log(
    `${label}: m=${options.m} KiB (${options.m / 1024} MiB), t=${options.t}, p=${options.p} -> ${elapsedMs.toFixed(1)} ms`,
  );
  return elapsedMs;
}

await measure("Warmup (64 MiB)", { m: 65536, t: 3, p: 1 });
const samples = [];
for (let i = 0; i < 3; i += 1) {
  samples.push(
    await measure(`Default 64 MiB run ${i + 1}`, { m: 65536, t: 3, p: 1 }),
  );
}
const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
console.log(`Default 64 MiB average: ${avg.toFixed(1)} ms`);
await measure("Low floor (16 MiB)", { m: 16384, t: 3, p: 1 });
await measure("Ceiling (128 MiB)", { m: 131072, t: 3, p: 1 });
