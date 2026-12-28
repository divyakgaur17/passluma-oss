import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import test from "node:test";

test(
  "local HTTP adapter serves only the public health route",
  { timeout: 10000 },
  async (t) => {
    const child = spawn(process.execPath, ["services/api/dist/local.js"], {
      env: { ...process.env, PORT: "0" },
      stdio: ["ignore", "pipe", "inherit"],
    });
    t.after(() => child.kill());
    const [message] = await once(child.stdout, "data");
    const url = new URL(message.toString().trim().split(" ").at(-1));
    const health = await fetch(url);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { status: "ok" });
    assert.equal((await fetch(url, { method: "POST" })).status, 404);
    assert.equal((await fetch(new URL("/api/v1/vault", url))).status, 404);
  },
);
