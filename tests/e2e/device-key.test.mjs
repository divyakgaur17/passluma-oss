import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";
import { chromium } from "playwright";

test("candidate keys survive restart and isolate Cognito accounts", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "passluma-device-key-"));
  const source = stripTypeScriptTypes(
    await readFile(
      new URL("../../apps/extension/lib/device-key.ts", import.meta.url),
      "utf8",
    ),
  );
  const extension = join(dir, "extension");
  await mkdir(extension);
  const { key } = JSON.parse(
    await readFile(
      new URL("../../apps/extension/dev-public-key.json", import.meta.url),
      "utf8",
    ),
  );
  await writeFile(
    join(extension, "manifest.json"),
    JSON.stringify({
      manifest_version: 3,
      name: "PassLuma key test",
      version: "1.0",
      key,
    }),
  );
  await writeFile(
    join(extension, "test.html"),
    "<title>Device key test</title>",
  );
  await writeFile(join(extension, "keys.js"), source);
  function open() {
    return chromium.launchPersistentContext(join(dir, "profile"), {
      channel: "chromium",
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
  }
  let ctx = await open();
  t.after(async () => {
    await ctx.close();
    await rm(dir, { recursive: true, force: true });
  });
  async function tab() {
    const p = await ctx.newPage();
    await p.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/test.html",
    );
    return p;
  }
  const a = await tab(),
    b = await tab();
  const owner = { issuer: "test-pool", subject: "user-a" };
  function prepare(page, identity) {
    return page.evaluate(async (owner) => {
      const { prepareCandidateKey } = await import("/keys.js");
      const pair = await prepareCandidateKey(owner);
      return crypto.subtle.exportKey("jwk", pair.publicKey);
    }, identity);
  }
  const [first, second] = await Promise.all([
    prepare(a, owner),
    prepare(b, owner),
  ]);
  assert.deepEqual(first, second);
  assert.notDeepEqual(await prepare(a, { ...owner, subject: "user-b" }), first);
  assert.notDeepEqual(
    await prepare(b, { ...owner, issuer: "other-pool" }),
    first,
  );
  await ctx.close();
  ctx = await open();
  const reopened = await tab();
  const verified = await reopened.evaluate(
    async ({ owner, first }) => {
      const { findDeviceKey } = await import("/keys.js");
      const pair = await findDeviceKey(owner);
      if (
        !pair ||
        (await findDeviceKey({ ...owner, subject: "never-enrolled" }))
      )
        return false;
      const challenge = crypto.getRandomValues(new Uint8Array(32));
      const alg = { name: "ECDSA", hash: "SHA-256" };
      const signature = await crypto.subtle.sign(
        alg,
        pair.privateKey,
        challenge,
      );
      const original = await crypto.subtle.importKey(
        "jwk",
        first,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      try {
        await crypto.subtle.exportKey("jwk", pair.privateKey);
        return false;
      } catch (error) {
        if (error.name !== "InvalidAccessError") throw error;
      }
      return crypto.subtle.verify(alg, original, signature, challenge);
    },
    { owner, first },
  );
  assert.equal(verified, true);
});
