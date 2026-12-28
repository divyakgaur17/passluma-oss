import { createHash, randomUUID } from "node:crypto";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { expect, test } from "vitest";
import { deviceProof } from "./src/handlers/device-proof";

const origin = "https://a123456789.execute-api.ap-south-1.amazonaws.com";
const route = "/api/v1/devices/session";
const digest = (s: string) =>
  createHash("sha256").update(s).digest("base64url");

test("device proofs require the exact token, destination, method, body and a recent signing time", async () => {
  const pair = await generateKeyPair("ES256");
  const jwk = await exportJWK(pair.publicKey);
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    htm: "POST",
    htu: origin + route,
    ath: digest("test-token"),
    body_hash: digest("{}"),
    iat: now,
    jti: randomUUID(),
  };
  async function proof(changes = {}, typ = "dpop+jwt") {
    const dpop = await new SignJWT({ ...payload, ...changes })
      .setProtectedHeader({ typ, jwk, alg: "ES256" })
      .sign(pair.privateKey);
    return {
      body: "{}",
      headers: { authorization: "Bearer test-token", dpop },
    };
  }
  const valid = await proof();
  expect(await deviceProof(valid, route, origin)).toMatchObject({
    proofId: payload.jti,
  });
  for (const changes of [
    { ath: digest("different") },
    { htu: origin + route + "/other" },
    { htm: "GET" },
    { iat: now - 100 },
    { iat: now + 100 },
    { body_hash: digest("{ }") },
    { jti: "short" },
  ]) {
    expect(await deviceProof(await proof(changes), route, origin)).toBeNull();
  }
  expect(await deviceProof(await proof({}, "JWT"), route, origin)).toBeNull();
  expect(
    await deviceProof(
      { body: "{}", headers: { authorization: "Bearer test-token" } },
      route,
      origin,
    ),
  ).toBeNull();

  // Support signed GET (empty body) and DELETE proofs.
  const getProof = await proof(
    { htm: "GET", htu: origin + "/api/v1/devices", body_hash: digest("") },
    "dpop+jwt",
  );
  expect(
    await deviceProof(
      { headers: getProof.headers },
      "/api/v1/devices",
      origin,
      "GET",
    ),
  ).toMatchObject({ proofId: payload.jti });
  expect(
    await deviceProof(
      { body: "{}", headers: getProof.headers },
      "/api/v1/devices",
      origin,
      "GET",
    ),
  ).toBeNull();

  const deleteProof = await proof(
    { htm: "DELETE", htu: origin + "/api/v1/user/me", body_hash: digest("{}") },
    "dpop+jwt",
  );
  expect(
    await deviceProof(
      { body: "{}", headers: deleteProof.headers },
      "/api/v1/user/me",
      origin,
      "DELETE",
    ),
  ).toMatchObject({ proofId: payload.jti });

  const patchProof = await proof(
    {
      htm: "PATCH",
      htu: origin + "/api/v1/vault/key-envelope",
      body_hash: digest("{}"),
    },
    "dpop+jwt",
  );
  expect(
    await deviceProof(
      { body: "{}", headers: patchProof.headers },
      "/api/v1/vault/key-envelope",
      origin,
      "PATCH",
    ),
  ).toMatchObject({ proofId: payload.jti });
  expect(
    await deviceProof(
      { headers: patchProof.headers },
      "/api/v1/vault/key-envelope",
      origin,
      "PATCH",
    ),
  ).toBeNull();
});
