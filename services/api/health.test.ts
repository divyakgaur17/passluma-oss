import { expect, test } from "vitest";
import { handler } from "./src/handlers/health.js";

test("health returns only service status", () => {
  const response = handler();
  expect(response.statusCode).toBe(200);
  expect(response.headers["content-type"]).toBe("application/json");
  expect(response.headers["cache-control"]).toBe("no-store");
  expect(response.headers["x-content-type-options"]).toBe("nosniff");
  expect(JSON.parse(response.body)).toEqual({ status: "ok" });
});
