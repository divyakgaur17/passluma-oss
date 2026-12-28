import { createServer } from "node:http";
import { handler } from "./handlers/health.js";

const server = createServer((request, response) => {
  const path = request.url?.split("?")[0];
  if (request.method === "GET" && path === "/api/v1/health") {
    const { statusCode, headers, body } = handler();
    response.writeHead(statusCode, headers).end(body);
    return;
  }
  response
    .writeHead(404, {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    })
    .end('{"error":"not_found"}');
});

server.requestTimeout = 10_000;
server.headersTimeout = 5_000;
server.keepAliveTimeout = 5_000;

let shuttingDown = false;
function gracefulShutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  const forceExit = setTimeout(() => process.exit(0), 5_000);
  forceExit.unref();
  server.close(() => {
    clearTimeout(forceExit);
    process.exit(0);
  });
}

process.on("SIGTERM", gracefulShutdown);
process.on("SIGINT", gracefulShutdown);

server.listen(Number(process.env.PORT ?? 4310), "127.0.0.1", () => {
  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("Expected a TCP listener");
  console.info(
    `Health API listening at http://127.0.0.1:${address.port}/api/v1/health`,
  );
});
