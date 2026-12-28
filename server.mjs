// A static file server for local development and for the conformance check.
//
//   node server.mjs            → http://127.0.0.1:8787/
//   node server.mjs 9000       → http://127.0.0.1:9000/
//
// It sends the same files GitHub Pages sends, plus the CORS headers the spec requires for
// public agent artifacts, so a peer site can be tested against this folder. Nothing here
// is needed in production: the live site is plain files.

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("./", import.meta.url));
const PORT = Number(process.argv[2] || process.env.PORT || 8787);

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

const server = createServer(async (request, response) => {
  const url = new URL(request.url || "/", `http://${request.headers.host || "127.0.0.1"}`);
  let pathname = decodeURIComponent(url.pathname);
  if (pathname.endsWith("/")) {
    pathname += "index.html";
  }
  const target = normalize(join(ROOT, pathname));
  if (!target.startsWith(ROOT.endsWith(sep) ? ROOT : ROOT + sep)) {
    response.writeHead(403).end("Forbidden");
    return;
  }
  const headers = {
    "access-control-allow-origin": "*",
    "cache-control": "no-cache",
  };
  if (request.method === "OPTIONS") {
    response.writeHead(204, headers).end();
    return;
  }
  try {
    const body = await readFile(target);
    headers["content-type"] = TYPES[extname(target).toLowerCase()] || "application/octet-stream";
    response.writeHead(200, headers).end(body);
  } catch {
    response.writeHead(404, headers).end("Not found");
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`ScamShield SEA on http://127.0.0.1:${PORT}/`);
});
