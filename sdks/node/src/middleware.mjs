import fs from "node:fs/promises";
import path from "node:path";
import { ElyvienneError } from "./client.mjs";

const MIME_MAP = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
};

async function resolveEnc(storageRoot, reqPath, spaFallback) {
  if (reqPath.includes("\0") || reqPath.includes("\\")) {
    throw new ElyvienneError("BAD_REQUEST", "Invalid path characters", 400);
  }
  const clean = reqPath.split("?")[0];
  const parts = clean.split("/").filter((p) => p && p !== ".");
  if (parts.includes("..")) {
    throw new ElyvienneError("BAD_REQUEST", "Path traversal forbidden", 400);
  }
  if (clean.endsWith("/") || parts.length === 0) {
    parts.push("index.html");
  }

  const resId = "/" + parts.join("/");
  const relEnc = path.join(...parts.slice(0, -1), `${parts[parts.length - 1]}.enc`);
  const absRoot = path.resolve(storageRoot);
  const candidate = path.resolve(absRoot, relEnc);
  if (!candidate.startsWith(absRoot + path.sep)) {
    throw new ElyvienneError("BAD_REQUEST", "Path escapes storage root", 400);
  }

  try {
    const stat = await fs.stat(candidate);
    if (stat.isFile()) return { encPath: candidate, resourceId: resId };
  } catch {
    // Fall through to SPA check
  }

  if (spaFallback && !parts[parts.length - 1].includes(".")) {
    const idx = path.resolve(absRoot, "index.html.enc");
    try {
      const stat = await fs.stat(idx);
      if (stat.isFile()) return { encPath: idx, resourceId: "/index.html" };
    } catch {
      // ignore
    }
  }

  return null;
}

export function createElyvienneMiddleware(client, storageRoot, options = {}) {
  const spaFallback = Boolean(options.spaFallback);

  return async function elyvienneMiddleware(req, res, next) {
    if (req.method !== "GET" && req.method !== "HEAD") {
      if (next) return next();
      res.statusCode = 405;
      res.end("Method Not Allowed");
      return;
    }

    let resolved;
    try {
      resolved = await resolveEnc(storageRoot, req.url || "/", spaFallback);
    } catch (err) {
      res.statusCode = err.statusCode || 400;
      res.end(err.message);
      return;
    }

    if (!resolved) {
      if (next) return next();
      res.statusCode = 404;
      res.end("Not Found");
      return;
    }

    try {
      const plaintext = await client.decryptFile(resolved.encPath, resolved.resourceId);
      const ext = path.extname(resolved.resourceId);
      res.statusCode = 200;
      res.setHeader("Content-Type", MIME_MAP[ext] || "application/octet-stream");
      res.setHeader("Content-Length", String(plaintext.length));
      res.setHeader("Cache-Control", "no-store");
      res.end(req.method === "HEAD" ? undefined : plaintext);
    } catch (err) {
      res.statusCode = err.statusCode || 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: { code: err.code || "INTERNAL", message: err.message } }));
    }
  };
}
