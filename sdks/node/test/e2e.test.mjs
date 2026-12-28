import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ElyvienneClient, createElyvienneMiddleware } from "../index.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "../../..");
const CLI_BIN = path.join(REPO_ROOT, "target/debug/elyvienne");
const CORE_BIN = path.join(REPO_ROOT, "target/debug/elyvienne-core");

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHealth(url) {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${url}/healthz`);
      if (r.ok) return;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  throw new Error("Core did not become healthy in time");
}

async function adminReq(url, method, payload, token) {
  const resp = await fetch(url, {
    method,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  });
  assert.ok(resp.ok, `Admin HTTP ${resp.status}`);
  return resp.json();
}

test("Node.js SDK decrypts .enc, enforces anti-swap, serves middleware, and fails closed", async () => {
  const masterHex = execFileSync(CLI_BIN, ["keygen", "--kind", "master"], { encoding: "utf8" }).trim();
  const coreKp = JSON.parse(execFileSync(CLI_BIN, ["keygen", "--kind", "ed25519"], { encoding: "utf8" }));
  const agentKp = JSON.parse(execFileSync(CLI_BIN, ["keygen", "--kind", "ed25519"], { encoding: "utf8" }));
  const adminToken = "node-e2e-admin";
  const corePort = await getFreePort();
  const coreUrl = `http://127.0.0.1:${corePort}`;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "elyvienne-node-e2e-"));
  const coreProc = spawn(CORE_BIN, [], {
    env: {
      ...process.env,
      ELYVIENNE_CORE_BIND: `127.0.0.1:${corePort}`,
      ELYVIENNE_DATABASE_URL: `sqlite://${path.join(tmpDir, "core.db")}`,
      ELYVIENNE_ALLOW_INSECURE_HTTP: "true",
      ELYVIENNE_MASTER_KEY_HEX: masterHex,
      ELYVIENNE_CORE_SIGNING_KEY_HEX: coreKp.secret_hex,
      ELYVIENNE_ADMIN_TOKEN: adminToken,
    },
    stdio: "ignore",
  });

  let httpSrv;
  try {
    await waitForHealth(coreUrl);

    await adminReq(
      `${coreUrl}/api/v1/clients`,
      "POST",
      {
        client_id: "node_client",
        name: "Node App",
        mtls_cert_sha256: "f".repeat(64),
        ed25519_public_key: agentKp.public_hex,
      },
      adminToken
    );

    const srcDir = path.join(tmpDir, "src");
    const encDir = path.join(tmpDir, "enc");
    fs.mkdirSync(srcDir);
    fs.writeFileSync(path.join(srcDir, "index.html"), "<h1>Hello Node SDK</h1>", "utf8");
    fs.writeFileSync(path.join(srcDir, "hello.mjs"), "export const answer = 42;\n", "utf8");

    execFileSync(CLI_BIN, [
      "encrypt",
      "--input",
      srcDir,
      "--output",
      encDir,
      "--client-id",
      "node_client",
      "--core-url",
      coreUrl,
      "--admin-token",
      adminToken,
    ]);

    const client = new ElyvienneClient({
      coreUrl,
      clientId: "node_client",
      agentSigningKeyHex: agentKp.secret_hex,
      corePublicKeyHex: coreKp.public_hex,
      cacheTtlSecs: 15,
    });

    const auth = await client.authenticate();
    assert.equal(auth.authenticated, true);

    const html = await client.decryptFile(path.join(encDir, "index.html.enc"), "/index.html");
    assert.equal(html.toString("utf8"), "<h1>Hello Node SDK</h1>");

    const rawEnc = fs.readFileSync(path.join(encDir, "hello.mjs.enc"));
    const mjs = await client.decryptBytes(rawEnc, "/hello.mjs");
    assert.equal(mjs.toString("utf8"), "export const answer = 42;\n");

    await assert.rejects(
      () => client.decryptFile(path.join(encDir, "index.html.enc"), "/wrong.html"),
      (err) => err.code === "RESOURCE_ID_MISMATCH"
    );

    // Express / Node HTTP middleware test
    const mw = createElyvienneMiddleware(client, encDir, { spaFallback: true });
    httpSrv = http.createServer((req, res) => mw(req, res));
    await new Promise((r) => httpSrv.listen(0, "127.0.0.1", r));
    const appPort = httpSrv.address().port;

    const pageResp = await fetch(`http://127.0.0.1:${appPort}/dashboard/users`);
    assert.equal(pageResp.status, 200);
    assert.equal(pageResp.headers.get("cache-control"), "no-store");
    assert.equal(await pageResp.text(), "<h1>Hello Node SDK</h1>");

    // Suspend client -> clear cache -> middleware must fail closed with 403
    await adminReq(
      `${coreUrl}/api/v1/clients/node_client/status`,
      "PATCH",
      { status: "SUSPENDED" },
      adminToken
    );
    client.clearCache();

    const deniedResp = await fetch(`http://127.0.0.1:${appPort}/`);
    assert.equal(deniedResp.status, 403);
  } finally {
    if (httpSrv) httpSrv.close();
    coreProc.kill("SIGTERM");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
