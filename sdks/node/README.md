# `@elyvienne/node`

Zero-dependency Node.js / TypeScript SDK, in-memory `.mjs.enc` ESM loader, and Express / Fastify / Next.js middleware for **Elyvienne**.

## Quickstart

### 1. Decrypt Encrypted Assets in Memory

```js
import { ElyvienneClient } from "@elyvienne/node";

const client = new ElyvienneClient({
  coreUrl: "https://core.example.com:8443",
  clientId: "client_123",
  agentSigningKeyHex: process.env.ELYVIENNE_AGENT_SIGNING_KEY_HEX,
  corePublicKeyHex: process.env.ELYVIENNE_CORE_PUBLIC_KEY_HEX,
});

const html = await client.decryptFile("/var/www/enc/index.html.enc", "/index.html");
```

### 2. Express / Connect / Node HTTP Middleware

```js
import express from "express";
import { ElyvienneClient, createElyvienneMiddleware } from "@elyvienne/node";

const app = express();
const client = new ElyvienneClient({ /* ... */ });
app.use(createElyvienneMiddleware(client, "/var/www/enc", { spaFallback: true }));
```

### 3. In-Memory `.mjs.enc` ESM Loader

Set `ELYVIENNE_CLIENT_CONFIG` (JSON) and run:

```bash
node --import @elyvienne/node/register app.mjs
```
