import { fileURLToPath } from "node:url";
import { ElyvienneClient } from "./client.mjs";

let cachedClient = null;

function getClient() {
  if (!cachedClient) {
    const raw = process.env.ELYVIENNE_CLIENT_CONFIG;
    if (!raw) {
      throw new Error("ELYVIENNE_CLIENT_CONFIG env var is required for @elyvienne/node/register");
    }
    cachedClient = new ElyvienneClient(JSON.parse(raw));
  }
  return cachedClient;
}

export async function load(url, context, nextLoad) {
  if (url.endsWith(".mjs.enc") || url.endsWith(".js.enc")) {
    const filePath = fileURLToPath(url);
    const client = getClient();
    const plaintext = await client.decryptFile(filePath);
    return {
      format: "module",
      source: plaintext,
      shortCircuit: true,
    };
  }
  return nextLoad(url, context);
}
