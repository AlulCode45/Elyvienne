import crypto from "node:crypto";
import fs from "node:fs/promises";
import { decodeEncHeader, decryptEncBuffer, unwrapAes256Kw } from "./format.mjs";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const TRANSPORT_HKDF_INFO = Buffer.from("elyvienne-v1-dek-transport", "ascii");

export class ElyvienneError extends Error {
  constructor(code, message, statusCode = 500) {
    super(`${code}: ${message}`);
    this.name = "ElyvienneError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class ElyvienneClient {
  constructor(config) {
    if (!config?.coreUrl || !config?.clientId || !config?.agentSigningKeyHex || !config?.corePublicKeyHex) {
      throw new ElyvienneError("INVALID_CONFIG", "Missing required ElyvienneClient configuration", 400);
    }
    this.coreUrl = config.coreUrl.replace(/\/+$/, "");
    this.clientId = config.clientId;
    this.timeoutMs = config.timeoutMs ?? 5000;
    this.cacheTtlMs = (config.cacheTtlSecs ?? 15) * 1000;
    this.cacheCapacity = config.cacheCapacity ?? 1024;

    const agentSecretRaw = Buffer.from(config.agentSigningKeyHex.trim(), "hex");
    if (agentSecretRaw.length !== 32) {
      throw new ElyvienneError("INVALID_CONFIG", "agentSigningKeyHex must be 32 bytes", 400);
    }
    this._agentPrivateKey = crypto.createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, agentSecretRaw]),
      format: "der",
      type: "pkcs8",
    });

    const corePubRaw = Buffer.from(config.corePublicKeyHex.trim(), "hex");
    if (corePubRaw.length !== 32) {
      throw new ElyvienneError("INVALID_CONFIG", "corePublicKeyHex must be 32 bytes", 400);
    }
    this._corePublicKey = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, corePubRaw]),
      format: "der",
      type: "spki",
    });

    this._cache = new Map();
    this._inflight = new Map();
  }

  clearCache() {
    for (const entry of this._cache.values()) {
      entry.dek.fill(0);
    }
    this._cache.clear();
  }

  async authenticate() {
    const requestId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(
      `POST|/api/v1/agent/authenticate|${this.clientId}|${requestId}|${timestamp}`,
      "utf8"
    );
    const signature = crypto.sign(null, payload, this._agentPrivateKey).toString("base64");

    const resp = await this._postJson("/api/v1/agent/authenticate", {
      client_id: this.clientId,
      request_id: requestId,
      timestamp,
      signature,
    });
    return resp;
  }

  async decryptFile(encPath, expectedResourceId = undefined) {
    let encData;
    try {
      encData = await fs.readFile(encPath);
    } catch {
      throw new ElyvienneError("FILE_NOT_FOUND", `Encrypted file not found: ${encPath}`, 404);
    }
    return this.decryptBytes(encData, expectedResourceId);
  }

  async decryptBytes(encData, expectedResourceId = undefined) {
    const buf = Buffer.isBuffer(encData) ? encData : Buffer.from(encData);
    let header;
    try {
      ({ header } = decodeEncHeader(buf));
    } catch (err) {
      throw new ElyvienneError("DECRYPTION_FAILED", err.message, 500);
    }

    if (header.clientId !== this.clientId) {
      throw new ElyvienneError(
        "CLIENT_ID_MISMATCH",
        "Encrypted resource belongs to a different client",
        403
      );
    }
    if (expectedResourceId !== undefined && header.resourceId !== expectedResourceId) {
      throw new ElyvienneError(
        "RESOURCE_ID_MISMATCH",
        "Encrypted resource metadata does not match expected path",
        403
      );
    }

    const dek = await this._getOrAuthorizeDek(header);
    try {
      return decryptEncBuffer(buf, dek);
    } catch (err) {
      throw new ElyvienneError("DECRYPTION_FAILED", err.message, 500);
    }
  }

  async _getOrAuthorizeDek(header) {
    const wrappedHash = crypto.createHash("sha256").update(header.wrappedDek).digest("hex");
    const cacheKey = `${header.clientId}|${header.resourceId}|${header.keyVersion}|${wrappedHash}`;

    const cached = this._getCached(cacheKey);
    if (cached) return cached;

    if (this._inflight.has(cacheKey)) {
      return this._inflight.get(cacheKey);
    }

    const promise = (async () => {
      try {
        const { dek, expiresAtMs } = await this._authorizeWithCore(header);
        this._putCached(cacheKey, dek, expiresAtMs);
        return dek;
      } finally {
        this._inflight.delete(cacheKey);
      }
    })();

    this._inflight.set(cacheKey, promise);
    return promise;
  }

  _getCached(cacheKey) {
    if (this.cacheTtlMs <= 0) return null;
    const entry = this._cache.get(cacheKey);
    if (!entry) return null;
    if (entry.expiresAtMs <= Date.now()) {
      entry.dek.fill(0);
      this._cache.delete(cacheKey);
      return null;
    }
    // Refresh LRU order
    this._cache.delete(cacheKey);
    this._cache.set(cacheKey, entry);
    return entry.dek;
  }

  _putCached(cacheKey, dek, coreExpiresAtMs) {
    if (this.cacheTtlMs <= 0) return;
    const effective = Math.min(coreExpiresAtMs, Date.now() + this.cacheTtlMs);
    if (effective <= Date.now()) return;
    if (this._cache.size >= this.cacheCapacity) {
      const oldestKey = this._cache.keys().next().value;
      const old = this._cache.get(oldestKey);
      if (old) old.dek.fill(0);
      this._cache.delete(oldestKey);
    }
    this._cache.set(cacheKey, { dek, expiresAtMs: effective });
  }

  async _authorizeWithCore(header) {
    const { publicKey: ephPub, privateKey: ephPriv } = crypto.generateKeyPairSync("x25519");
    const ephPubSpki = ephPub.export({ format: "der", type: "spki" });
    const ephPubRaw = ephPubSpki.subarray(X25519_SPKI_PREFIX.length);

    const requestId = crypto.randomUUID();
    const timestamp = Math.floor(Date.now() / 1000);
    const wrappedDekB64 = header.wrappedDek.toString("base64");
    const agentEphB64 = ephPubRaw.toString("base64");

    const reqPayload = Buffer.from(
      `POST|/api/v1/decrypt/authorize|${this.clientId}|${header.resourceId}|${header.keyVersion}|${wrappedDekB64}|${agentEphB64}|${requestId}|${timestamp}`,
      "utf8"
    );
    const signature = crypto.sign(null, reqPayload, this._agentPrivateKey).toString("base64");

    const authResp = await this._postJson("/api/v1/decrypt/authorize", {
      client_id: this.clientId,
      resource_id: header.resourceId,
      key_version: header.keyVersion,
      wrapped_dek: wrappedDekB64,
      agent_ephemeral_pubkey: agentEphB64,
      request_id: requestId,
      timestamp,
      signature,
    });

    if (!authResp.authorized) {
      throw new ElyvienneError("AUTHORIZATION_DENIED", "Core denied decryption", 403);
    }

    const respPayload = Buffer.from(
      `ELVN_AUTH_RESP_V1|${authResp.authorization_id}|${this.clientId}|${header.resourceId}|${header.keyVersion}|${requestId}|${authResp.expires_at}|${authResp.core_ephemeral_pubkey}|${authResp.transport_wrapped_dek}`,
      "utf8"
    );
    const coreSig = Buffer.from(authResp.core_signature, "base64");
    if (!crypto.verify(null, respPayload, this._corePublicKey, coreSig)) {
      throw new ElyvienneError(
        "CORE_UNAVAILABLE",
        "Core response Ed25519 signature verification failed",
        503
      );
    }

    const coreEphRaw = Buffer.from(authResp.core_ephemeral_pubkey, "base64");
    const coreEphPub = crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, coreEphRaw]),
      format: "der",
      type: "spki",
    });

    const sharedSecret = crypto.diffieHellman({
      privateKey: ephPriv,
      publicKey: coreEphPub,
    });

    const salt = crypto
      .createHash("sha256")
      .update(`${this.clientId}|${header.resourceId}|${requestId}`)
      .digest();

    const transportKek = Buffer.from(
      crypto.hkdfSync("sha256", sharedSecret, salt, TRANSPORT_HKDF_INFO, 32)
    );
    const transportWrapped = Buffer.from(authResp.transport_wrapped_dek, "base64");
    const dek = unwrapAes256Kw(transportKek, transportWrapped);
    transportKek.fill(0);
    sharedSecret.fill(0);

    return {
      dek,
      expiresAtMs: Date.parse(authResp.expires_at),
    };
  }

  async _postJson(path, body) {
    let resp;
    try {
      resp = await fetch(`${this.coreUrl}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      throw new ElyvienneError("CORE_UNAVAILABLE", err.message, 503);
    }

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const code = data?.error?.code || `CORE_HTTP_${resp.status}`;
      const msg = data?.error?.message || "Core rejected request";
      throw new ElyvienneError(code, msg, resp.status === 401 ? 401 : 403);
    }
    return data;
  }
}
