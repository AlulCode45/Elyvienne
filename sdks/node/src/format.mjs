import crypto from "node:crypto";

const MAGIC = Buffer.from("ELVN", "ascii");
const FORMAT_VERSION_V1 = 0x01;
const TAG_LEN = 16;
const WRAPPED_DEK_LEN = 40;
const AES_KW_DEFAULT_IV = Buffer.from("A6A6A6A6A6A6A6A6", "hex");

export function decodeEncHeader(buf) {
  if (!Buffer.isBuffer(buf)) {
    buf = Buffer.from(buf);
  }
  if (buf.length < 36) {
    throw new Error("INVALID_HEADER: truncated ELVN header");
  }
  if (!buf.subarray(0, 4).equals(MAGIC)) {
    throw new Error("INVALID_MAGIC: expected ELVN header");
  }
  const formatVersion = buf.readUInt8(4);
  if (formatVersion !== FORMAT_VERSION_V1) {
    throw new Error(`UNSUPPORTED_VERSION: ${formatVersion}`);
  }
  const algoId = buf.readUInt8(5);
  const algorithm =
    algoId === 0x01
      ? "AES-256-GCM"
      : algoId === 0x02
      ? "ChaCha20-Poly1305"
      : null;
  if (!algorithm) {
    throw new Error(`UNSUPPORTED_ALGORITHM: ${algoId}`);
  }
  const flags = buf.readUInt16BE(6);
  const keyVersion = buf.readUInt32BE(8);
  const chunkSize = buf.readUInt32BE(12);
  const plaintextSize = Number(buf.readBigUInt64BE(16));
  const baseNonce = buf.subarray(24, 36);

  let offset = 36;
  const readField = (name) => {
    if (offset + 2 > buf.length) throw new Error(`INVALID_HEADER: missing ${name} len`);
    const len = buf.readUInt16BE(offset);
    offset += 2;
    if (offset + len > buf.length) throw new Error(`INVALID_HEADER: truncated ${name}`);
    const val = buf.subarray(offset, offset + len);
    offset += len;
    return val;
  };

  const clientId = readField("client_id").toString("utf8");
  const resourceId = readField("resource_id").toString("utf8");
  const contentType = readField("content_type").toString("utf8");
  const wrappedDek = readField("wrapped_dek");
  if (wrappedDek.length !== WRAPPED_DEK_LEN) {
    throw new Error(`INVALID_WRAPPED_DEK_LEN: ${wrappedDek.length}`);
  }

  return {
    header: {
      formatVersion,
      algorithm,
      flags,
      keyVersion,
      chunkSize,
      plaintextSize,
      baseNonce: Buffer.from(baseNonce),
      clientId,
      resourceId,
      contentType,
      wrappedDek: Buffer.from(wrappedDek),
      headerLen: offset,
    },
    rawHeader: buf.subarray(0, offset),
  };
}

function deriveChunkNonce(baseNonce, chunkIndex) {
  const nonce = Buffer.from(baseNonce);
  const idxBuf = Buffer.allocUnsafe(8);
  idxBuf.writeBigUInt64BE(BigInt(chunkIndex), 0);
  for (let i = 0; i < 8; i++) {
    nonce[4 + i] ^= idxBuf[i];
  }
  return nonce;
}

function buildChunkAad(headerHash, chunkIndex, isFinal) {
  const aad = Buffer.allocUnsafe(41);
  headerHash.copy(aad, 0);
  aad.writeBigUInt64BE(BigInt(chunkIndex), 32);
  aad.writeUInt8(isFinal ? 1 : 0, 40);
  return aad;
}

export function decryptEncBuffer(buf, dek) {
  const { header, rawHeader } = decodeEncHeader(buf);
  const headerHash = crypto.createHash("sha256").update(rawHeader).digest();
  const totalChunks =
    header.plaintextSize === 0 ? 1 : Math.ceil(header.plaintextSize / header.chunkSize);

  const chunks = [];
  let offset = header.headerLen;

  for (let idx = 0; idx < totalChunks; idx++) {
    const expectedPtLen =
      header.plaintextSize === 0
        ? 0
        : Math.min(header.chunkSize, header.plaintextSize - idx * header.chunkSize);
    const ctWithTagLen = expectedPtLen + TAG_LEN;
    if (offset + ctWithTagLen > buf.length) {
      throw new Error("UNEXPECTED_EOF: truncated encrypted chunk");
    }

    const ct = buf.subarray(offset, offset + expectedPtLen);
    const tag = buf.subarray(offset + expectedPtLen, offset + ctWithTagLen);
    offset += ctWithTagLen;

    const isFinal = idx === totalChunks - 1;
    const nonce = deriveChunkNonce(header.baseNonce, idx);
    const aad = buildChunkAad(headerHash, idx, isFinal);

    const cipherName =
      header.algorithm === "AES-256-GCM" ? "aes-256-gcm" : "chacha20-poly1305";
    const decipher = crypto.createDecipheriv(cipherName, dek, nonce, {
      authTagLength: TAG_LEN,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    chunks.push(pt);
  }

  if (offset !== buf.length) {
    throw new Error("TRAILING_DATA: unexpected bytes after final chunk");
  }

  return Buffer.concat(chunks);
}

export function unwrapAes256Kw(kek, wrapped) {
  const decipher = crypto.createDecipheriv("aes256-wrap", kek, AES_KW_DEFAULT_IV);
  return Buffer.concat([decipher.update(wrapped), decipher.final()]);
}
