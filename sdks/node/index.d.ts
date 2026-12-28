export interface ElyvienneClientConfig {
  coreUrl: string;
  clientId: string;
  agentSigningKeyHex: string;
  corePublicKeyHex: string;
  timeoutMs?: number;
  cacheTtlSecs?: number;
  cacheCapacity?: number;
}

export interface EncHeader {
  formatVersion: number;
  algorithm: "AES-256-GCM" | "ChaCha20-Poly1305";
  flags: number;
  keyVersion: number;
  chunkSize: number;
  plaintextSize: number;
  baseNonce: Buffer;
  clientId: string;
  resourceId: string;
  contentType: string;
  wrappedDek: Buffer;
  headerLen: number;
}

export class ElyvienneError extends Error {
  readonly code: string;
  readonly statusCode: number;
  constructor(code: string, message: string, statusCode?: number);
}

export class ElyvienneClient {
  constructor(config: ElyvienneClientConfig);
  authenticate(): Promise<{
    authenticated: boolean;
    client_id: string;
    status: string;
    active_key_version: number;
    server_time: string;
  }>;
  decryptFile(encPath: string, expectedResourceId?: string): Promise<Buffer>;
  decryptBytes(encData: Buffer | Uint8Array, expectedResourceId?: string): Promise<Buffer>;
  clearCache(): void;
}

export interface MiddlewareOptions {
  spaFallback?: boolean;
}

export function createElyvienneMiddleware(
  client: ElyvienneClient,
  storageRoot: string,
  options?: MiddlewareOptions
): (req: any, res: any, next?: (err?: any) => void) => Promise<void>;

export function decodeEncHeader(buf: Buffer): { header: EncHeader; rawHeader: Buffer };
export function decryptEncBuffer(buf: Buffer, dek: Buffer): Buffer;
