export type RefusalCode =
  | "no-statement" | "wrong-route" | "no-valid-leaf" | "malformed"
  | "no-webtransport" | "no-hash-pinning" | "no-ed25519";
export class VagusError extends Error {
  code: RefusalCode;
}
export type Leaf = { sha256: Uint8Array<ArrayBuffer>; notBefore: Date; notAfter: Date };
export type NoiseKey = { key: Uint8Array<ArrayBuffer>; notBefore: Date; notAfter: Date };
export type Statement = {
  bytes: Uint8Array<ArrayBuffer>;
  key: Uint8Array<ArrayBuffer>;
  leaves: Leaf[];
  noiseKeys: NoiseKey[];
  data: Uint8Array<ArrayBuffer>;
};
export type DialOptions = {
  routeID?: string;
  relayURL?: string;
  admission?: boolean;
  getChallenge?: (route: string, signal?: AbortSignal) => Promise<string>;
  pass?: Uint8Array<ArrayBuffer>;
  signAdmission?: (message: Uint8Array<ArrayBuffer>) => Promise<Uint8Array<ArrayBuffer>>;
  clearanceKey?: Uint8Array<ArrayBuffer>;
  onClearance?: (clearance: Uint8Array<ArrayBuffer>) => void;
  ticket?: string;
  statement?: Uint8Array<ArrayBuffer>;
  certificateHashes?: Uint8Array<ArrayBuffer>[];
  trustRelayOperator?: boolean;
  signal?: AbortSignal;
  now?: Date;
};
export function dial(url: string, options?: DialOptions): Promise<WebTransport>;
export type TicketOptions = Pick<DialOptions, "pass" | "signAdmission" | "getChallenge" | "clearanceKey" | "onClearance" | "signal">;
export function ticket(relayURL: string, url: string, options?: TicketOptions): Promise<string>;
export function fetchStatement(relayURL: string, id: string, options?: {
  signal?: AbortSignal;
}): Promise<Uint8Array<ArrayBuffer> | null>;
export function statement(relayURL: string, id: string, options?: {
  signal?: AbortSignal;
  now?: Date;
}): Promise<Statement>;
export function verifyStatement(bytes: Uint8Array<ArrayBuffer>, id: string, now?: Date): Promise<Statement>;
export function routeID(key: Uint8Array<ArrayBuffer>): Promise<string>;
export function install(options?: Omit<DialOptions, "routeID" | "signal" | "pass" | "signAdmission" | "clearanceKey" | "onClearance" | "ticket" | "statement" | "certificateHashes" | "now">): void;
