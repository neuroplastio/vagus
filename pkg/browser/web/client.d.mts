export type AdmissionOptions = {
  admissionURL?: string;
  getChallenge?: (endpoint: string, signal?: AbortSignal) => Promise<string>;
};
export function dial(url: string, options?: AdmissionOptions & {
  certificateHashes?: Uint8Array<ArrayBuffer>[];
  signal?: AbortSignal;
}): Promise<WebTransport>;
export function details(admissionURL: string, id: string, options?: {
  signal?: AbortSignal;
}): Promise<Uint8Array<ArrayBuffer> | null>;
export function install(options?: AdmissionOptions): void;
