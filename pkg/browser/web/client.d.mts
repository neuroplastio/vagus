export type AdmissionOptions = {
  admissionURL?: string;
  getChallenge?: (endpoint: string, signal?: AbortSignal) => Promise<string>;
};
export function dial(url: string, options?: AdmissionOptions & {
  certificateHash?: Uint8Array<ArrayBuffer>;
  signal?: AbortSignal;
}): Promise<WebTransport>;
export function install(options?: AdmissionOptions): void;
