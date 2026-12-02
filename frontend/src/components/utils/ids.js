/** Browser-compatible client identifier for upload staging. */
export function clientUploadId() {
  const random = globalThis.crypto?.randomUUID;
  if (typeof random === "function") return random.call(globalThis.crypto);
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}
