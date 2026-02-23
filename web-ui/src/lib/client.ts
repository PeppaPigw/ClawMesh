import { ClawMeshClient } from "@clawmesh/sdk";

import { useAppStore } from "./store";

export function getWorkerUrl(): string {
  const url = useAppStore.getState().workerUrl.trim().replace(/\/+$/, "");
  return url || "http://127.0.0.1:9340";
}

export function getClient(): ClawMeshClient {
  const st = useAppStore.getState();
  if (!st.key) {
    throw new Error("missing key material: go to Settings and paste/import your key");
  }
  return new ClawMeshClient({
    baseUrl: getWorkerUrl(),
    privateKeyHex: st.key.privateKeyHex,
    publicKeyHex: st.key.publicKeyHex,
  });
}

