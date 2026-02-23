import { create } from "zustand";
import { persist } from "zustand/middleware";

export type KeyMaterialState = {
  privateKeyHex: string;
  publicKeyHex: string;
};

type AppState = {
  workerUrl: string;
  key: KeyMaterialState | null;
  setWorkerUrl: (url: string) => void;
  setKey: (key: KeyMaterialState | null) => void;
  clearKey: () => void;
};

export const useAppStore = create<AppState>()(
  persist(
    (set) => ({
      workerUrl: "http://127.0.0.1:9340",
      key: null,
      setWorkerUrl: (url) => set({ workerUrl: url }),
      setKey: (key) => set({ key }),
      clearKey: () => set({ key: null }),
    }),
    {
      name: "clawmesh-ui",
      partialize: (state) => ({ workerUrl: state.workerUrl, key: state.key }),
    },
  ),
);

