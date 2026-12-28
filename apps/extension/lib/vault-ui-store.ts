import { create } from "zustand";
import type { VaultSortDirection } from "@passluma/vault-core";

export type VaultNavSection =
  | "all"
  | "passkeys"
  | "payments"
  | "notes"
  | "personal"
  | "ids"
  | "favorites"
  | "sharing"
  | "collections"
  | "notifications"
  | "health"
  | "generator"
  | "settings";
export type SettingsTab =
  | "general"
  | "security"
  | "account"
  | "backup";
export type EditorMode = "view" | "create" | "edit";
export type VaultColumnSort = "title" | "lastUsed" | "updated";

type VaultUiState = {
  navSection: VaultNavSection;
  settingsTab: SettingsTab;
  sortBy: VaultColumnSort;
  sortDirection: VaultSortDirection;
  hostnameFilter: string;
  selectedItemId: string | undefined;
  editorMode: EditorMode;
  mobileNavOpen: boolean;
  setNavSection: (section: VaultNavSection) => void;
  setSettingsTab: (tab: SettingsTab) => void;
  toggleColumnSort: (column: VaultColumnSort) => void;
  setHostnameFilter: (hostname: string) => void;
  selectItem: (itemId: string | undefined) => void;
  startCreate: () => void;
  startEdit: (itemId: string) => void;
  setMobileNavOpen: (open: boolean) => void;
  resetSensitiveSelection: () => void;
};

// Stores ONLY non-sensitive UI state in memory; never persists secrets or keys.
export const useVaultUiStore = create<VaultUiState>((set) => ({
  navSection: "all",
  settingsTab: "general",
  sortBy: "title",
  sortDirection: "asc",
  hostnameFilter: "",
  selectedItemId: undefined,
  editorMode: "view",
  mobileNavOpen: false,
  setNavSection: (navSection) =>
    set({
      navSection,
      mobileNavOpen: false,
      ...(navSection === "all" || navSection === "favorites"
        ? { editorMode: "view" }
        : {}),
    }),
  setSettingsTab: (settingsTab) => set({ settingsTab }),
  toggleColumnSort: (column) =>
    set((state) =>
      state.sortBy === column
        ? { sortDirection: state.sortDirection === "asc" ? "desc" : "asc" }
        : {
            sortBy: column,
            sortDirection: column === "title" ? "asc" : "desc",
          },
    ),
  setHostnameFilter: (hostnameFilter) => set({ hostnameFilter }),
  selectItem: (selectedItemId) => set({ selectedItemId, editorMode: "view" }),
  startCreate: () =>
    set(() => ({
      navSection: "all",
      selectedItemId: undefined,
      editorMode: "create",
    })),
  startEdit: (itemId) =>
    set((state) => ({
      navSection: "all",
      ...(state.navSection === "health" ? { hostnameFilter: "" } : {}),
      selectedItemId: itemId,
      editorMode: "edit",
      mobileNavOpen: false,
    })),
  setMobileNavOpen: (mobileNavOpen) => set({ mobileNavOpen }),
  resetSensitiveSelection: () =>
    set({
      settingsTab: "general",
      sortBy: "title",
      sortDirection: "asc",
      hostnameFilter: "",
      selectedItemId: undefined,
      editorMode: "view",
      mobileNavOpen: false,
    }),
}));
