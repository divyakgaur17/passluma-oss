import {
  ChevronDown,
  Download,
  LogOut,
  MoreHorizontal,
  Pencil,
  Plus,
  Trash2,
  UserPlus,
} from "lucide-react";
import {
  ActionPopover,
  VaultAllCollectionsIcon,
  VaultBellIcon,
  VaultCollectionIcon,
  VaultFavoritesIcon,
  VaultGeneratorIcon,
  VaultHealthPulseIcon,
  VaultIdCardIcon,
  VaultLockIcon,
  VaultPasskeyIcon,
  VaultPaymentIcon,
  VaultPersonalInfoIcon,
  VaultSearchIcon,
  VaultSecureNoteIcon,
  VaultSettingsIcon,
  VaultSharingIcon,
  cn,
} from "@passluma/ui";
import type { VaultFeatureFlags } from "../../lib/config";
import type { DecryptedCollection } from "../../lib/vault-messages";
import type { VaultNavSection } from "../../lib/vault-ui-store";

const vaultNavItems = [
  { id: "all", label: "Logins", icon: VaultLockIcon },
  { id: "passkeys", label: "Passkeys", icon: VaultPasskeyIcon },
  { id: "payments", label: "Payments", icon: VaultPaymentIcon },
  { id: "notes", label: "Secure Notes", icon: VaultSecureNoteIcon },
  { id: "personal", label: "Personal Info", icon: VaultPersonalInfoIcon },
  { id: "ids", label: "IDs", icon: VaultIdCardIcon },
  { id: "favorites", label: "Favorites", icon: VaultFavoritesIcon },
] as const;

const baseToolNavItems = [
  { id: "sharing", label: "Sharing Center", icon: VaultSharingIcon },
  { id: "health", label: "Password Health", icon: VaultHealthPulseIcon },
  { id: "generator", label: "Password Generator", icon: VaultGeneratorIcon },
] as const;

export function VaultSidebar({
  section,
  unreadCount,
  sharingPendingCount = 0,
  featureFlags,
  collections,
  legacyCollections,
  selectedCollectionId,
  selectedLegacyCollection,
  onSelectCollection,
  onSelectLegacyCollection,
  onCreateCollection,
  onShareCollection,
  onEditCollection,
  onDeleteCollection,
  onEditLegacyCollection,
  onDeleteLegacyCollection,
  mobileOpen,
  email,
  cloud,
  onNavigate,
  onOpenAccountSettings,
  onExportData,
  onSearch,
  onLogout,
}: {
  section: VaultNavSection;
  unreadCount: number;
  sharingPendingCount?: number;
  featureFlags?: VaultFeatureFlags;
  collections: readonly DecryptedCollection[];
  legacyCollections: readonly string[];
  selectedCollectionId: string | undefined;
  selectedLegacyCollection: string | undefined;
  onSelectCollection: (collectionId: string | undefined) => void;
  onSelectLegacyCollection: (name: string) => void;
  onCreateCollection: () => void;
  onShareCollection?: (collection: DecryptedCollection) => void;
  onEditCollection?: (collection: DecryptedCollection) => void;
  onDeleteCollection?: (collection: DecryptedCollection) => void;
  onEditLegacyCollection?: (name: string) => void;
  onDeleteLegacyCollection?: (name: string) => void;
  mobileOpen: boolean;
  email: string | undefined;
  cloud: boolean;
  onNavigate: (section: VaultNavSection) => void;
  onOpenAccountSettings?: () => void;
  onExportData?: () => void;
  onSearch: () => void;
  onLogout: () => void;
}) {
  const sharingEnabled = featureFlags?.sharingCenter !== false;
  const toolNavItems = sharingEnabled
    ? baseToolNavItems
    : baseToolNavItems.filter((item) => item.id !== "sharing");

  return (
    <aside className={cn("vault-sidebar", mobileOpen && "vault-sidebar--open")}>
      <div className="vault-sidebar-content">
        <ActionPopover
          label="Vault account"
          alignStart
          matchTriggerWidth
          className="vault-account-trigger"
          trigger={
            <>
              <span className="vault-account-avatar" aria-hidden="true">
                <VaultPersonalInfoIcon className="size-4" />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium leading-tight text-fg">
                  Vault
                </span>
                <span
                  className="mt-0.5 block truncate text-xs leading-tight text-muted"
                  title={email}
                >
                  {email ?? (cloud ? "Cloud vault" : "Local vault")}
                </span>
              </span>
              <ChevronDown
                className="vault-account-chevron size-4 shrink-0 text-icon-secondary"
                aria-hidden="true"
              />
            </>
          }
        >
          <button
            type="button"
            className="pl-popover-item"
            onClick={() =>
              onOpenAccountSettings
                ? onOpenAccountSettings()
                : onNavigate("settings")
            }
          >
            <VaultPersonalInfoIcon
              className="size-4 shrink-0 text-icon-secondary"
              aria-hidden="true"
            />
            <span>Account Settings</span>
          </button>
          {onExportData && (
            <button
              type="button"
              className="pl-popover-item"
              onClick={onExportData}
            >
              <Download
                className="size-4 shrink-0 text-icon-secondary"
                aria-hidden="true"
              />
              <span>Export data</span>
            </button>
          )}
          <hr className="pl-popover-separator" />
          <button
            type="button"
            className="pl-popover-item text-danger-text"
            onClick={onLogout}
          >
            <LogOut className="size-4 shrink-0" aria-hidden="true" />
            <span>Log Out</span>
          </button>
        </ActionPopover>

        <nav aria-label="Vault" className="vault-navigation">
          <div className="vault-nav-group">
            <button
              type="button"
              className="vault-nav-item"
              onClick={onSearch}
              aria-keyshortcuts="Control+K Meta+K /"
            >
              <VaultSearchIcon aria-hidden="true" />
              <span className="flex-1">Search</span>
              <kbd className="text-xs text-muted-label" aria-hidden="true">
                /
              </kbd>
            </button>

            <button
              type="button"
              className="vault-nav-item"
              aria-current={section === "notifications" ? "page" : undefined}
              onClick={() => onNavigate("notifications")}
            >
              <VaultBellIcon aria-hidden="true" />
              <span className="flex-1">Notifications</span>
              {unreadCount > 0 && (
                <span className="vault-nav-indicator">
                  <span
                    className="vault-nav-indicator-dot"
                    aria-hidden="true"
                  />
                  <span>{unreadCount}</span>
                </span>
              )}
            </button>
          </div>

          <div className="vault-nav-group">
            {vaultNavItems.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                className="vault-nav-item"
                aria-current={
                  !selectedLegacyCollection &&
                  !selectedCollectionId &&
                  section === id
                    ? "page"
                    : undefined
                }
                onClick={() => onNavigate(id)}
              >
                <Icon aria-hidden="true" />
                <span className="truncate">{label}</span>
              </button>
            ))}
          </div>

          <div className="vault-nav-group">
            <p className="pl-section-label">Tools</p>
            {toolNavItems.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                className="vault-nav-item"
                aria-current={
                  !selectedLegacyCollection &&
                  !selectedCollectionId &&
                  section === id
                    ? "page"
                    : undefined
                }
                title={
                  id === "sharing" && sharingPendingCount > 0
                    ? `${sharingPendingCount} pending invitation${sharingPendingCount === 1 ? "" : "s"}`
                    : undefined
                }
                onClick={() => onNavigate(id)}
              >
                <Icon aria-hidden="true" />
                <span
                  className={cn(
                    "truncate",
                    id === "sharing" && sharingPendingCount > 0 && "flex-1",
                  )}
                >
                  {label}
                </span>
                {id === "sharing" && sharingPendingCount > 0 && (
                  <span className="vault-nav-indicator" aria-hidden="true">
                    <span className="vault-nav-indicator-dot" />
                    <span>{sharingPendingCount}</span>
                  </span>
                )}
              </button>
            ))}
          </div>

          <div className="vault-nav-group">
            <p className="pl-section-label">Collections</p>
            <div className="vault-nav-row">
              <button
                type="button"
                className="vault-nav-item"
                aria-current={
                  section === "collections" && !selectedCollectionId
                    ? "page"
                    : undefined
                }
                onClick={() => onSelectCollection(undefined)}
              >
                <VaultAllCollectionsIcon aria-hidden="true" />
                <span className="truncate">All collections</span>
              </button>
              <button
                type="button"
                className="vault-nav-action-btn"
                aria-label="Create collection"
                title="Create collection"
                onClick={onCreateCollection}
              >
                <Plus className="size-4" aria-hidden="true" />
              </button>
            </div>
            {collections.map((col) => (
              <div key={col.itemId} className="vault-nav-row">
                <button
                  type="button"
                  className="vault-nav-item"
                  aria-current={
                    section === "collections" &&
                    selectedCollectionId === col.itemId
                      ? "page"
                      : undefined
                  }
                  onClick={() => onSelectCollection(col.itemId)}
                  title={col.plaintext.title}
                >
                  <VaultCollectionIcon aria-hidden="true" />
                  <span className="truncate">{col.plaintext.title}</span>
                </button>
                {(onShareCollection || onEditCollection || onDeleteCollection) && (
                  <ActionPopover
                    label={`Actions for ${col.plaintext.title}`}
                    className="vault-nav-action-btn"
                    trigger={
                      <MoreHorizontal className="size-4" aria-hidden="true" />
                    }
                  >
                    {onShareCollection && (
                      <button
                        type="button"
                        className="pl-popover-item"
                        onClick={() => onShareCollection(col)}
                      >
                        <UserPlus
                          className="size-4 shrink-0 text-icon-secondary"
                          aria-hidden="true"
                        />
                        <span>Share</span>
                      </button>
                    )}
                    {onEditCollection && (
                      <button
                        type="button"
                        className="pl-popover-item"
                        onClick={() => onEditCollection(col)}
                      >
                        <Pencil
                          className="size-4 shrink-0 text-icon-secondary"
                          aria-hidden="true"
                        />
                        <span>Edit</span>
                      </button>
                    )}
                    {onDeleteCollection && (
                      <button
                        type="button"
                        className="pl-popover-item text-danger-text"
                        onClick={() => onDeleteCollection(col)}
                      >
                        <Trash2
                          className="size-4 shrink-0"
                          aria-hidden="true"
                        />
                        <span>Delete</span>
                      </button>
                    )}
                  </ActionPopover>
                )}
              </div>
            ))}
            {legacyCollections.map((name) => (
              <div key={`legacy-${name}`} className="vault-nav-row">
                <button
                  type="button"
                  className="vault-nav-item"
                  aria-current={
                    selectedLegacyCollection === name ? "page" : undefined
                  }
                  onClick={() => onSelectLegacyCollection(name)}
                  title={name}
                >
                  <VaultCollectionIcon aria-hidden="true" />
                  <span className="truncate">{name}</span>
                </button>
                {(onEditLegacyCollection || onDeleteLegacyCollection) && (
                  <ActionPopover
                    label={`Actions for ${name}`}
                    className="vault-nav-action-btn"
                    trigger={
                      <MoreHorizontal className="size-4" aria-hidden="true" />
                    }
                  >
                    {onEditLegacyCollection && (
                      <button
                        type="button"
                        className="pl-popover-item"
                        onClick={() => onEditLegacyCollection(name)}
                      >
                        <Pencil
                          className="size-4 shrink-0 text-icon-secondary"
                          aria-hidden="true"
                        />
                        <span>Edit</span>
                      </button>
                    )}
                    {onDeleteLegacyCollection && (
                      <button
                        type="button"
                        className="pl-popover-item text-danger-text"
                        onClick={() => onDeleteLegacyCollection(name)}
                      >
                        <Trash2
                          className="size-4 shrink-0"
                          aria-hidden="true"
                        />
                        <span>Delete</span>
                      </button>
                    )}
                  </ActionPopover>
                )}
              </div>
            ))}
          </div>

          <div className="vault-nav-group mt-auto pt-2">
            <button
              type="button"
              className="vault-nav-item"
              aria-current={
                !selectedLegacyCollection &&
                !selectedCollectionId &&
                section === "settings"
                  ? "page"
                  : undefined
              }
              onClick={() => onNavigate("settings")}
            >
              <VaultSettingsIcon aria-hidden="true" />
              <span className="truncate">Settings</span>
            </button>
          </div>
        </nav>
      </div>
    </aside>
  );
}
