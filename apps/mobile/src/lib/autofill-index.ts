import {
  buildRichIconUrl,
  isSafeRegistrableDomain,
  parseUrlInfo,
  vaultItemSubtitle,
} from "@passluma/vault-core";
import { entryTitle, isLoginItem, type MobileVaultEntry } from "./vault-helpers";

/**
 * Minimal non-secret projection safe to share with the iOS Autofill App Extension
 * (`ASCredentialProviderViewController`) and Android `AutofillService`.
 * Never includes passwords, TOTP secrets, notes, payment cards, or IDs.
 */
export type AutofillIndexEntry = {
  itemId: string;
  title: string;
  username: string;
  hosts: string[];
  hasTotp: boolean;
  subdomainOnly: boolean;
};

export type IosAutofillCategory =
  | "logins"
  | "passkeys"
  | "payments"
  | "personal"
  | "ids";

export type IosAutofillField = {
  label: string;
  /** Plaintext display value for non-secret fields, or empty string when `secretKey` is set. */
  value: string;
  /** When set, the extension reads the actual value from the shared Keychain (`<itemId>:<secretKey>`). */
  secretKey?: string;
};

/**
 * Non-secret iOS AutoFill catalog entry for picker UI
 * (`All Items`, `Logins`, `Payments`, `Personal Info`, `IDs`).
 * Never contains passwords, TOTP secrets, card/bank/ID numbers, CVV, or PINs (INV-07).
 */
export type IosAutofillCatalogEntry = {
  itemId: string;
  category: IosAutofillCategory;
  title: string;
  subtitle: string;
  email: string;
  username: string;
  website: string;
  hosts: string[];
  iconUrl?: string;
  isIpHost: boolean;
  hasTotp: boolean;
  subdomainOnly: boolean;
  favorite: boolean;
  lastUsedAt: number;
  fields: IosAutofillField[];
  /** Non-secret passkey routing metadata (private keys stay in Keychain only). */
  rpId?: string;
  credentialId?: string;
  userHandle?: string;
};

function extractHttpsHost(rawUrl: string): string | null {
  const info = parseUrlInfo(rawUrl);
  if (!info.valid || !info.origin || !info.origin.startsWith("https://")) {
    return null;
  }
  return info.hostname;
}

function extractCatalogHosts(rawUrl: string, subdomainOnly = false): string[] {
  const trimmed = rawUrl.trim();
  if (!trimmed) return [];
  const info = parseUrlInfo(trimmed);
  const host = info.hostname?.toLowerCase();
  if (!host) return [];
  const out = new Set<string>([host]);
  const bare = host.startsWith("www.") ? host.slice(4) : host;
  if (bare) out.add(bare);
  if (!subdomainOnly) {
    const parts = bare.split(".").filter(Boolean);
    if (parts.length > 2) {
      const root = parts.slice(-2).join(".");
      if (isSafeRegistrableDomain(root)) {
        out.add(root);
      }
    }
  }
  return Array.from(out);
}

export function buildAutofillIndex(
  entries: readonly MobileVaultEntry[],
): AutofillIndexEntry[] {
  const index: AutofillIndexEntry[] = [];
  for (const entry of entries) {
    if (entry.item.trashedAt || !isLoginItem(entry.item)) continue;
    const rawUrls = [entry.item.url, ...(entry.item.additionalUrls ?? [])];
    const hosts = Array.from(
      new Set(
        rawUrls
          .map((u) => extractHttpsHost(u))
          .filter((h): h is string => Boolean(h)),
      ),
    );
    if (hosts.length === 0) continue;

    const subdomainOnly = entry.item.custom.some(
      (f) => f.label === "_subdomainOnly" && f.value === "true",
    );

    index.push({
      itemId: entry.id,
      title: entry.item.title.trim() || hosts[0],
      username: entry.item.username || entry.item.email || "",
      hosts,
      hasTotp: Boolean(entry.item.totp),
      subdomainOnly,
    });
  }
  return index;
}

/**
 * Strictly matches HTTPS origins only (INV-08). Rejects HTTP, file, javascript,
 * and malformed URLs. Respects per-item `subdomainOnly` constraint.
 */
export function matchAutofillCandidates(
  index: readonly AutofillIndexEntry[],
  requestUrl: string,
): AutofillIndexEntry[] {
  const trimmed = requestUrl.trim();
  if (!trimmed.toLowerCase().startsWith("https://")) {
    return [];
  }
  let requestHost: string;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" || !parsed.hostname) return [];
    requestHost = parsed.hostname.toLowerCase();
  } catch {
    return [];
  }

    return index.filter((item) =>
    item.hosts.some((storedHost) => {
      if (requestHost === storedHost) return true;
      if (item.subdomainOnly) return false;
      // F-12: Never allow wildcard subdomain matching on public/private suffixes (e.g. github.io, co.uk)
      if (!isSafeRegistrableDomain(storedHost)) return false;
      return requestHost.endsWith(`.${storedHost}`);
    }),
  );
}

function isIpLikeHost(raw: string): boolean {
  const host = parseUrlInfo(raw).hostname || raw.trim().split(":")[0] || "";
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith("[");
}

function maskTail(raw: string): string {
  const digits = raw.replace(/\s+/g, "");
  if (digits.length <= 4) return digits;
  return `•••• ${digits.slice(-4)}`;
}

/**
 * Builds the non-secret iOS AutoFill catalog for browsing across
 * Logins, Payments, Personal Info, and IDs. All sensitive secrets stay in Keychain.
 */
export function buildIosAutofillCatalog(
  entries: readonly MobileVaultEntry[],
  options?: { showRichIcons?: boolean },
): IosAutofillCatalogEntry[] {
  const allowRichIcons = options?.showRichIcons !== false;
  const catalog: IosAutofillCatalogEntry[] = [];

  for (const entry of entries) {
    const item = entry.item;
    if (item.trashedAt) continue;

    const lastUsed =
      entry.lastUsedAt ??
      (item.lastUsedAt ? Date.parse(item.lastUsedAt) || 0 : 0);

    if (isLoginItem(item)) {
      const rawUrls = [item.url, ...(item.additionalUrls ?? [])];
      const subdomainOnly = item.custom.some(
        (f) => f.label === "_subdomainOnly" && f.value === "true",
      );
      const hosts = Array.from(
        new Set(
          rawUrls.flatMap((u) => extractCatalogHosts(u, subdomainOnly)),
        ),
      );
      const email = item.email?.trim() || "";
      const username = item.username.trim();
      const altUsername = item.alternateUsername?.trim() || "";
      const displayUser = email || username;
      const website = item.url.trim();
      const title = entryTitle(item);
      const iconUrl = allowRichIcons
        ? (buildRichIconUrl(website) ?? buildRichIconUrl(title))
        : undefined;

      const fields: IosAutofillField[] = [];
      if (email) {
        fields.push({ label: "Email", value: email });
      }
      if (username && username.toLowerCase() !== email.toLowerCase()) {
        fields.push({
          label: email ? "Username" : username.includes("@") ? "Email" : "Username",
          value: username,
        });
      }
      if (
        altUsername &&
        altUsername.toLowerCase() !== email.toLowerCase() &&
        altUsername.toLowerCase() !== username.toLowerCase()
      ) {
        fields.push({ label: "Alternate username", value: altUsername });
      }
      if (item.password) {
        fields.push({ label: "Password", value: "", secretKey: "password" });
      }
      if (item.totp) {
        fields.push({ label: "2FA Code", value: "", secretKey: "totp" });
      }
      if (website) {
        fields.push({ label: "Website", value: website });
      }

      catalog.push({
        itemId: entry.id,
        category: "logins",
        title,
        subtitle: displayUser || hosts[0] || "",
        email,
        username: displayUser,
        website,
        hosts,
        ...(iconUrl ? { iconUrl } : {}),
        isIpHost: isIpLikeHost(website || title),
        hasTotp: Boolean(item.totp),
        subdomainOnly,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
      continue;
    }

    if (item.type === "PASSKEY") {
      const rpId = item.rpId.trim().toLowerCase();
      if (!rpId || !item.credentialId) continue;
      const website = item.origin || `https://${rpId}`;
      const title = entryTitle(item) || item.rpName || rpId;
      const iconUrl = allowRichIcons
        ? (buildRichIconUrl(website) ?? buildRichIconUrl(rpId))
        : undefined;
      const displayUser = item.userName || item.userDisplayName || rpId;
      catalog.push({
        itemId: entry.id,
        category: "passkeys",
        title,
        subtitle: `Passkey · ${displayUser}`,
        email: item.userName.includes("@") ? item.userName : "",
        username: displayUser,
        website,
        hosts: [rpId],
        ...(iconUrl ? { iconUrl } : {}),
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields: [
          { label: "Passkey account", value: displayUser },
          { label: "Website", value: rpId },
        ],
        rpId,
        credentialId: item.credentialId,
        userHandle: item.userHandle,
      });
      continue;
    }

    if (item.type === "PAYMENT_CARD") {
      const fields: IosAutofillField[] = [];
      if (item.cardholderName) {
        fields.push({ label: "Cardholder name", value: item.cardholderName });
      }
      if (item.cardNumber) {
        fields.push({
          label: "Card number",
          value: maskTail(item.cardNumber),
          secretKey: "field:cardNumber",
        });
      }
      const exp = `${String(item.expirationMonth).padStart(2, "0")}/${String(item.expirationYear).slice(-2)}`;
      fields.push({ label: "Expiration date", value: exp });
      if (item.billingAddress) {
        fields.push({ label: "Billing address", value: item.billingAddress });
      }
      catalog.push({
        itemId: entry.id,
        category: "payments",
        title: entryTitle(item),
        subtitle: vaultItemSubtitle(item),
        email: "",
        username: item.cardholderName,
        website: "",
        hosts: [],
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
      continue;
    }

    if (item.type === "BANK_ACCOUNT") {
      const fields: IosAutofillField[] = [];
      if (item.accountHolderName) {
        fields.push({ label: "Account holder", value: item.accountHolderName });
      }
      if (item.bankName) {
        fields.push({ label: "Bank name", value: item.bankName });
      }
      if (item.accountNumber) {
        fields.push({
          label: "Account number",
          value: maskTail(item.accountNumber),
          secretKey: "field:accountNumber",
        });
      }
      if (item.ifsc) fields.push({ label: "IFSC", value: item.ifsc });
      if (item.swiftBic) fields.push({ label: "SWIFT / BIC", value: item.swiftBic });
      if (item.iban) {
        fields.push({
          label: "IBAN",
          value: maskTail(item.iban),
          secretKey: "field:iban",
        });
      }
      catalog.push({
        itemId: entry.id,
        category: "payments",
        title: entryTitle(item),
        subtitle: vaultItemSubtitle(item),
        email: "",
        username: item.accountHolderName,
        website: "",
        hosts: [],
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
      continue;
    }

    if (item.type === "UPI_ACCOUNT") {
      const fields: IosAutofillField[] = [];
      if (item.upiId) fields.push({ label: "UPI ID", value: item.upiId });
      if (item.accountName) fields.push({ label: "Account name", value: item.accountName });
      if (item.bankName) fields.push({ label: "Bank", value: item.bankName });
      catalog.push({
        itemId: entry.id,
        category: "payments",
        title: entryTitle(item),
        subtitle: vaultItemSubtitle(item),
        email: "",
        username: item.upiId,
        website: "",
        hosts: [],
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
      continue;
    }

    if (item.type === "PERSONAL_IDENTITY") {
      const fullName = [item.firstName, item.middleName, item.lastName]
        .filter(Boolean)
        .join(" ");
      const fields: IosAutofillField[] = [];
      if (fullName) fields.push({ label: "Full name", value: fullName });
      if (item.emails[0]) fields.push({ label: "Email", value: item.emails[0] });
      if (item.phones[0]) fields.push({ label: "Phone", value: item.phones[0] });
      if (item.company) fields.push({ label: "Company", value: item.company });
      if (item.residentialAddress) {
        fields.push({ label: "Address", value: item.residentialAddress });
      }
      if (item.city) fields.push({ label: "City", value: item.city });
      if (item.postalCode) fields.push({ label: "Postal code", value: item.postalCode });
      if (item.country) fields.push({ label: "Country", value: item.country });
      catalog.push({
        itemId: entry.id,
        category: "personal",
        title: entryTitle(item),
        subtitle: vaultItemSubtitle(item),
        email: item.emails[0] ?? "",
        username: fullName,
        website: item.website ?? "",
        hosts: [],
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
      continue;
    }

    if (item.type === "ADDRESS") {
      const fields: IosAutofillField[] = [];
      if (item.recipientName) fields.push({ label: "Name", value: item.recipientName });
      const street = [item.streetLine1, item.streetLine2].filter(Boolean).join(", ");
      if (street) fields.push({ label: "Street", value: street });
      if (item.city) fields.push({ label: "City", value: item.city });
      if (item.state) fields.push({ label: "State", value: item.state });
      if (item.postalCode) fields.push({ label: "Postal code", value: item.postalCode });
      if (item.country) fields.push({ label: "Country", value: item.country });
      if (item.phone) fields.push({ label: "Phone", value: item.phone });
      catalog.push({
        itemId: entry.id,
        category: "personal",
        title: entryTitle(item),
        subtitle: vaultItemSubtitle(item),
        email: "",
        username: item.recipientName ?? "",
        website: "",
        hosts: [],
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
      continue;
    }

    if (item.type === "GOVERNMENT_ID") {
      const fields: IosAutofillField[] = [];
      if (item.holderName) fields.push({ label: "Full name", value: item.holderName });
      if (item.documentNumber) {
        fields.push({
          label: "ID number",
          value: maskTail(item.documentNumber),
          secretKey: "field:documentNumber",
        });
      }
      if (item.issuingAuthority) {
        fields.push({ label: "Issuing authority", value: item.issuingAuthority });
      }
      if (item.country) fields.push({ label: "Country", value: item.country });
      if (item.expirationDate) {
        fields.push({ label: "Expiration date", value: item.expirationDate });
      }
      catalog.push({
        itemId: entry.id,
        category: "ids",
        title: entryTitle(item),
        subtitle: vaultItemSubtitle(item),
        email: "",
        username: item.holderName,
        website: "",
        hosts: [],
        isIpHost: false,
        hasTotp: false,
        subdomainOnly: false,
        favorite: Boolean(item.favorite),
        lastUsedAt: lastUsed,
        fields,
      });
    }
  }

  return catalog;
}
