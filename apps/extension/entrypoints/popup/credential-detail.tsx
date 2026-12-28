import { useEffect, useState } from "react";
import {
  ArrowLeft,
  Check,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Pencil,
} from "lucide-react";
import { Button, SiteAvatar, buttonVariants, cn } from "@passluma/ui";
import { useLiveTotp } from "../../components/use-live-totp";
import type { DecryptedVaultItem } from "../../lib/vault-messages";

function safeExternalUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const candidate = /^[a-z][a-z0-9+.-]*:/i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "https:" || parsed.protocol === "http:"
      ? parsed.toString()
      : null;
  } catch {
    return null;
  }
}

export function PopupCredentialDetail({
  item,
  copiedId,
  onBack,
  onCopy,
}: {
  item: DecryptedVaultItem;
  copiedId: string;
  onBack: () => void;
  onCopy: (key: string, value: string, isSecret: boolean) => Promise<void>;
}) {
  const [showPassword, setShowPassword] = useState(false);
  const [revealedCustom, setRevealedCustom] = useState<Record<number, boolean>>(
    {},
  );
  const verification = useLiveTotp(item.plaintext.totp);

  useEffect(() => {
    setShowPassword(false);
    setRevealedCustom({});
  }, [item.itemId]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onBack();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onBack]);

  const email = item.plaintext.email?.trim() ?? "";
  const username = item.plaintext.username?.trim() ?? "";
  const alternateUsername = item.plaintext.alternateUsername?.trim() ?? "";
  const password = item.plaintext.password ?? "";
  const website = item.plaintext.url?.trim() ?? "";
  const notes = item.plaintext.notes?.trim() ?? "";
  const websiteHref = safeExternalUrl(website);
  const visibleCustomFields = item.plaintext.custom.filter(
    (field) =>
      !field.label.startsWith("_") &&
      (field.label.trim().length > 0 || field.value.trim().length > 0),
  );

  const primaryField: { label: string; value: string; copyKey: string } =
    email
      ? { label: "Email", value: email, copyKey: `${item.itemId}:user` }
      : username
        ? {
            label: username.includes("@") ? "Email" : "Username",
            value: username,
            copyKey: `${item.itemId}:user`,
          }
        : { label: "Email", value: "", copyKey: `${item.itemId}:user` };

  const secondaryUsername =
    email && username && username.toLowerCase() !== email.toLowerCase()
      ? username
      : "";
  const distinctAlternateUsername =
    alternateUsername &&
    alternateUsername.toLowerCase() !== email.toLowerCase() &&
    alternateUsername.toLowerCase() !== username.toLowerCase()
      ? alternateUsername
      : "";

  const pwKey = `${item.itemId}:pw`;
  const altUserKey = `${item.itemId}:alt-user`;
  const thirdUserKey = `${item.itemId}:third-user`;
  const totpKey = `${item.itemId}:totp`;
  const maskedPassword = password
    ? "•".repeat(Math.min(20, Math.max(8, password.length)))
    : "";

  return (
    <div className="flex flex-1 flex-col min-h-0">
      <div className="popup-detail-topbar">
        <Button
          size="icon"
          variant="ghost"
          aria-label="Back to logins"
          onClick={onBack}
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>

      <main className="flex-1 overflow-y-auto px-4 pb-4 min-h-0 space-y-4">
        <div className="flex items-center gap-3">
          <SiteAvatar
            title={item.plaintext.title}
            url={item.plaintext.url}
            size="md"
          />
          <h1 className="m-0 min-w-0 flex-1 break-words text-lg font-medium leading-snug text-heading">
            {item.plaintext.title}
          </h1>
          <a
            href={`vault.html#edit=${encodeURIComponent(item.itemId)}`}
            target="_blank"
            rel="noreferrer"
            aria-label={`Edit ${item.plaintext.title}`}
            className={buttonVariants({ variant: "ghost", size: "icon" })}
          >
            <Pencil className="h-4 w-4 text-accent-text" aria-hidden="true" />
          </a>
        </div>

        <section
          aria-label="Login details"
          className="pl-autofill-surface popup-detail-card"
        >
          <div className="popup-detail-row">
            <div className="min-w-0 flex-1">
              <p className="popup-detail-label">{primaryField.label}</p>
              <p className="popup-detail-value">
                {primaryField.value || "—"}
              </p>
            </div>
            {primaryField.value && (
              <Button
                size="icon"
                variant="ghost"
                aria-label={`Copy ${primaryField.label.toLowerCase()}`}
                onClick={() =>
                  void onCopy(primaryField.copyKey, primaryField.value, false)
                }
              >
                {copiedId === primaryField.copyKey ? (
                  <Check
                    className="h-4 w-4 text-success-text"
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="h-4 w-4 text-accent-text"
                    aria-hidden="true"
                  />
                )}
              </Button>
            )}
          </div>

          {secondaryUsername && (
            <div className="popup-detail-row">
              <div className="min-w-0 flex-1">
                <p className="popup-detail-label">Username</p>
                <p className="popup-detail-value">{secondaryUsername}</p>
              </div>
              <Button
                size="icon"
                variant="ghost"
                aria-label="Copy username"
                onClick={() =>
                  void onCopy(altUserKey, secondaryUsername, false)
                }
              >
                {copiedId === altUserKey ? (
                  <Check
                    className="h-4 w-4 text-success-text"
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="h-4 w-4 text-accent-text"
                    aria-hidden="true"
                  />
                )}
              </Button>
            </div>
          )}

          {distinctAlternateUsername && (
            <div className="popup-detail-row">
              <div className="min-w-0 flex-1">
                <p className="popup-detail-label">Alternate username</p>
                <p className="popup-detail-value">{distinctAlternateUsername}</p>
              </div>
              <Button
                size="icon"
                variant="ghost"
                aria-label="Copy alternate username"
                onClick={() =>
                  void onCopy(thirdUserKey, distinctAlternateUsername, false)
                }
              >
                {copiedId === thirdUserKey ? (
                  <Check
                    className="h-4 w-4 text-success-text"
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="h-4 w-4 text-accent-text"
                    aria-hidden="true"
                  />
                )}
              </Button>
            </div>
          )}

          <div className="popup-detail-row">
            <div className="min-w-0 flex-1">
              <p className="popup-detail-label">Password</p>
              <p
                className={cn(
                  "popup-detail-value",
                  showPassword ? "font-mono" : "tracking-[0.18em]",
                )}
              >
                {password ? (showPassword ? password : maskedPassword) : "—"}
              </p>
            </div>
            {password && (
              <div className="flex shrink-0 items-center gap-0.5">
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  aria-pressed={showPassword}
                  onClick={() => setShowPassword((prev) => !prev)}
                >
                  {showPassword ? (
                    <EyeOff
                      className="h-4 w-4 text-accent-text"
                      aria-hidden="true"
                    />
                  ) : (
                    <Eye
                      className="h-4 w-4 text-accent-text"
                      aria-hidden="true"
                    />
                  )}
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label="Copy password"
                  onClick={() => void onCopy(pwKey, password, true)}
                >
                  {copiedId === pwKey ? (
                    <Check
                      className="h-4 w-4 text-success-text"
                      aria-hidden="true"
                    />
                  ) : (
                    <Copy
                      className="h-4 w-4 text-accent-text"
                      aria-hidden="true"
                    />
                  )}
                </Button>
              </div>
            )}
          </div>

          {verification && (
            <div className="popup-detail-row">
              <div className="min-w-0 flex-1">
                <p className="popup-detail-label">Verification code</p>
                <p className="popup-detail-value font-mono tabular-nums">
                  {verification.code}
                </p>
              </div>
              <Button
                size="icon"
                variant="ghost"
                aria-label="Copy verification code"
                onClick={() => {
                  if (verification.expiresAt > Date.now()) {
                    void onCopy(totpKey, verification.code, true);
                  }
                }}
              >
                {copiedId === totpKey ? (
                  <Check
                    className="h-4 w-4 text-success-text"
                    aria-hidden="true"
                  />
                ) : (
                  <Copy
                    className="h-4 w-4 text-accent-text"
                    aria-hidden="true"
                  />
                )}
              </Button>
            </div>
          )}

          {visibleCustomFields.map((field, index) => {
            const fieldKey = `${item.itemId}:custom:${index}`;
            const isHidden = Boolean(field.hidden);
            const isRevealed = Boolean(revealedCustom[index]);
            const maskedValue = field.value
              ? "•".repeat(Math.min(20, Math.max(8, field.value.length)))
              : "—";
            return (
              <div className="popup-detail-row" key={fieldKey}>
                <div className="min-w-0 flex-1">
                  <p className="popup-detail-label">
                    {field.label || `Field ${index + 1}`}
                  </p>
                  <p
                    className={cn(
                      "popup-detail-value",
                      isHidden && !isRevealed && "tracking-[0.18em]",
                    )}
                  >
                    {field.value
                      ? isHidden && !isRevealed
                        ? maskedValue
                        : field.value
                      : "—"}
                  </p>
                </div>
                {field.value && (
                  <div className="flex shrink-0 items-center gap-0.5">
                    {isHidden && (
                      <Button
                        size="icon"
                        variant="ghost"
                        aria-label={
                          isRevealed
                            ? `Hide ${field.label || "field"}`
                            : `Show ${field.label || "field"}`
                        }
                        aria-pressed={isRevealed}
                        onClick={() =>
                          setRevealedCustom((prev) => ({
                            ...prev,
                            [index]: !prev[index],
                          }))
                        }
                      >
                        {isRevealed ? (
                          <EyeOff
                            className="h-4 w-4 text-accent-text"
                            aria-hidden="true"
                          />
                        ) : (
                          <Eye
                            className="h-4 w-4 text-accent-text"
                            aria-hidden="true"
                          />
                        )}
                      </Button>
                    )}
                    <Button
                      size="icon"
                      variant="ghost"
                      aria-label={`Copy ${field.label || "field"}`}
                      onClick={() =>
                        void onCopy(fieldKey, field.value, isHidden)
                      }
                    >
                      {copiedId === fieldKey ? (
                        <Check
                          className="h-4 w-4 text-success-text"
                          aria-hidden="true"
                        />
                      ) : (
                        <Copy
                          className="h-4 w-4 text-accent-text"
                          aria-hidden="true"
                        />
                      )}
                    </Button>
                  </div>
                )}
              </div>
            );
          })}

          {website && (
            <div className="popup-detail-row">
              <div className="min-w-0 flex-1">
                <p className="popup-detail-label">Website</p>
                <p className="popup-detail-value">{website}</p>
              </div>
              {websiteHref && (
                <a
                  href={websiteHref}
                  target="_blank"
                  rel="noreferrer"
                  aria-label="Open website"
                  className={buttonVariants({ variant: "ghost", size: "icon" })}
                >
                  <ExternalLink
                    className="h-4 w-4 text-accent-text"
                    aria-hidden="true"
                  />
                </a>
              )}
            </div>
          )}

          {notes && (
            <div className="popup-detail-row">
              <div className="min-w-0 flex-1">
                <p className="popup-detail-label">Note</p>
                <p className="popup-detail-value whitespace-pre-wrap">{notes}</p>
              </div>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
