import { useActionToast } from "../../components/action-toast";
import { useEffect, useState } from "react";
import { getCardExpiryStatus, parseUrlInfo } from "@passluma/vault-core";
import { Button, SiteAvatar, VaultItemIcon } from "@passluma/ui";
import {
  requestVault,
  type AutofillCardSummary,
} from "../../lib/vault-messages";

export function AutofillPanel({
  activeOrigin,
}: {
  activeOrigin: string | null;
}) {
  const [busy, setBusy] = useState(false);
  const [fillingCardId, setFillingCardId] = useState<string | null>(null);
  const showMessage = useActionToast();
  const [pausedOrigin, setPausedOrigin] = useState<string | null>(null);
  const [paymentProbe, setPaymentProbe] = useState<{
    origin: string;
    formSignature: string;
    cards: AutofillCardSummary[];
  } | null>(null);

  useEffect(() => {
    let active = true;
    void requestVault({ action: "inline-autofill-status" })
      .then((result) => {
        if (active && "pausedAutofillOrigin" in result)
          setPausedOrigin(result.pausedAutofillOrigin);
      })
      .catch(() => {});
    void requestVault({ action: "probe-form-autofill" })
      .then((result) => {
        if (
          active &&
          "formAutofill" in result &&
          result.formAutofill?.hasPaymentForm
        ) {
          setPaymentProbe({
            origin: result.formAutofill.origin,
            formSignature: result.formAutofill.formSignature,
            cards: result.cards,
          });
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [activeOrigin]);

  async function fillCard(card: AutofillCardSummary) {
    if (!paymentProbe) return;
    setFillingCardId(card.itemId);
    try {
      const result = await requestVault({
        action: "fill-payment-card",
        itemId: card.itemId,
        editToken: card.editToken,
        origin: paymentProbe.origin,
        formSignature: paymentProbe.formSignature,
      });
      if ("formFilled" in result && result.formFilled) {
        showMessage("Payment details filled. Enter security code manually.");
      } else {
        showMessage(
          "error" in result
            ? result.error
            : "Couldn’t fill the payment form. Refresh and try again.",
          "error",
        );
      }
    } catch {
      showMessage(
        "Couldn’t fill the payment form. Refresh and try again.",
        "error",
      );
    } finally {
      setFillingCardId(null);
    }
  }

  async function toggleAutofill(origin: string, pause: boolean) {
    setBusy(true);
    try {
      const result = await requestVault({
        action: pause ? "pause-inline-autofill" : "resume-inline-autofill",
        origin,
      });
      if ("pausedAutofillOrigin" in result) {
        setPausedOrigin(result.pausedAutofillOrigin);
        showMessage(
          pause ? "Autofill paused for this website." : "Autofill resumed.",
        );
      } else {
        showMessage(
          pause
            ? "Couldn’t pause autofill. Reopen PassLuma and try again."
            : "Couldn’t resume autofill. Reopen PassLuma and try again.",
          "error",
        );
      }
    } catch {
      showMessage(
        pause
          ? "Couldn’t pause autofill. Reopen PassLuma and try again."
          : "Couldn’t resume autofill. Reopen PassLuma and try again.",
        "error",
      );
    } finally {
      setBusy(false);
    }
  }

  const currentOrigin =
    pausedOrigin ??
    (activeOrigin?.startsWith("https://") ? activeOrigin : null);
  const currentHost = currentOrigin
    ? parseUrlInfo(currentOrigin).hostname.replace(/^www\./i, "")
    : null;

  return (
    <section aria-label="Autofill" className="space-y-3">
      {paymentProbe && !pausedOrigin && (
        <div className="pl-autofill-surface overflow-hidden">
          <div className="flex items-center justify-between px-4 pt-3 pb-2">
            <span className="pl-section-label">PAYMENT CARDS</span>
            <span className="text-[11.5px] text-muted">
              {paymentProbe.cards.length}{" "}
              {paymentProbe.cards.length === 1 ? "card" : "cards"}
            </span>
          </div>
          {paymentProbe.cards.length > 0 ? (
            <ul className="m-0 list-none p-0 pb-1.5">
              {paymentProbe.cards.map((card) => {
                const exp = getCardExpiryStatus(
                  card.expirationMonth,
                  card.expirationYear,
                );
                const expText = `${String(card.expirationMonth).padStart(2, "0")}/${String(card.expirationYear).slice(-2)}`;
                return (
                  <li
                    key={card.itemId}
                    className="flex items-center justify-between gap-2.5 px-4 py-2 hover:bg-[var(--picker-hover)]"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <VaultItemIcon type="PAYMENT_CARD" size="sm" />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-[13px] font-medium text-fg">
                            {card.title}
                          </span>
                          {exp.status === "expired" && (
                            <span className="rounded bg-danger-soft px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-danger-text">
                              Expired
                            </span>
                          )}
                        </div>
                        <p className="m-0 truncate text-[11.5px] text-muted">
                          {card.cardBrand ? `${card.cardBrand} · ` : ""}
                          {card.maskedNumber.slice(-9)} · {expText}
                        </p>
                      </div>
                    </div>
                    <Button
                      variant="primary"
                      size="sm"
                      disabled={fillingCardId !== null}
                      onClick={() => void fillCard(card)}
                    >
                      {fillingCardId === card.itemId ? "Filling…" : "Fill"}
                    </Button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="m-0 px-4 pb-3 text-[12.5px] text-muted">
              Payment form detected. Add a card in Payments to autofill here.
            </p>
          )}
        </div>
      )}

      <div className="pl-autofill-surface p-4 space-y-3">
        <div className="space-y-1">
          <h2 className="m-0 text-[14px] font-semibold text-heading">
            Pause autofill on this website
          </h2>
          <p className="m-0 text-[12.5px] leading-relaxed text-muted">
            {pausedOrigin
              ? "Autofill is paused on this website until you turn it back on."
              : "Pause autofill on this website until you turn it back on."}
          </p>
        </div>

        {currentOrigin && currentHost ? (
          <div className="flex items-center justify-between gap-2.5 rounded-lg bg-[var(--picker-hover)] px-3 py-2.5">
            <div className="flex min-w-0 items-center gap-2.5">
              <SiteAvatar title={currentHost} url={currentOrigin} size="sm" />
              <div className="min-w-0">
                <p className="m-0 truncate text-[13px] font-medium text-fg">
                  {currentHost}
                </p>
                <p className="m-0 text-[11.5px] text-muted">
                  {pausedOrigin ? "Autofill paused" : "Autofill active"}
                </p>
              </div>
            </div>
            {pausedOrigin ? (
              <Button
                variant="primary"
                size="sm"
                disabled={busy}
                onClick={() => void toggleAutofill(pausedOrigin, false)}
              >
                Resume
              </Button>
            ) : (
              <Button
                variant="neutral"
                size="sm"
                disabled={busy}
                onClick={() => void toggleAutofill(currentOrigin, true)}
              >
                Pause
              </Button>
            )}
          </div>
        ) : (
          <p className="m-0 text-xs text-muted">
            Open an HTTPS website to pause or resume autofill.
          </p>
        )}
      </div>
    </section>
  );
}
