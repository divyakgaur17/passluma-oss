import type { VaultResult } from "../vault-messages";
import type {
  BackgroundSender,
  DomainMessageHandler,
  MessageResponder,
} from "./types";

export type MessageRouterOptions = {
  runtimeId: string;
  handlers: readonly DomainMessageHandler[];
  handleVault: (
    rawRequest: unknown,
    page: string,
    fromToolbar: boolean,
  ) => Promise<VaultResult>;
};

export function createMessageRouter({
  runtimeId,
  handlers,
  handleVault,
}: MessageRouterOptions) {
  return (
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    message: any,
    sender: BackgroundSender,
    respond: MessageResponder,
  ): true | undefined => {
    if (!sender || sender.id !== runtimeId || !sender.url) return;
    for (const domainHandler of handlers) {
      const outcome = domainHandler(message, sender, respond);
      if (outcome === true) return true;
      if (outcome === "handled") return;
    }
    if (!message?.vault) {
      return;
    }
    const page = sender.url.split(/[?#]/, 1)[0] ?? "";
    void handleVault(message.vault, page, !sender.tab).then(respond, () =>
      respond({ error: "Couldn’t access the local vault." }),
    );
    return true;
  };
}
