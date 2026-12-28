import { browser } from "wxt/browser";
import "../styles/autofill-tokens.css";
import "./style.css";

const input = document.querySelector<HTMLInputElement>("#query")!;
const token = location.hash.slice(1);

async function connect(event: MessageEvent) {
  const { data, ports } = event;
  if (
    !token ||
    event.source !== parent ||
    !event.origin.startsWith("https://") ||
    data?.token !== token ||
    typeof data.query !== "string" ||
    !ports[0]
  )
    return;

  window.removeEventListener("message", connect);
  const port = ports[0];
  const origin = await browser.runtime
    .sendMessage({ passLumaClaimInlineSearch: token })
    .catch(() => undefined);
  if (origin !== event.origin) {
    port.close();
    return;
  }
  const theme = data.theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  document.body.dataset.theme = theme;
  input.value = data.query;
  input.disabled = false;
  input.addEventListener("input", () =>
    port.postMessage({ query: input.value }),
  );
  input.addEventListener("keydown", (event) => {
    if (
      !event.isTrusted ||
      !["Escape", "ArrowUp", "ArrowDown"].includes(event.key)
    )
      return;
    event.preventDefault();
    port.postMessage({ key: event.key });
  });
  port.onmessage = (msgEvent: MessageEvent) => {
    const req = msgEvent.data as
      | {
          loadAll?: boolean;
          query?: unknown;
          limit?: unknown;
          verification?: unknown;
        }
      | null
      | undefined;
    if (!req?.loadAll) return;
    void browser.runtime
      .sendMessage({
        passLumaInlineSearchAll: {
          query: typeof req.query === "string" ? req.query : "",
          limit: typeof req.limit === "number" ? req.limit : 25,
          verification: req.verification === true,
        },
      })
      .then((reply) => port.postMessage({ allResults: reply }))
      .catch(() => port.postMessage({ allResults: undefined }));
  };
  port.postMessage({ ready: true });
  input.focus({ preventScroll: true });
}

document.documentElement.classList.add("pl-autofill-theme");
document.body.classList.add("pl-autofill-theme");
window.addEventListener("message", connect);
