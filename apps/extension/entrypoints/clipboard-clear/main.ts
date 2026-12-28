import { browser } from "wxt/browser";

function clearClipboardDocument() {
  const onCopy = (event: ClipboardEvent) => {
    event.clipboardData?.setData("text/plain", "");
    event.preventDefault();
  };
  document.addEventListener("copy", onCopy, { once: true });
  try {
    document.execCommand("copy");
  } finally {
    document.removeEventListener("copy", onCopy);
  }
}

browser.runtime.onMessage.addListener((message, sender, respond) => {
  if (
    sender?.id !== browser.runtime.id ||
    message?.passLumaOffscreenClearClipboard !== true
  ) {
    return;
  }
  try {
    clearClipboardDocument();
    respond({ ok: true });
  } catch {
    respond({ ok: false });
  }
});
