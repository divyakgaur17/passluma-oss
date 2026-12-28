const MAX_ICON_BYTES = 256 * 1024;
const supportedType =
  /^image\/(?:png|x-png|jpeg|gif|webp|avif|ico|x-icon|vnd\.microsoft\.icon)$/i;

async function fetchIcon(url: URL): Promise<ImageBitmap | null> {
  try {
    const response = await fetch(url, {
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(2500),
    });
    const type = response.headers.get("content-type")?.split(";")[0]?.trim();
    if (!response.ok || !type || !supportedType.test(type) || !response.body)
      return null;
    const reader = response.body.getReader();
    const chunks: Uint8Array<ArrayBuffer>[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_ICON_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(new Uint8Array(value));
    }
    return await createImageBitmap(new Blob(chunks, { type }), {
      resizeWidth: 20,
      resizeHeight: 20,
      resizeQuality: "high",
    });
  } catch {
    return null;
  }
}

let cachedSiteIcon:
  { key: string; icon: Promise<ImageBitmap | null> } | undefined;

export function currentSiteIcon(): Promise<ImageBitmap | null> {
  const origin = location.origin;
  const icons = new Set<string>();
  for (const link of document.head?.querySelectorAll<HTMLLinkElement>(
    'link[rel~="icon" i]',
  ) ?? []) {
    try {
      const url = new URL(link.href);
      if (
        url.origin === origin &&
        !url.username &&
        !url.password &&
        !link.media
      ) {
        url.hash = "";
        icons.add(url.href);
        if (icons.size >= 3) break;
      }
    } catch {
      // Ignore invalid favicon declarations.
    }
  }
  icons.add(new URL("/favicon.ico", origin).href);
  const key = JSON.stringify([...icons]);
  if (cachedSiteIcon?.key === key) return cachedSiteIcon.icon;

  void cachedSiteIcon?.icon.then((icon) => icon?.close());
  const icon = (async () => {
    for (const path of icons) {
      const bitmap = await fetchIcon(new URL(path));
      if (bitmap) return bitmap;
    }
    return null;
  })();
  cachedSiteIcon = { key, icon };
  return icon;
}
