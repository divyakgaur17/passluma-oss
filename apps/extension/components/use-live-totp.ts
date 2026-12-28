import { useEffect, useState } from "react";
import { generateTotp } from "@passluma/vault-core";

export function useLiveTotp(setup: string | undefined) {
  const [current, setCurrent] = useState<{
    setup: string;
    result: Awaited<ReturnType<typeof generateTotp>>;
  }>();
  useEffect(() => {
    if (!setup) return;
    const secret = setup;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      const result = await generateTotp(secret).catch(() => null);
      if (!active) return;
      setCurrent({ setup: secret, result });
      if (result)
        timer = setTimeout(
          () => void refresh(),
          Math.max(1, result.expiresAt - Date.now()),
        );
    }
    void refresh();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [setup]);
  return setup && current?.setup === setup ? current.result : undefined;
}
