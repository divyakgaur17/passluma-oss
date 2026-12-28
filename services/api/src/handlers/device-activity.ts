import { clientSourceIp, header, type GatewayEvent } from "./gateway.js";

function platformFor(userAgent: string) {
  if (/iPhone|iPad/.test(userAgent)) return "iOS";
  if (/Android/.test(userAgent)) return "Android";
  if (/Windows/.test(userAgent)) return "Windows";
  if (/Macintosh/.test(userAgent)) return "macOS";
  if (/CrOS/.test(userAgent)) return "ChromeOS";
  if (/Linux/.test(userAgent)) return "Linux";
  return "Unknown platform";
}

export function deviceActivity(event: GatewayEvent, now: number) {
  const sourceIp = clientSourceIp(event);
  return {
    lastSessionAt: { S: new Date(now * 1000).toISOString() },
    devicePlatform: { S: platformFor(header(event, "user-agent") ?? "") },
    ...(sourceIp ? { lastSessionIp: { S: sourceIp } } : {}),
  };
}
