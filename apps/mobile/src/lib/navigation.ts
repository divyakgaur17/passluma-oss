import { router, type Href } from "expo-router";

/**
 * Navigates back when history exists; otherwise replaces with `fallback`
 * to prevent Expo Router's unhandled `GO_BACK` error after `router.replace()`.
 */
export function safeGoBack(fallback: Href = "/(tabs)"): void {
  if (router.canGoBack()) {
    router.back();
  } else {
    router.replace(fallback);
  }
}
