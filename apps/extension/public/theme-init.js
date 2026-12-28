try {
  var saved = localStorage.getItem("passluma-color-scheme");
  var meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    if (saved === "light" || saved === "dark") {
      meta.setAttribute("content", saved);
    } else if (saved === "system") {
      meta.setAttribute("content", "light dark");
    }
  }
} catch {
  // Ignore blocked storage and fall back to default dark color-scheme.
}
