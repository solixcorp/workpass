import { Hono } from "hono";
import type { Env } from "../env";

export const swaExtensionRoutes = new Hono<{ Bindings: Env }>();

function extensionFiles(env: Env) {
  const idpOrigin = new URL(env.AUTH_BASE_URL).origin;
  const manifest = {
    manifest_version: 3,
    name: "WorkPass SWA Autofill",
    version: "1.0.0",
    description: "Fills credentials stored in your WorkPass vault for enabled applications.",
    permissions: ["activeTab"],
    host_permissions: [`${idpOrigin}/*`, "https://*/*"],
    content_scripts: [{ matches: ["https://*/*"], js: ["content-script.js"], run_at: "document_idle" }],
  };
  // This file is intentionally standalone: it handles a launcher message and
  // a one-time URL fragment, then clears that fragment before making requests.
  const script = `(() => {
  const idpOrigin = ${JSON.stringify(idpOrigin)};
  const endpoint = idpOrigin + "/api/swa/autofill";
  const hash = location.hash;
  const match = hash.match(/(?:^#|&)wp_swa_grant=([^&]*)/);
  if (hash) history.replaceState(history.state, "", location.pathname + location.search);
  let busy = false;
  async function redeem(grantToken) {
    if (busy || typeof grantToken !== "string" || !grantToken) return;
    busy = true;
    try {
      const response = await fetch(endpoint, { method: "POST", credentials: "omit", cache: "no-store", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ grantToken }) });
      if (!response.ok) return;
      const payload = await response.json();
      if (payload.origin !== location.origin || !payload.selectors) return;
      const username = document.querySelector(payload.selectors.username);
      const password = document.querySelector(payload.selectors.password);
      if (!username || !password) return;
      const nativeSetter = (element, value) => {
        const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), "value");
        if (descriptor && descriptor.set) descriptor.set.call(element, value); else element.value = value;
        element.dispatchEvent(new Event("input", { bubbles: true }));
        element.dispatchEvent(new Event("change", { bubbles: true }));
      };
      nativeSetter(username, payload.username);
      nativeSetter(password, payload.password);
      if (payload.selectors.submit) {
        const submit = document.querySelector(payload.selectors.submit);
        if (submit) submit.click();
      }
    } catch (_) { /* A failed fill never retries a single-use grant. */ }
    finally { busy = false; }
  }
  if (match) { try { void redeem(decodeURIComponent(match[1])); } catch (_) {} }
  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== location.origin) return;
    const data = event.data;
    if (data && data.type === "workpass:swa-grant" && typeof data.grantToken === "string") void redeem(data.grantToken);
  });
})();\n`;
  return { manifest, script };
}

swaExtensionRoutes.get("/api/swa/extension/manifest.json", (c) => {
  const { manifest } = extensionFiles(c.env);
  c.header("Cache-Control", "no-store");
  c.header("Content-Type", "application/manifest+json; charset=utf-8");
  return c.body(JSON.stringify(manifest, null, 2));
});

swaExtensionRoutes.get("/api/swa/extension/content-script.js", (c) => {
  const { script } = extensionFiles(c.env);
  c.header("Cache-Control", "no-store");
  c.header("Content-Type", "text/javascript; charset=utf-8");
  c.header("Content-Security-Policy", "default-src 'none'; script-src 'self'");
  return c.body(script);
});
