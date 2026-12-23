/**
 * Shared pieces of the auto-submitting POST binding pages (SAML 2.0 and
 * WS-Federation). The page carries a bearer token, so it allows exactly one
 * script: the nonce'd submit below, never inline handlers.
 */

export function postPageNonce(): string {
  let binary = "";
  for (const byte of crypto.getRandomValues(new Uint8Array(16))) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Calls the prototype submit so a form control named or id'd "submit" (an
 * echoed value the relying party controls) cannot shadow the method.
 */
export function autoSubmitScript(nonce: string): string {
  return `<script nonce="${nonce}">HTMLFormElement.prototype.submit.call(document.forms[0]);</script>`;
}

export function postPageCsp(nonce: string, formOrigin: string): string {
  return `default-src 'none'; script-src 'nonce-${nonce}'; form-action ${formOrigin}; frame-ancestors 'none'; base-uri 'none'`;
}
