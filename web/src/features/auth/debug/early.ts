import { debugLink, debugOn } from './link'

/**
 * main.tsx loads this before everything else: the auth client keeps the `fetch` it finds when it is made,
 * so a later one would miss its requests. Nothing changes until the panel has put its server behind it.
 */
if (import.meta.env.DEV && debugOn()) {
  const real = window.fetch.bind(window)
  window.fetch = (input, init) => (debugLink.fetch ? debugLink.fetch(real, input, init) : real(input, init))
}
