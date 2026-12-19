const PICTURE_PATH = /^\/profile-picture\/[0-9a-f]{32}$/

/**
 * The only place that turns a stored `image` value into something to show. It applies the backend's rule for a
 * recognized picture URL (http or https, no credentials, query or fragment, and a `/profile-picture/<key>` path on any
 * origin) and returns the same-origin path, or null for no picture or a foreign value.
 */
export function picturePath(image: unknown): string | null {
  if (typeof image !== 'string') return null
  let url: URL
  try {
    url = new URL(image)
  } catch {
    return null
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
  if (url.username || url.password || url.search || url.hash) return null
  return PICTURE_PATH.test(url.pathname) ? url.pathname : null
}
