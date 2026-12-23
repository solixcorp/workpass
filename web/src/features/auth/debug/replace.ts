/**
 * Puts `value` in place of a method of one of the browser's own objects (`navigator.credentials.get`).
 * Extensions such as password managers do the same and may lock theirs; then the whole object is stood in
 * for, with everything else passed on. False when that is locked too: the browser's own stays, and works.
 */
export function replaceMethod(owner: object, object: string, method: string, value: unknown): boolean {
  const target = (owner as Record<string, object>)[object]!
  const own = Object.getOwnPropertyDescriptor(target, method)
  if (own ? own.configurable : Object.isExtensible(target)) {
    Object.defineProperty(target, method, { configurable: true, writable: true, value })
    return true
  }
  if (own?.writable) {
    ;(target as Record<string, unknown>)[method] = value
    return true
  }
  const outer = Object.getOwnPropertyDescriptor(owner, object)
  if (outer ? !outer.configurable : !Object.isExtensible(owner)) return false
  // Not the object itself as the target: a proxy may not hide a locked property of its own target.
  const base = Object.create(Object.getPrototypeOf(target), { [method]: { configurable: true, writable: true, value } }) as object
  const stand = new Proxy(base, {
    get(_, name) {
      if (Object.hasOwn(base, name)) return (base as Record<PropertyKey, unknown>)[name]
      const found = (target as Record<PropertyKey, unknown>)[name]
      // The browser's methods refuse to run on anything but the real object.
      return typeof found === 'function' && name !== 'constructor' ? found.bind(target) : found
    },
  })
  Object.defineProperty(owner, object, { configurable: true, get: () => stand })
  return true
}
