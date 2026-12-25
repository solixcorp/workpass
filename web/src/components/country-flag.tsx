import { useState, type ReactNode } from 'react'

/**
 * A country's flag, always beside its name, so it says nothing to a screen reader. A picture of our own
 * (public/flags) and not the emoji, which Windows shows as two letters. A code without one shows nothing.
 */
export function CountryFlag({ code }: { code: string | null | undefined }) {
  const [missing, setMissing] = useState<string | null>(null)
  if (!code || !/^[A-Za-z]{2}$/.test(code) || missing === code) return null
  return (
    <img
      src={`/flags/${code.toLowerCase()}.svg`}
      alt=""
      width={18}
      height={12}
      loading="lazy"
      className="mr-1.5 inline-block h-3 w-[18px] shrink-0 rounded-[2px] object-cover align-[-1px] ring-1 ring-black/10"
      onError={() => setMissing(code)}
    />
  )
}

/** A place with the flag of its country in front. */
export function Flagged({ code, children }: { code: string | null | undefined; children: ReactNode }) {
  return (
    <span>
      <CountryFlag code={code} />
      {children}
    </span>
  )
}
