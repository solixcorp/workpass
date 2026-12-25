import { useEffect, useState } from 'react'
import { thisBrowser } from '@/lib/approval-place'
import { iphoneChoices, readDevice } from '@/lib/device-hint'
import { deviceModel } from '../../../../../src/users/device-model'

/** An iPhone whose owner does not know which: the name it has without a model. */
export const UNSURE = 'iPhone'

/**
 * The name the device is registered under: the model, where the browser tells it. An iPhone does not, so its owner
 * picks it from those with this screen. `choices` is null when there is nothing to pick, undefined while reading.
 */
export function useDeviceModel() {
  const [here] = useState(() => thisBrowser())
  const [model, setModel] = useState('')
  const [choices, setChoices] = useState<string[] | null>()
  useEffect(() => {
    let live = true
    void readDevice().then((hint) => {
      if (!live) return
      const names = here.os === 'ios' ? iphoneChoices(hint) : []
      const asks = names.length > 1
      setChoices(asks ? names : null)
      setModel(asks ? (hint.picked && names.includes(hint.picked) ? hint.picked : '') : deviceModel(navigator.userAgent, hint))
    })
    return () => { live = false }
  }, [here])
  return { model, setModel, choices, setChoices }
}

