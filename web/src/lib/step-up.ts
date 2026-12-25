/** An approval device a request can be sent to. */
export type PushChoice = { id: string; label: string; kind: 'phone' | 'tablet' | 'computer' }

export type StepUpMethodUi = {
  key: 'totp' | 'sms' | 'email' | 'backup_code' | 'hotp' | 'duo_push' | 'passkey' | 'workpass_push'
  label: string
  description?: string
  /** The method is visible but cannot be used. This reason replaces its description. */
  unavailable?: string
  fieldLabel: string
  input: 'otp6' | 'text' | 'push' | 'passkey' | 'number'
  /** For an approval on a phone or tablet: each gets its own button. */
  devices?: PushChoice[]
  send?: {
    label: string
    hint: string
    /** The server compares this before sending a code. The SMS hint may show only the last two digits. */
    confirm?: { kind: 'last4' | 'email'; label: string }
    /** Shown over the code field once the code is on its way. */
    sent?: string
  }
}

/** Screen definition sent by the server for the second-factor challenge. */
export type StepUpUi = {
  title: string
  description: string
  submit: { label: string }
  methods: StepUpMethodUi[]
  /** False when phone approval cannot answer this challenge. */
  push?: boolean
  alternatives: Array<{ label: string; action: 'cancel' }>
  banner: {
    title: string
    description: string
    expiredDescription: string
    action: string
    dialogTitle: string
    dialogDescription: string
  }
  messages: { push_denied: string; invalid_code: string; rate_limited: string; record_failed: string }
}
