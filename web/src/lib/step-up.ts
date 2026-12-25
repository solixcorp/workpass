export type StepUpMethodUi = {
  key: 'totp' | 'sms' | 'email' | 'backup_code' | 'hotp' | 'duo_push' | 'passkey' | 'workpass_push'
  label: string
  description?: string
  /** The method is visible but cannot be used. This reason replaces its description. */
  unavailable?: string
  fieldLabel: string
  input: 'otp6' | 'text' | 'push' | 'passkey' | 'number'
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
