export type StepUpMethodUi = {
  key: 'totp' | 'sms' | 'email' | 'backup_code' | 'hotp' | 'duo_push' | 'passkey'
  label: string
  description?: string
  fieldLabel: string
  input: 'otp6' | 'text' | 'push' | 'passkey'
  send?: {
    label: string
    hint: string
    /** What the person types before a code is sent. The server compares it and never says what is on file. */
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
