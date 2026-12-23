export type StepUpMethodUi = {
  /** `workpass_push` never comes from the server: lib/push-challenge.ts adds it when the person has an approval device. */
  key: 'totp' | 'otp' | 'backup_code' | 'hotp' | 'duo_push' | 'passkey' | 'workpass_push'
  label: string
  description?: string
  fieldLabel: string
  input: 'otp6' | 'text' | 'push' | 'passkey' | 'number'
  send?: { label: string; hint: string }
}

/** Screen definition sent by the server for the second-factor challenge. */
export type StepUpUi = {
  title: string
  description: string
  submit: { label: string }
  methods: StepUpMethodUi[]
  /** Set here, not by the server. False: approving on another device would not satisfy this challenge. */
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
