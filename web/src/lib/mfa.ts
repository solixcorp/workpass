import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import type { StepUpUi } from '@/lib/step-up'

export type MfaMethodKey = 'totp' | 'otp' | 'hotp' | 'duo'

/** The enrollment screen as the server defines it. */
export type EnrollmentView = {
  title: string
  description: string
  required: boolean
  mustEnroll: boolean
  enabled: boolean
  passwordRequired: boolean
  passwordLabel: string
  verification: {
    required: boolean
    ui: StepUpUi
    blockedReason: string | null
    steps: { passwordOk: boolean; secondOk: boolean; secondMode: 'existing' | 'email' }
  }
  requiredNotice: string
  methods: Array<{
    key: MfaMethodKey
    label: string
    description: string
    state: 'enrolled' | 'available' | 'blocked' | 'unconfigured'
    stateLabel: string
    actions: Array<'enroll' | 'add' | 'remove'>
    /** How the list during sign-in shows it; absent for what cannot be set up there. */
    signIn?: { icon: 'totp' | 'sms' | 'email' | 'hotp'; label: string; description: string; proceed: string }
  }>
  signIn: { title: string; description: string; back: string }
  hotpTokens: Array<{ id: string; label: string; createdAt: string; verified: boolean }>
  backupCodes: { available: boolean; label: string; description: string }
  disable: { available: boolean; label: string; description: string; blockedReason?: string }
  labels: Record<string, string>
}

export const enrollmentKey = ['mfa', 'enrollment'] as const

export const enrollmentQuery = queryOptions({
  queryKey: enrollmentKey,
  queryFn: () => apiFetch<EnrollmentView>('/api/mfa/enrollment'),
  staleTime: 0,
})
