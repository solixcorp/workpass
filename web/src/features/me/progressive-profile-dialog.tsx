import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'

type MissingField = { id: string; attributeKey: string; label: string; description: string; fieldType: 'text' | 'select'; options: string[]; required: boolean }
const profileKey = ['me', 'progressive-profile'] as const

export function ProgressiveProfileBannerOrDialog() {
  const client = useQueryClient()
  const query = useQuery({ queryKey: profileKey, queryFn: () => apiFetch<{ missingFields: MissingField[] }>('/api/me/progressive-profile'), retry: false })
  const fields = query.data?.missingFields ?? []
  const [values, setValues] = useState<Record<string, string>>({})
  const save = useMutation({
    mutationFn: () => apiFetch<{ missingFields: MissingField[] }>('/api/me/progressive-profile', { method: 'POST', body: JSON.stringify({ values }) }),
    onSuccess: async result => { setValues({}); await client.setQueryData(profileKey, result); if (!result.missingFields.length) toast.success('프로필 정보를 저장했어요.') },
    onError: () => toast.error('프로필 정보를 저장하지 못했어요. 잠시 후 다시 시도해 주세요.'),
  })
  if (query.error || query.isPending || fields.length === 0) return null
  return <Dialog open onOpenChange={() => undefined}><DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-lg"><DialogHeader><DialogTitle>프로필 정보를 입력해 주세요</DialogTitle><DialogDescription>조직에서 요청한 정보를 채우면 서비스 이용에 도움이 돼요.</DialogDescription></DialogHeader>
    <FieldGroup>{fields.map(field => <Field key={field.id}><FieldLabel htmlFor={`profile-${field.id}`}>{field.label}{field.required ? ' *' : ''}</FieldLabel>{field.fieldType === 'select' ? <select id={`profile-${field.id}`} className="h-9 rounded-md border border-input bg-background px-3 text-sm" required={field.required} value={values[field.attributeKey] ?? ''} onChange={event => setValues(current => ({ ...current, [field.attributeKey]: event.target.value }))}><option value="">선택해요</option>{field.options.map(option => <option key={option} value={option}>{option}</option>)}</select> : <Input id={`profile-${field.id}`} required={field.required} maxLength={512} value={values[field.attributeKey] ?? ''} onChange={event => setValues(current => ({ ...current, [field.attributeKey]: event.target.value }))} />} {field.description ? <p className="text-xs text-ink-2">{field.description}</p> : null}</Field>)}</FieldGroup>
    <DialogFooter><Button disabled={save.isPending || fields.some(field => field.required && !values[field.attributeKey]?.trim())} onClick={() => save.mutate()}>{save.isPending ? '저장하고 있어요…' : '저장하기'}</Button></DialogFooter>
  </DialogContent></Dialog>
}
