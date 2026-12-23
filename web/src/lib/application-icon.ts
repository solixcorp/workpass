import { ApiError, apiFetch } from '@/lib/api'

/** Stores an app's logo. The form is encoded here because `apiFetch` would otherwise label the body as JSON. */
export async function uploadApplicationIcon(slug: string, file: File): Promise<void> {
  const form = new FormData()
  form.set('file', file)
  const encoded = new Response(form)
  await apiFetch(`/api/admin/applications/${slug}/icon`, {
    method: 'POST',
    headers: { 'Content-Type': encoded.headers.get('Content-Type')! },
    body: await encoded.blob(),
  })
}

export function iconErrorMessage(cause: unknown): string {
  return cause instanceof ApiError && cause.message.startsWith('The icon must be')
    ? '아이콘 파일을 확인하세요. PNG, JPEG, WebP, GIF, SVG만 되고 1MB 이하여야 해요.'
    : '아이콘을 올리지 못했어요.'
}
