/** Backup codes as a file to keep: plain text, or a one page PDF. Both are made in the browser. */

const NAME = 'workpass-backup-codes'
const NOTE = '코드는 한 번씩만 쓸 수 있어요. 새로 받으면 이전 코드는 못 써요.'

type Sheet = { codes: string[]; account: string | null; madeAt: string }

const heading = ({ account, madeAt }: Sheet) => ['WorkPass 백업 코드', ...(account ? [`계정: ${account}`] : []), `받은 때: ${madeAt}`, NOTE]

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  // Some browsers read the file after the click has returned.
  setTimeout(() => URL.revokeObjectURL(url), 30_000)
}

export function textOf(sheet: Sheet): string {
  return [...heading(sheet), '', ...sheet.codes, ''].join('\r\n')
}

export function saveText(sheet: Sheet) {
  // The mark tells older editors that this is UTF-8.
  save(new Blob(['\ufeff', textOf(sheet)], { type: 'text/plain;charset=utf-8' }), `${NAME}.txt`)
}

/** An A4 page (595 x 842 points) holding one picture. A picture, so Korean needs no font inside the file. */
export function pdfOf(jpeg: Uint8Array, width: number, height: number): Blob {
  const encoder = new TextEncoder()
  const parts: Uint8Array[] = []
  const offsets: number[] = []
  let length = 0
  const push = (data: string | Uint8Array) => {
    const bytes = typeof data === 'string' ? encoder.encode(data) : data
    parts.push(bytes)
    length += bytes.length
  }
  const object = (body: string, stream?: Uint8Array) => {
    offsets.push(length)
    push(`${offsets.length} 0 obj\n${body}\n`)
    if (stream) {
      push('stream\n')
      push(stream)
      push('\nendstream\n')
    }
    push('endobj\n')
  }
  const draw = encoder.encode('q 595 0 0 842 0 0 cm /Page Do Q')

  push('%PDF-1.4\n')
  object('<< /Type /Catalog /Pages 2 0 R >>')
  object('<< /Type /Pages /Kids [3 0 R] /Count 1 >>')
  object('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Page 4 0 R >> >> /Contents 5 0 R >>')
  object(`<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.length} >>`, jpeg)
  object(`<< /Length ${draw.length} >>`, draw)
  const table = length
  push(`xref\n0 ${offsets.length + 1}\n0000000000 65535 f \n${offsets.map((offset) => `${String(offset).padStart(10, '0')} 00000 n \n`).join('')}`)
  push(`trailer\n<< /Size ${offsets.length + 1} /Root 1 0 R >>\nstartxref\n${table}\n%%EOF\n`)
  return new Blob(parts as BlobPart[], { type: 'application/pdf' })
}

export async function savePdf(sheet: Sheet) {
  await document.fonts.ready
  const canvas = document.createElement('canvas')
  canvas.width = 1240
  canvas.height = 1754
  const draw = canvas.getContext('2d')
  if (!draw) throw new Error('No canvas')
  const sans = getComputedStyle(document.body).fontFamily
  draw.fillStyle = '#fff'
  draw.fillRect(0, 0, canvas.width, canvas.height)
  draw.fillStyle = '#111'
  draw.textBaseline = 'top'
  const [title, ...lines] = heading(sheet)
  draw.font = `600 56px ${sans}`
  draw.fillText(title!, 110, 130)
  draw.font = `28px ${sans}`
  lines.forEach((line, index) => draw.fillText(line, 110, 240 + index * 50, 1020))
  draw.font = '40px ui-monospace, Menlo, Consolas, monospace'
  // Two columns, read across as on the screen.
  sheet.codes.forEach((code, index) => draw.fillText(code, index % 2 ? 660 : 110, 460 + Math.floor(index / 2) * 80))
  const picture = await new Promise<Blob | null>((done) => canvas.toBlob(done, 'image/jpeg', 0.95))
  if (!picture) throw new Error('No picture')
  save(pdfOf(new Uint8Array(await picture.arrayBuffer()), canvas.width, canvas.height), `${NAME}.pdf`)
}
