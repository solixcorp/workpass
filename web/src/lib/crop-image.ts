/** Side of the square JPEG the browser uploads, in pixels. */
export const PICTURE_SIZE = 512

/** Largest file the picker opens. The upload is the small cropped JPEG, not this file. */
export const PICTURE_PICK_MAX_BYTES = 15 * 1024 * 1024

const JPEG_QUALITY = 0.9

/** The part of the image to keep, as percentages of its width and height. */
export type CropArea = { x: number; y: number; width: number; height: number }

const decode = (file: Blob) => createImageBitmap(file, { imageOrientation: 'from-image' })

/** Whether the browser can decode the file as an image. */
export async function canOpenPicture(file: Blob): Promise<boolean> {
  try {
    const bitmap = await decode(file)
    bitmap.close()
    return true
  } catch {
    return false
  }
}

/** A `data:` URL for the cropper: the page's CSP allows `data:` images and not `blob:`, so no object URL is made. */
export function readPictureAsDataUrl(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => (typeof reader.result === 'string' ? resolve(reader.result) : reject(new Error('read')))
    reader.onerror = () => reject(reader.error ?? new Error('read'))
    reader.readAsDataURL(file)
  })
}

const clamp = (value: number, min: number, max: number) => Math.min(Math.max(value, min), max)

/** Crops the chosen area into a white-backed 512 by 512 JPEG. Metadata is dropped by the re-encoding. */
export async function cropToSquareJpeg(file: Blob, area: CropArea): Promise<Blob> {
  const bitmap = await decode(file)
  try {
    const canvas = document.createElement('canvas')
    canvas.width = PICTURE_SIZE
    canvas.height = PICTURE_SIZE
    const context = canvas.getContext('2d')
    if (!context) throw new Error('canvas')
    context.fillStyle = '#ffffff'
    context.fillRect(0, 0, PICTURE_SIZE, PICTURE_SIZE)
    context.imageSmoothingQuality = 'high'
    const x = clamp((area.x / 100) * bitmap.width, 0, bitmap.width - 1)
    const y = clamp((area.y / 100) * bitmap.height, 0, bitmap.height - 1)
    const width = clamp((area.width / 100) * bitmap.width, 1, bitmap.width - x)
    const height = clamp((area.height / 100) * bitmap.height, 1, bitmap.height - y)
    context.drawImage(bitmap, x, y, width, height, 0, 0, PICTURE_SIZE, PICTURE_SIZE)
    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/jpeg', JPEG_QUALITY))
    if (!blob) throw new Error('encode')
    return blob
  } finally {
    bitmap.close()
  }
}
