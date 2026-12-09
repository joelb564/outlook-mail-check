import type { Pixels } from './checks/qr';

/** Large pictures are shrunk to this before looking for a QR code. */
const MAX_SIDE = 1600;

/**
 * Turn PNG, JPEG or GIF bytes into raw pixels using the browser's own image
 * decoder, off-screen. The picture is never added to the page. Only called
 * for those three formats, never for SVG or anything that can carry code.
 */
export async function decodeImage(bytes: Uint8Array): Promise<Pixels | null> {
  if (typeof createImageBitmap !== 'function') return null;
  const bitmap = await createImageBitmap(new Blob([bytes as BlobPart]));
  try {
    const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
    const width = Math.max(1, Math.round(bitmap.width * scale));
    const height = Math.max(1, Math.round(bitmap.height * scale));
    const canvas =
      typeof OffscreenCanvas !== 'undefined'
        ? new OffscreenCanvas(width, height)
        : Object.assign(document.createElement('canvas'), { width, height });
    const context = canvas.getContext('2d', { willReadFrequently: true }) as
      | CanvasRenderingContext2D
      | OffscreenCanvasRenderingContext2D
      | null;
    if (!context) return null;
    context.drawImage(bitmap, 0, 0, width, height);
    const image = context.getImageData(0, 0, width, height);
    return { data: image.data, width, height };
  } finally {
    bitmap.close();
  }
}
