import type { Pixels } from './checks/qr';

/** Large pictures are shrunk to this before looking for a QR code. */
const MAX_SIDE = 2400;

const MAX_FRAMES = 12;

function draw(source: CanvasImageSource, sourceWidth: number, sourceHeight: number): Pixels | null {
  const scale = Math.min(1, MAX_SIDE / Math.max(sourceWidth, sourceHeight));
  const width = Math.max(1, Math.round(sourceWidth * scale));
  const height = Math.max(1, Math.round(sourceHeight * scale));
  const canvas =
    typeof OffscreenCanvas !== 'undefined'
      ? new OffscreenCanvas(width, height)
      : Object.assign(document.createElement('canvas'), { width, height });
  const context = canvas.getContext('2d', { willReadFrequently: true }) as
    | CanvasRenderingContext2D
    | OffscreenCanvasRenderingContext2D
    | null;
  if (!context) return null;
  // Transparent areas would read as black; put the picture on white, as a mail reader does.
  context.fillStyle = '#ffffff';
  context.fillRect(0, 0, width, height);
  context.drawImage(source, 0, 0, width, height);
  const image = context.getImageData(0, 0, width, height);
  return { data: image.data, width, height };
}

/** Every frame of an animated GIF, where the browser can provide them. A code may sit on a later frame. */
async function gifFrames(bytes: Uint8Array): Promise<Pixels[] | null> {
  const Decoder = (globalThis as { ImageDecoder?: any }).ImageDecoder;
  if (!Decoder) return null;
  try {
    const decoder = new Decoder({ data: bytes, type: 'image/gif' });
    await decoder.tracks.ready;
    const count = Math.min(MAX_FRAMES, decoder.tracks.selectedTrack?.frameCount ?? 1);
    if (count <= 1) return null;
    const frames: Pixels[] = [];
    for (let index = 0; index < count; index++) {
      const { image } = await decoder.decode({ frameIndex: index });
      const pixels = draw(image, image.displayWidth, image.displayHeight);
      image.close();
      if (pixels) frames.push(pixels);
    }
    decoder.close();
    return frames;
  } catch {
    return null;
  }
}

/**
 * Turn PNG, JPEG, GIF, BMP or WebP bytes into raw pixels using the browser's
 * own image decoder, off-screen. The picture is never added to the page. Only
 * called for those formats, never for SVG or anything that can carry code.
 */
export async function decodeImage(bytes: Uint8Array): Promise<Pixels | Pixels[] | null> {
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) {
    const frames = await gifFrames(bytes);
    if (frames?.length) return frames;
  }
  if (typeof createImageBitmap !== 'function') return null;
  const bitmap = await createImageBitmap(new Blob([bytes as BlobPart]));
  try {
    return draw(bitmap, bitmap.width, bitmap.height);
  } finally {
    bitmap.close();
  }
}
