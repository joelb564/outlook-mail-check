import jsQR from 'jsqr';

export interface Pixels {
  data: Uint8ClampedArray;
  width: number;
  height: number;
}

/** The text stored in a QR code in this picture, or null if there is none. Nothing is contacted. */
export function readQr(pixels: Pixels): string | null {
  if (pixels.width < 21 || pixels.height < 21) return null;
  const code = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' });
  return code?.data ? code.data : null;
}
