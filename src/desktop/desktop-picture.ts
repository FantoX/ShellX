import type { DesktopSize } from '../host/types';

type Area = [x: number, y: number, width: number, height: number];
type Cursor =
  | { kind: 'default' | 'hidden' }
  | { kind: 'image'; width: number; height: number; x: number; y: number };

export interface DesktopChanges {
  width: number;
  height: number;
  /** `null` if the mouse pointer stays as it is. */
  cursor: Cursor | null;
  areas: Array<{ area: Area; pixels: Uint8ClampedArray<ArrayBuffer> }>;
  cursorPixels: Uint8ClampedArray<ArrayBuffer>;
}

/** Reads what the host sends: the length of a description, the description, then the pixels. */
export function readChanges(bytes: ArrayBuffer): DesktopChanges {
  const start = 4 + new DataView(bytes).getUint32(0, true);
  const about = JSON.parse(new TextDecoder().decode(new Uint8Array(bytes, 4, start - 4))) as {
    width: number; height: number; cursor: Cursor | null; areas: Area[];
  };
  let at = start;
  const areas = about.areas.map((area) => {
    const pixels = new Uint8ClampedArray(bytes, at, area[2] * area[3] * 4);
    at += pixels.length;
    return { area, pixels };
  });
  return { ...about, areas, cursorPixels: new Uint8ClampedArray(bytes, at) };
}

/** How many CSS pixels one pixel of the remote desktop takes. It is never enlarged. */
export function pictureScale(box: { width: number; height: number }, picture: { width: number; height: number }, density: number): number {
  const scale = Math.min(1, box.width / picture.width, box.height / picture.height);
  // Exactly one pixel of the display looks sharp, a little more or less does not.
  const sharp = 1 / density;
  const fits = picture.width * sharp <= box.width + 1 && picture.height * sharp <= box.height + 1;
  return fits && Math.abs(scale * density - 1) < 0.01 ? sharp : scale;
}

/** The size that a desktop needs to fill this place, in pixels of the display. */
export function desktopSize(box: { width: number; height: number }, density: number): DesktopSize {
  const pixels = (length: number): number => Math.min(8192, Math.max(200, Math.floor(length * density)));
  return {
    // Windows only offers even widths.
    width: pixels(box.width) & ~1,
    height: pixels(box.height),
    scale: Math.min(500, Math.max(100, Math.round(density * 100)))
  };
}

export const desktopViewId = (tabId: string): string => `desktop-${tabId}`;

/** The size of a tab that is about to connect. It appears with the next drawing. */
export async function measureDesktop(tabId: string): Promise<DesktopSize | undefined> {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const view = document.getElementById(desktopViewId(tabId));
    if (view && view.clientWidth > 0) {
      return desktopSize({ width: view.clientWidth, height: view.clientHeight }, window.devicePixelRatio);
    }
    await new Promise((resolve) => window.setTimeout(resolve, 16));
  }
  return undefined;
}

/** Browsers do not accept larger mouse pointers. */
const largestCursor = 128;

/** Shows the pointer of the server as that of the page, so it moves without delay. */
export function showCursor(view: HTMLElement, { cursor, cursorPixels }: Pick<DesktopChanges, 'cursor' | 'cursorPixels'>, scale: number): void {
  if (cursor?.kind !== 'image') {
    view.style.cursor = cursor?.kind === 'hidden' ? 'none' : 'default';
    return;
  }
  const { width, height } = cursor;
  const image = document.createElement('canvas');
  image.width = width;
  image.height = height;
  const context = image.getContext('2d');
  if (!context || width === 0 || height === 0 || Math.max(width, height) * scale > largestCursor) {
    view.style.cursor = 'default';
    return;
  }
  context.putImageData(new ImageData(new Uint8ClampedArray(cursorPixels), width, height), 0, 0);
  const url = `url("${image.toDataURL()}")`;
  const spot = [cursor.x, cursor.y].map((at) => Math.round(at * scale)).join(' ');
  view.style.cursor = `${url} ${spot}, default`;
  // A browser that does not know this keeps the line above.
  if (scale !== 1) view.style.cursor = `image-set(${url} ${1 / scale}x) ${spot}, default`;
}
