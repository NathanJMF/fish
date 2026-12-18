import { PNG } from 'pngjs';
import type { RedactionRect } from '@fish/protocol';

export interface RgbaColor {
  r: number;
  g: number;
  b: number;
  a: number;
}

export interface ViewportScaleOptions {
  /** CSS layout viewport width (`layoutViewport.clientWidth` / `cssLayoutViewport.clientWidth`). */
  layoutWidth?: number;
  /** CSS layout viewport height (`layoutViewport.clientHeight` / `cssLayoutViewport.clientHeight`). */
  layoutHeight?: number;
  /** Optional fallback DPI scale factor if `layoutWidth`/`layoutHeight` are omitted. */
  deviceScaleFactor?: number;
}

export interface MaskPaintOptions extends ViewportScaleOptions {
  /** Margin added around each redaction rect in CSS pixels (default: `4`). */
  paddingCssPx?: number;
  /** Opaque RGBA fill color (alpha is always forced to `255` for zero-leak masking). */
  color?: RgbaColor;
}

export interface SomBox {
  ref: string;
  x: number;
  y: number;
  width: number;
  height: number;
  role?: string;
}

export interface SomPaintOptions extends ViewportScaleOptions {
  /** Border thickness in CSS pixels (default: `2`). */
  borderCssPx?: number;
  /** Bounding box border color (default: high-contrast vivid orange `#ff5a1f`). */
  borderColor?: RgbaColor;
  /** Badge background fill color (default: near-black `#111827`). */
  badgeBgColor?: RgbaColor;
  /** Badge label glyph color (default: crisp white `#ffffff`). */
  badgeTextColor?: RgbaColor;
}

export const DEFAULT_MASK_COLOR: Readonly<RgbaColor> = Object.freeze({
  r: 15,
  g: 23,
  b: 42,
  a: 255,
});

export const DEFAULT_SOM_BORDER_COLOR: Readonly<RgbaColor> = Object.freeze({
  r: 255,
  g: 90,
  b: 31,
  a: 255,
});

export const DEFAULT_SOM_BADGE_BG_COLOR: Readonly<RgbaColor> = Object.freeze({
  r: 17,
  g: 24,
  b: 39,
  a: 255,
});

export const DEFAULT_SOM_BADGE_TEXT_COLOR: Readonly<RgbaColor> = Object.freeze({
  r: 255,
  g: 255,
  b: 255,
  a: 255,
});

/**
 * 5x7 monochrome bitmap glyphs for rendering crisp `@eN` / `@f1e4` Set-of-Mark badges
 * purely in Main Process with zero native font or page JS dependencies.
 */
const GLYPH_5X7: Readonly<Record<string, readonly string[]>> = {
  '@': [
    '01110',
    '10001',
    '10111',
    '10101',
    '10111',
    '10000',
    '01111',
  ],
  '0': [
    '01110',
    '10001',
    '10011',
    '10101',
    '11001',
    '10001',
    '01110',
  ],
  '1': [
    '00100',
    '01100',
    '00100',
    '00100',
    '00100',
    '00100',
    '01110',
  ],
  '2': [
    '01110',
    '10001',
    '00001',
    '00110',
    '01000',
    '10000',
    '11111',
  ],
  '3': [
    '11110',
    '00001',
    '00001',
    '01110',
    '00001',
    '00001',
    '11110',
  ],
  '4': [
    '00010',
    '00110',
    '01010',
    '10010',
    '11111',
    '00010',
    '00010',
  ],
  '5': [
    '11111',
    '10000',
    '11110',
    '00001',
    '00001',
    '10001',
    '01110',
  ],
  '6': [
    '01110',
    '10000',
    '11110',
    '10001',
    '10001',
    '10001',
    '01110',
  ],
  '7': [
    '11111',
    '00001',
    '00010',
    '00100',
    '01000',
    '01000',
    '01000',
  ],
  '8': [
    '01110',
    '10001',
    '10001',
    '01110',
    '10001',
    '10001',
    '01110',
  ],
  '9': [
    '01110',
    '10001',
    '10001',
    '01111',
    '00001',
    '00001',
    '01110',
  ],
  e: [
    '00000',
    '00000',
    '01110',
    '10001',
    '11111',
    '10000',
    '01111',
  ],
  E: [
    '11111',
    '10000',
    '10000',
    '11110',
    '10000',
    '10000',
    '11111',
  ],
  f: [
    '00110',
    '01001',
    '01000',
    '11110',
    '01000',
    '01000',
    '01000',
  ],
  F: [
    '11111',
    '10000',
    '10000',
    '11110',
    '10000',
    '10000',
    '10000',
  ],
  '-': [
    '00000',
    '00000',
    '00000',
    '11111',
    '00000',
    '00000',
    '00000',
  ],
  '?': [
    '01110',
    '10001',
    '00001',
    '00110',
    '00100',
    '00000',
    '00100',
  ],
};

function clampInt(value: number, min: number, max: number): number {
  if (value < min) return min;
  if (value > max) return max;
  return value;
}

/**
 * Computes exact bitmap-to-CSS pixel scale factors (`scaleX = pngWidth / layoutWidth`,
 * `scaleY = pngHeight / layoutHeight`) with fallback to `deviceScaleFactor` or `1`.
 */
export function computeDpiScale(
  pngWidth: number,
  pngHeight: number,
  options?: ViewportScaleOptions,
): { scaleX: number; scaleY: number } {
  const fallback =
    options?.deviceScaleFactor !== undefined &&
    Number.isFinite(options.deviceScaleFactor) &&
    options.deviceScaleFactor > 0
      ? options.deviceScaleFactor
      : 1;

  const scaleX =
    options?.layoutWidth !== undefined &&
    Number.isFinite(options.layoutWidth) &&
    options.layoutWidth > 0
      ? pngWidth / options.layoutWidth
      : fallback;

  const scaleY =
    options?.layoutHeight !== undefined &&
    Number.isFinite(options.layoutHeight) &&
    options.layoutHeight > 0
      ? pngHeight / options.layoutHeight
      : fallback;

  return { scaleX, scaleY };
}

function setPixelOpaque(
  png: PNG,
  x: number,
  y: number,
  color: Readonly<RgbaColor>,
): void {
  if (x < 0 || y < 0 || x >= png.width || y >= png.height) {
    return;
  }
  const idx = (png.width * y + x) << 2;
  png.data[idx] = color.r;
  png.data[idx + 1] = color.g;
  png.data[idx + 2] = color.b;
  png.data[idx + 3] = color.a;
}

function fillRectOpaque(
  png: PNG,
  x0: number,
  y0: number,
  x1: number,
  y1: number,
  color: Readonly<RgbaColor>,
): void {
  const startX = clampInt(x0, 0, png.width);
  const startY = clampInt(y0, 0, png.height);
  const endX = clampInt(x1, 0, png.width);
  const endY = clampInt(y1, 0, png.height);

  for (let y = startY; y < endY; y += 1) {
    let idx = (png.width * y + startX) << 2;
    for (let x = startX; x < endX; x += 1) {
      png.data[idx] = color.r;
      png.data[idx + 1] = color.g;
      png.data[idx + 2] = color.b;
      png.data[idx + 3] = color.a;
      idx += 4;
    }
  }
}

function drawRectBorder(
  png: PNG,
  x0: number,
  y0: number,
  x1: number,
  y1: number,
  thickness: number,
  color: Readonly<RgbaColor>,
): void {
  const t = Math.max(1, thickness);
  // Top edge
  fillRectOpaque(png, x0, y0, x1, Math.min(y1, y0 + t), color);
  // Bottom edge
  fillRectOpaque(png, x0, Math.max(y0, y1 - t), x1, y1, color);
  // Left edge
  fillRectOpaque(png, x0, y0, Math.min(x1, x0 + t), y1, color);
  // Right edge
  fillRectOpaque(png, Math.max(x0, x1 - t), y0, x1, y1, color);
}

function drawBitmapText(
  png: PNG,
  text: string,
  originX: number,
  originY: number,
  pixelScale: number,
  color: Readonly<RgbaColor>,
): void {
  const scale = Math.max(1, pixelScale);
  const charAdvance = 6 * scale; // 5px glyph + 1px kerning

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i] ?? '?';
    const glyph = GLYPH_5X7[ch] ?? GLYPH_5X7[ch.toLowerCase()] ?? GLYPH_5X7['?']!;
    const baseX = originX + i * charAdvance;

    for (let row = 0; row < glyph.length; row += 1) {
      const rowBits = glyph[row] ?? '';
      for (let col = 0; col < rowBits.length; col += 1) {
        if (rowBits[col] === '1') {
          const px = baseX + col * scale;
          const py = originY + row * scale;
          if (scale === 1) {
            setPixelOpaque(png, px, py, color);
          } else {
            fillRectOpaque(png, px, py, px + scale, py + scale, color);
          }
        }
      }
    }
  }
}

/**
 * Pure Main-Process PNG redaction compositor (`pngjs`).
 *
 * Paints solid opaque mask rectangles with `+4px` CSS padding at exact DPI-scaled
 * bitmap pixel coordinates (`scaleX = pngWidth / layoutWidth`, `scaleY = pngHeight / layoutHeight`).
 * Completely overwrites underlying RGBA pixels with alpha=255 (no blending).
 */
export function paintOpaqueMasks(
  pngBuffer: Buffer,
  rects: readonly RedactionRect[],
  options?: MaskPaintOptions,
): Buffer {
  if (rects.length === 0) {
    return pngBuffer;
  }

  const png = PNG.sync.read(pngBuffer);
  const { scaleX, scaleY } = computeDpiScale(png.width, png.height, options);
  const padCss = options?.paddingCssPx ?? 4;
  const padBitmapX = Math.max(padCss * scaleX, padCss);
  const padBitmapY = Math.max(padCss * scaleY, padCss);

  const maskColor: RgbaColor = {
    r: options?.color?.r ?? DEFAULT_MASK_COLOR.r,
    g: options?.color?.g ?? DEFAULT_MASK_COLOR.g,
    b: options?.color?.b ?? DEFAULT_MASK_COLOR.b,
    a: 255, // Enforce strict full opacity so secret pixels cannot bleed through.
  };

  for (const rect of rects) {
    if (
      !Number.isFinite(rect.x) ||
      !Number.isFinite(rect.y) ||
      !Number.isFinite(rect.width) ||
      !Number.isFinite(rect.height) ||
      rect.width <= 0 ||
      rect.height <= 0
    ) {
      continue;
    }

    const x0 = Math.floor(rect.x * scaleX - padBitmapX);
    const y0 = Math.floor(rect.y * scaleY - padBitmapY);
    const x1 = Math.ceil((rect.x + rect.width) * scaleX + padBitmapX);
    const y1 = Math.ceil((rect.y + rect.height) * scaleY + padBitmapY);

    fillRectOpaque(png, x0, y0, x1, y1, maskColor);
  }

  return PNG.sync.write(png);
}

/**
 * Pure Main-Process Set-of-Mark (SoM) PNG compositor (`pngjs`).
 *
 * Draws crisp high-contrast bounding boxes and `@eN` / `@f1e4` index badges
 * directly onto the PNG buffer AFTER redaction masks have been painted.
 * Zero page JS injection.
 */
export function paintSomBadges(
  pngBuffer: Buffer,
  boxes: readonly SomBox[],
  options?: SomPaintOptions,
): Buffer {
  if (boxes.length === 0) {
    return pngBuffer;
  }

  const png = PNG.sync.read(pngBuffer);
  const { scaleX, scaleY } = computeDpiScale(png.width, png.height, options);
  const avgScale = (scaleX + scaleY) / 2;
  const borderPx = Math.max(1, Math.round((options?.borderCssPx ?? 2) * avgScale));
  const glyphScale = Math.max(1, Math.round(avgScale));

  const borderColor: RgbaColor = {
    ...(options?.borderColor ?? DEFAULT_SOM_BORDER_COLOR),
    a: 255,
  };
  const badgeBgColor: RgbaColor = {
    ...(options?.badgeBgColor ?? DEFAULT_SOM_BADGE_BG_COLOR),
    a: 255,
  };
  const badgeTextColor: RgbaColor = {
    ...(options?.badgeTextColor ?? DEFAULT_SOM_BADGE_TEXT_COLOR),
    a: 255,
  };

  for (const box of boxes) {
    if (
      !Number.isFinite(box.x) ||
      !Number.isFinite(box.y) ||
      !Number.isFinite(box.width) ||
      !Number.isFinite(box.height) ||
      box.width <= 0 ||
      box.height <= 0
    ) {
      continue;
    }

    const x0 = clampInt(Math.round(box.x * scaleX), 0, png.width);
    const y0 = clampInt(Math.round(box.y * scaleY), 0, png.height);
    const x1 = clampInt(Math.round((box.x + box.width) * scaleX), 0, png.width);
    const y1 = clampInt(Math.round((box.y + box.height) * scaleY), 0, png.height);

    if (x1 <= x0 || y1 <= y0) {
      continue;
    }

    // 1. Crisp bounding box border.
    drawRectBorder(png, x0, y0, x1, y1, borderPx, borderColor);

    // 2. High-contrast @eN / @f1e4 pill badge at top-left (clamped to PNG bounds).
    const label = box.ref;
    const padX = 3 * glyphScale;
    const padY = 2 * glyphScale;
    const textWidth = Math.max(0, label.length * 6 * glyphScale - glyphScale);
    const textHeight = 7 * glyphScale;
    const badgeWidth = textWidth + padX * 2;
    const badgeHeight = textHeight + padY * 2;

    const badgeX0 = clampInt(x0, 0, Math.max(0, png.width - badgeWidth));
    const preferredY0 = y0 - badgeHeight >= 0 ? y0 - badgeHeight : y0;
    const badgeY0 = clampInt(preferredY0, 0, Math.max(0, png.height - badgeHeight));
    const badgeX1 = Math.min(png.width, badgeX0 + badgeWidth);
    const badgeY1 = Math.min(png.height, badgeY0 + badgeHeight);

    fillRectOpaque(png, badgeX0, badgeY0, badgeX1, badgeY1, badgeBgColor);
    drawRectBorder(png, badgeX0, badgeY0, badgeX1, badgeY1, Math.max(1, glyphScale), borderColor);
    drawBitmapText(
      png,
      label,
      badgeX0 + padX,
      badgeY0 + padY,
      glyphScale,
      badgeTextColor,
    );
  }

  return PNG.sync.write(png);
}
