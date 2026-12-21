// Generates icons/icon{16,32,48,128}.png (blue rounded square with a white clock ring). No dependencies.
import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const outDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'icons');
mkdirSync(outDir, { recursive: true });

const CRC = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

function coverage(fn, x, y) { // 4x4 supersampling
  let n = 0;
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) if (fn(x + (i + 0.5) / 4, y + (j + 0.5) / 4)) n++;
  return n / 16;
}

function icon(size) {
  const s = size;
  const r = s * 0.22;
  const inSquare = (x, y) => {
    const cx = Math.min(Math.max(x, r), s - r);
    const cy = Math.min(Math.max(y, r), s - r);
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
  };
  const c = s / 2;
  const ro = s * 0.33, ri = s * 0.23, w = Math.max(1, s * 0.07);
  const inWhite = (x, y) => {
    const d = Math.hypot(x - c, y - c);
    const ring = d <= ro && d >= ri;
    const hand1 = Math.abs(x - c) <= w / 2 && y <= c + w / 2 && y >= c - ri * 0.8;
    const hand2 = Math.abs(y - c) <= w / 2 && x >= c - w / 2 && x <= c + ri * 0.6;
    return ring || hand1 || hand2;
  };
  const raw = Buffer.alloc((s * 4 + 1) * s);
  for (let y = 0; y < s; y++) {
    raw[y * (s * 4 + 1)] = 0;
    for (let x = 0; x < s; x++) {
      const a = coverage(inSquare, x, y);
      const wv = coverage(inWhite, x, y);
      const o = y * (s * 4 + 1) + 1 + x * 4;
      raw[o] = Math.round(0x1a + (255 - 0x1a) * wv);
      raw[o + 1] = Math.round(0x73 + (255 - 0x73) * wv);
      raw[o + 2] = Math.round(0xe8 + (255 - 0xe8) * wv);
      raw[o + 3] = Math.round(255 * a);
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(s, 0); ihdr.writeUInt32BE(s, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0)),
  ]);
}

for (const size of [16, 32, 48, 128]) writeFileSync(join(outDir, `icon${size}.png`), icon(size));
console.log('icons written to', outDir);
