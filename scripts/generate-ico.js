'use strict';

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

// Standard IEEE 802.3 CRC32 table for PNG chunks
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePngRgba(width, height, rgba) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type: RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type None
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', compressed),
    makePngChunk('IEND', Buffer.alloc(0))
  ]);
}

// Signed distance to a rounded box centered at (cx, cy) with half-sizes (hx, hy) and corner radius r
function sdRoundedBox(px, py, cx, cy, hx, hy, r) {
  const qx = Math.abs(px - cx) - (hx - r);
  const qy = Math.abs(py - cy) - (hy - r);
  const outDist = Math.hypot(Math.max(qx, 0), Math.max(qy, 0));
  const inDist = Math.min(Math.max(qx, qy), 0);
  return outDist + inDist - r;
}

// Distance from point (px, py) to line segment (ax, ay)-(bx, by)
function distSegment(px, py, ax, ay, bx, by) {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const lenSq = vx * vx + vy * vy;
  const t = lenSq > 0 ? Math.max(0, Math.min(1, (wx * vx + wy * vy) / lenSq)) : 0;
  return Math.hypot(px - (ax + t * vx), py - (ay + t * vy));
}

function blendOver(dst, sr, sg, sb, sa) {
  if (sa <= 0) return;
  const a = sa;
  const invA = 1 - a;
  const outA = a + dst[3] * invA;
  if (outA <= 0) return;
  dst[0] = (sr * a + dst[0] * dst[3] * invA) / outA;
  dst[1] = (sg * a + dst[1] * dst[3] * invA) / outA;
  dst[2] = (sb * a + dst[2] * dst[3] * invA) / outA;
  dst[3] = outA;
}

// Sample the Home Vault emblem at normalized coordinates u, v in [0, 1]
function sampleVaultEmblem(u, v) {
  const col = [0, 0, 0, 0];

  // 1. Outer rounded zinc-950 shell (#09090b)
  const dOuter = sdRoundedBox(u, v, 0.5, 0.5, 0.46, 0.46, 0.19);
  if (dOuter <= 0) {
    // Subtle top-to-bottom dark zinc gradient (#121216 -> #09090b)
    const t = Math.max(0, Math.min(1, v));
    const r = 18 * (1 - t) + 9 * t;
    const g = 18 * (1 - t) + 9 * t;
    const b = 22 * (1 - t) + 11 * t;
    blendOver(col, r, g, b, 1);

    // Subtle subtle radial blue ambient sheen near center
    const dCenter = Math.hypot(u - 0.5, v - 0.48);
    const glow = Math.max(0, 1 - dCenter / 0.48);
    blendOver(col, 59, 130, 246, glow * glow * 0.22);
  }

  // Outer zinc rim highlight (#27272a -> #3f3f46)
  if (dOuter <= 0 && dOuter >= -0.025) {
    blendOver(col, 63, 63, 70, 0.75);
  }

  // 2. Inner vault door frame (#18181b fill, #3b82f6 blue border)
  const dDoor = sdRoundedBox(u, v, 0.5, 0.5, 0.34, 0.34, 0.11);
  if (dDoor <= 0) {
    blendOver(col, 24, 24, 27, 0.96);
  }
  const doorBorderWidth = 0.042;
  if (Math.abs(dDoor) <= doorBorderWidth / 2) {
    // Blue-500 (#3b82f6) with slightly brighter top highlight (#60a5fa)
    const hi = Math.max(0, 1 - v * 1.4);
    blendOver(col, 59 + hi * 37, 130 + hi * 35, 246 + hi * 4, 1);
  }

  // 3. Vault hinge lugs on left inner edge (#3b82f6)
  const dHinge1 = sdRoundedBox(u, v, 0.17, 0.35, 0.032, 0.055, 0.018);
  const dHinge2 = sdRoundedBox(u, v, 0.17, 0.65, 0.032, 0.055, 0.018);
  if (dHinge1 <= 0 || dHinge2 <= 0) {
    blendOver(col, 96, 165, 250, 1);
  }

  // 4. Center combination dial ring (#60a5fa / #3b82f6)
  const distC = Math.hypot(u - 0.52, v - 0.5);
  const dialR = 0.165;
  const dialHalfStroke = 0.028;
  if (Math.abs(distC - dialR) <= dialHalfStroke) {
    blendOver(col, 96, 165, 250, 1);
  }

  // 5. Four vault handle spokes (N, S, E, W)
  const spokeHalf = 0.022;
  const cx = 0.52;
  const cy = 0.5;
  const innerSpoke = 0.055;
  const outerSpoke = 0.235;
  const spokes = [
    [cx, cy - innerSpoke, cx, cy - outerSpoke],
    [cx, cy + innerSpoke, cx, cy + outerSpoke],
    [cx - innerSpoke, cy, cx - outerSpoke, cy],
    [cx + innerSpoke, cy, cx + outerSpoke, cy]
  ];
  for (const [ax, ay, bx, by] of spokes) {
    if (distSegment(u, v, ax, ay, bx, by) <= spokeHalf) {
      blendOver(col, 147, 197, 253, 1);
    }
  }

  // 6. Central lock hub (#eff6ff core with #3b82f6 ring)
  if (distC <= 0.068) {
    blendOver(col, 59, 130, 246, 1);
  }
  if (distC <= 0.04) {
    blendOver(col, 239, 246, 255, 1);
  }

  return col;
}

function renderIconRgba(size) {
  const rgba = Buffer.alloc(size * size * 4);
  // 4x4 supersampling for crisp anti-aliased edges at every icon resolution
  const ss = size <= 48 ? 4 : 2;
  const invSamples = 1 / (ss * ss);

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < ss; sy++) {
        const v = (y + (sy + 0.5) / ss) / size;
        for (let sx = 0; sx < ss; sx++) {
          const u = (x + (sx + 0.5) / ss) / size;
          const [r, g, b, a] = sampleVaultEmblem(u, v);
          accR += r * a;
          accG += g * a;
          accB += b * a;
          accA += a;
        }
      }

      const outA = accA * invSamples;
      const idx = (y * size + x) * 4;
      if (outA > 0) {
        rgba[idx] = Math.max(0, Math.min(255, Math.round((accR * invSamples) / outA)));
        rgba[idx + 1] = Math.max(0, Math.min(255, Math.round((accG * invSamples) / outA)));
        rgba[idx + 2] = Math.max(0, Math.min(255, Math.round((accB * invSamples) / outA)));
        rgba[idx + 3] = Math.max(0, Math.min(255, Math.round(outA * 255)));
      }
    }
  }
  return rgba;
}

function buildIcoFromPngs(frames) {
  const headerSize = 6;
  const entrySize = 16;
  const dirSize = headerSize + entrySize * frames.length;

  const header = Buffer.alloc(headerSize);
  header.writeUInt16LE(0, 0); // Reserved
  header.writeUInt16LE(1, 2); // Type: 1 = ICO
  header.writeUInt16LE(frames.length, 4);

  const entries = [];
  let offset = dirSize;
  for (const frame of frames) {
    const entry = Buffer.alloc(entrySize);
    entry[0] = frame.size >= 256 ? 0 : frame.size;
    entry[1] = frame.size >= 256 ? 0 : frame.size;
    entry[2] = 0; // Color palette
    entry[3] = 0; // Reserved
    entry.writeUInt16LE(1, 4); // Color planes
    entry.writeUInt16LE(32, 6); // Bits per pixel
    entry.writeUInt32LE(frame.png.length, 8); // Image size
    entry.writeUInt32LE(offset, 12); // Image offset
    entries.push(entry);
    offset += frame.png.length;
  }

  return Buffer.concat([header, ...entries, ...frames.map((f) => f.png)]);
}

function generateIco(outputPath) {
  const sizes = [16, 32, 48, 256];
  const frames = sizes.map((size) => {
    const rgba = renderIconRgba(size);
    const png = encodePngRgba(size, size, rgba);
    return { size, png };
  });

  const icoBuffer = buildIcoFromPngs(frames);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, icoBuffer);
  return { outputPath, sizes, bytes: icoBuffer.length, frameSizes: frames.map((f) => f.png.length) };
}

if (require.main === module) {
  const defaultOut = path.join(__dirname, '..', 'public', 'icons', 'homevault.ico');
  const result = generateIco(defaultOut);
  console.log(
    `Generated ${result.outputPath} (${result.bytes} bytes) with PNG frames: ${result.sizes.join('x, ')}x`
  );
}

module.exports = { generateIco };
