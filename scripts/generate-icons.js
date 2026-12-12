'use strict';

const path = require('node:path');
const sharp = require('sharp');

function buildVaultSvg(size, paddingRatio) {
  const pad = Math.round(size * paddingRatio);
  const inner = size - pad * 2;
  const rx = Math.round(inner * 0.2);
  const stroke = Math.max(2, Math.round(size * 0.045));
  const cx = size / 2;
  const cy = size / 2;
  const dialR = Math.round(inner * 0.22);
  const hubR = Math.round(inner * 0.06);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
    <rect width="${size}" height="${size}" fill="#18181b" rx="${paddingRatio > 0.12 ? 0 : Math.round(size * 0.22)}"/>
    <rect x="${pad}" y="${pad}" width="${inner}" height="${inner}" rx="${rx}" fill="#27272a" stroke="#e4e4e7" stroke-width="${stroke}"/>
    <circle cx="${cx}" cy="${cy}" r="${dialR}" fill="none" stroke="#fafafa" stroke-width="${stroke}"/>
    <circle cx="${cx}" cy="${cy}" r="${hubR}" fill="#fafafa"/>
    <line x1="${cx}" y1="${cy - dialR}" x2="${cx}" y2="${cy - dialR - stroke}" stroke="#fafafa" stroke-width="${stroke}" stroke-linecap="round"/>
    <line x1="${cx}" y1="${cy + dialR}" x2="${cx}" y2="${cy + dialR + stroke}" stroke="#fafafa" stroke-width="${stroke}" stroke-linecap="round"/>
    <line x1="${cx - dialR}" y1="${cy}" x2="${cx - dialR - stroke}" y2="${cy}" stroke="#fafafa" stroke-width="${stroke}" stroke-linecap="round"/>
    <line x1="${cx + dialR}" y1="${cy}" x2="${cx + dialR + stroke}" y2="${cy}" stroke="#fafafa" stroke-width="${stroke}" stroke-linecap="round"/>
  </svg>`;
}

async function generateAll() {
  const pubDir = path.join(__dirname, '..', 'public');

  await sharp(Buffer.from(buildVaultSvg(64, 0.1)))
    .png()
    .toFile(path.join(pubDir, 'favicon.png'));

  await sharp(Buffer.from(buildVaultSvg(192, 0.1)))
    .png()
    .toFile(path.join(pubDir, 'icon-192.png'));

  await sharp(Buffer.from(buildVaultSvg(512, 0.1)))
    .png()
    .toFile(path.join(pubDir, 'icon-512.png'));

  await sharp(Buffer.from(buildVaultSvg(512, 0.22)))
    .png()
    .toFile(path.join(pubDir, 'icon-maskable-512.png'));

  console.log('Generated favicon.png, icon-192.png, icon-512.png, and icon-maskable-512.png.');
}

generateAll().catch((err) => {
  console.error(err);
  process.exit(1);
});
