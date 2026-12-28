/**
 * Compact, zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M,
 * Versions 1–10 up to 213 UTF-8 bytes) so PassLuma Mobile can render scannable
 * device-pairing QR codes without native SVG/canvas pods.
 */

export type QrMatrix = {
  size: number;
  modules: boolean[][];
};

// Version 1–10 metadata for ECC Level M:
// [totalCodewords, ecCodewordsPerBlock, group1Blocks, group1DataCw, group2Blocks, group2DataCw, alignmentCenters]
type VersionSpec = {
  version: number;
  totalCw: number;
  ecPerBlock: number;
  g1Blocks: number;
  g1Data: number;
  g2Blocks: number;
  g2Data: number;
  align: readonly number[];
};

const VERSIONS_M: readonly VersionSpec[] = [
  { version: 1, totalCw: 26, ecPerBlock: 10, g1Blocks: 1, g1Data: 16, g2Blocks: 0, g2Data: 0, align: [] },
  { version: 2, totalCw: 44, ecPerBlock: 16, g1Blocks: 1, g1Data: 28, g2Blocks: 0, g2Data: 0, align: [6, 18] },
  { version: 3, totalCw: 70, ecPerBlock: 26, g1Blocks: 1, g1Data: 44, g2Blocks: 0, g2Data: 0, align: [6, 22] },
  { version: 4, totalCw: 100, ecPerBlock: 18, g1Blocks: 2, g1Data: 32, g2Blocks: 0, g2Data: 0, align: [6, 26] },
  { version: 5, totalCw: 134, ecPerBlock: 24, g1Blocks: 2, g1Data: 43, g2Blocks: 0, g2Data: 0, align: [6, 30] },
  { version: 6, totalCw: 172, ecPerBlock: 16, g1Blocks: 4, g1Data: 27, g2Blocks: 0, g2Data: 0, align: [6, 34] },
  { version: 7, totalCw: 196, ecPerBlock: 18, g1Blocks: 4, g1Data: 31, g2Blocks: 0, g2Data: 0, align: [6, 22, 38] },
  { version: 8, totalCw: 242, ecPerBlock: 22, g1Blocks: 2, g1Data: 38, g2Blocks: 2, g2Data: 39, align: [6, 24, 42] },
  { version: 9, totalCw: 292, ecPerBlock: 22, g1Blocks: 3, g1Data: 36, g2Blocks: 2, g2Data: 37, align: [6, 26, 46] },
  { version: 10, totalCw: 346, ecPerBlock: 26, g1Blocks: 4, g1Data: 43, g2Blocks: 1, g2Data: 44, align: [6, 28, 50] },
];

// GF(256) with primitive polynomial 0x11D
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly: Uint8Array = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j += 1) {
      next[j] = (next[j]! ^ poly[j]!) & 0xff;
      next[j + 1] = (next[j + 1]! ^ gfMul(poly[j]!, factor)) & 0xff;
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i]! ^ res[0]!;
    res.copyWithin(0, 1);
    res[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j += 1) {
        res[j] = (res[j]! ^ gfMul(gen[j + 1]!, factor)) & 0xff;
      }
    }
  }
  return res;
}

function appendBits(out: number[], value: number, bitLen: number): void {
  for (let i = bitLen - 1; i >= 0; i -= 1) {
    out.push((value >>> i) & 1);
  }
}

function encodeDataCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const dataCapacity = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data;
  const bits: number[] = [];
  // Mode indicator: Byte mode = 0100
  appendBits(bits, 0b0100, 4);
  // Character count indicator: 8 bits for versions 1-9, 16 bits for version 10+
  const countBits = spec.version <= 9 ? 8 : 16;
  appendBits(bits, bytes.length, countBits);
  for (const b of bytes) {
    appendBits(bits, b, 8);
  }
  const capacityBits = dataCapacity * 8;
  const terminatorLen = Math.min(4, capacityBits - bits.length);
  appendBits(bits, 0, terminatorLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = new Uint8Array(dataCapacity);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let b = 0; b < 8; b += 1) {
      val = (val << 1) | bits[i + b]!;
    }
    codewords[idx++] = val;
  }
  let padToggle = true;
  while (idx < dataCapacity) {
    codewords[idx++] = padToggle ? 0xec : 0x11;
    padToggle = !padToggle;
  }
  return codewords;
}

function interleaveBlocks(data: Uint8Array, spec: VersionSpec): Uint8Array {
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < spec.g1Blocks; i += 1) {
    const block = data.slice(offset, offset + spec.g1Data);
    offset += spec.g1Data;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.g2Blocks; i += 1) {
    const block = data.slice(offset, offset + spec.g2Data);
    offset += spec.g2Data;
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, spec.ecPerBlock));
  }

  const out = new Uint8Array(spec.totalCw);
  let pos = 0;
  const maxDataLen = Math.max(spec.g1Data, spec.g2Data);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const block of dataBlocks) {
      if (i < block.length) out[pos++] = block[i]!;
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const block of ecBlocks) {
      out[pos++] = block[i]!;
    }
  }
  return out;
}

function computeFormatBits(mask: number): number {
  // ECC Level M = 00
  const data = (0b00 << 3) | (mask & 7);
  let rem = data << 10;
  const poly = 0x537;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) rem ^= poly << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function computeVersionBits(version: number): number {
  let rem = version << 12;
  const poly = 0x1f25;
  for (let i = 17; i >= 12; i -= 1) {
    if ((rem >>> i) & 1) rem ^= poly << (i - 12);
  }
  return (version << 12) | rem;
}

function maskCondition(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penaltyScore(modules: boolean[][]): number {
  const n = modules.length;
  let score = 0;
  // Rule 1: runs of 5+ same color
  for (let r = 0; r < n; r += 1) {
    let runLen = 1;
    for (let c = 1; c < n; c += 1) {
      if (modules[r]![c] === modules[r]![c - 1]) {
        runLen += 1;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runLen = 1;
      }
    }
  }
  for (let c = 0; c < n; c += 1) {
    let runLen = 1;
    for (let r = 1; r < n; r += 1) {
      if (modules[r]![c] === modules[r - 1]![c]) {
        runLen += 1;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runLen = 1;
      }
    }
  }
  // Rule 2: 2x2 blocks
  for (let r = 0; r < n - 1; r += 1) {
    for (let c = 0; c < n - 1; c += 1) {
      const v = modules[r]![c];
      if (
        v === modules[r]![c + 1] &&
        v === modules[r + 1]![c] &&
        v === modules[r + 1]![c + 1]
      ) {
        score += 3;
      }
    }
  }
  return score;
}

export function encodeQrMatrix(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const spec = VERSIONS_M.find((v) => {
    const cap = v.g1Blocks * v.g1Data + v.g2Blocks * v.g2Data;
    const overheadBits = 4 + (v.version <= 9 ? 8 : 16);
    return bytes.length * 8 + overheadBits <= cap * 8;
  });
  if (!spec) {
    throw new Error("QR payload exceeds supported Version 10 capacity.");
  }

  const size = spec.version * 4 + 17;
  const isFunc = Array.from({ length: size }, () =>
    new Array<boolean>(size).fill(false),
  );
  const base = Array.from({ length: size }, () =>
    new Array<boolean>(size).fill(false),
  );

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    isFunc[r]![c] = true;
    base[r]![c] = dark;
  };

  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const dark = dist !== 2 && dist !== 4;
        setFunc(top + dr, left + dc, dark);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const centers = spec.align;
  for (let i = 0; i < centers.length; i += 1) {
    for (let j = 0; j < centers.length; j += 1) {
      const cy = centers[i]!;
      const cx = centers[j]!;
      const overlapsTopLeft = cy <= 8 && cx <= 8;
      const overlapsTopRight = cy <= 8 && cx >= size - 9;
      const overlapsBottomLeft = cy >= size - 9 && cx <= 8;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(cy + dr, cx + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info areas + dark module
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i += 1) {
    setFunc(8, i, false);
    setFunc(i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version info for versions 7+
  if (spec.version >= 7) {
    const vBits = computeVersionBits(spec.version);
    for (let i = 0; i < 18; i += 1) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place interleaved data + ECC codewords
  const dataCw = encodeDataCodewords(bytes, spec);
  const allCw = interleaveBlocks(dataCw, spec);
  const bitStream: boolean[] = [];
  for (const byte of allCw) {
    for (let b = 7; b >= 0; b -= 1) {
      bitStream.push(((byte >>> b) & 1) === 1);
    }
  }

  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = right - dx;
        if (!isFunc[r]![c]) {
          base[r]![c] = bitIdx < bitStream.length ? bitStream[bitIdx++]! : false;
        }
      }
    }
    upward = !upward;
  }

  // Pick lowest-penalty mask among masks 0..7
  let bestModules = base;
  let bestPenalty = Number.POSITIVE_INFINITY;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = base.map((row, r) =>
      row.map((val, c) =>
        isFunc[r]![c] ? val : maskCondition(mask, r, c) ? !val : val,
      ),
    );
    const fBits = computeFormatBits(mask);
    for (let i = 0; i <= 5; i += 1) {
      candidate[8]![i] = ((fBits >>> (14 - i)) & 1) === 1;
    }
    candidate[8]![7] = ((fBits >>> 8) & 1) === 1;
    candidate[8]![8] = ((fBits >>> 7) & 1) === 1;
    candidate[7]![8] = ((fBits >>> 6) & 1) === 1;
    for (let i = 9; i < 15; i += 1) {
      candidate[14 - i]![8] = ((fBits >>> (14 - i)) & 1) === 1;
    }
    for (let i = 0; i < 8; i += 1) {
      candidate[8]![size - 1 - i] = ((fBits >>> i) & 1) === 1;
    }
    for (let i = 8; i < 15; i += 1) {
      candidate[size - 15 + i]![8] = ((fBits >>> i) & 1) === 1;
    }

    const score = penaltyScore(candidate);
    if (score < bestPenalty) {
      bestPenalty = score;
      bestModules = candidate;
    }
  }

  return { size, modules: bestModules };
}
