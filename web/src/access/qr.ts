// Standards-compliant ISO/IEC 18004 QR code (Byte mode, ECC Level M/L, Versions 1-20)
// SVG renderer for TOTP otpauth URIs with full Version Information (>= 7),
// 8-mask penalty evaluation, and 4-module quiet zone.

const GF_EXP = new Uint8Array(512)
const GF_LOG = new Uint8Array(256)
{
  let x = 1
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x
    GF_LOG[x] = i
    x <<= 1
    if (x & 0x100) x ^= 0x11d
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255] ?? 0
  }
}

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0
  return GF_EXP[((GF_LOG[a] ?? 0) + (GF_LOG[b] ?? 0)) % 255] ?? 0
}

function rsGenerator(degree: number): number[] {
  let poly = [1]
  for (let i = 0; i < degree; i++) {
    const next = new Array<number>(poly.length + 1).fill(0)
    const factor = GF_EXP[i] ?? 1
    for (let j = 0; j < poly.length; j++) {
      const c = poly[j] ?? 0
      next[j] = (next[j] ?? 0) ^ c
      next[j + 1] = (next[j + 1] ?? 0) ^ gfMul(c, factor)
    }
    poly = next
  }
  return poly
}

function rsRemainder(data: number[], eccLen: number): number[] {
  const gen = rsGenerator(eccLen)
  const buf = [...data, ...new Array<number>(eccLen).fill(0)]
  for (let i = 0; i < data.length; i++) {
    const coef = buf[i] ?? 0
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        buf[i + j] = (buf[i + j] ?? 0) ^ gfMul(gen[j] ?? 0, coef)
      }
    }
  }
  return buf.slice(data.length)
}

type EccLevel = 'M' | 'L'

interface EccTable {
  formatBits: number
  eccCodewordsPerBlock: readonly number[]
  numBlocks: readonly number[]
}

// ISO/IEC 18004 Table 9 (1-indexed by version 1..20)
const ECC_TABLES: Record<EccLevel, EccTable> = {
  M: {
    formatBits: 0b00,
    eccCodewordsPerBlock: [
      -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
    ],
    numBlocks: [
      -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
    ],
  },
  L: {
    formatBits: 0b01,
    eccCodewordsPerBlock: [
      -1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
    ],
    numBlocks: [
      -1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
    ],
  },
}

// ISO/IEC 18004 Annex E alignment pattern center coordinates (1-indexed by version 1..20)
const ALIGNMENT_CENTERS: readonly (readonly number[])[] = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
]

const MIN_VERSION = 1
const MAX_VERSION = 20

function getNumRawDataModules(version: number): number {
  let result = (16 * version + 128) * version + 64
  if (version >= 2) {
    const numAlign = Math.floor(version / 7) + 2
    result -= (25 * numAlign - 10) * numAlign - 55
    if (version >= 7) {
      result -= 36
    }
  }
  return result
}

interface VersionSpec {
  version: number
  ecc: EccLevel
  formatBits: number
  totalData: number
  eccPerBlock: number
  blocks: number
  align: readonly number[]
}

function chooseVersion(byteLen: number): VersionSpec | null {
  // Prefer ECC Level M (15% error recovery) for fast camera recognition;
  // fall back to ECC Level L if payload exceeds Version 20-M capacity (666 bytes).
  const levels: readonly EccLevel[] = ['M', 'L']
  for (const ecc of levels) {
    const table = ECC_TABLES[ecc]
    for (let version = MIN_VERSION; version <= MAX_VERSION; version++) {
      const rawCodewords = Math.floor(getNumRawDataModules(version) / 8)
      const eccPerBlock = table.eccCodewordsPerBlock[version] ?? 0
      const blocks = table.numBlocks[version] ?? 0
      const totalData = rawCodewords - eccPerBlock * blocks
      const countBits = version <= 9 ? 8 : 16
      const overheadBits = 4 + countBits
      const maxBytes = Math.floor((totalData * 8 - overheadBits) / 8)
      if (byteLen <= maxBytes) {
        return {
          version,
          ecc,
          formatBits: table.formatBits,
          totalData,
          eccPerBlock,
          blocks,
          align: ALIGNMENT_CENTERS[version] ?? [],
        }
      }
    }
  }
  return null
}

function encodeCodewords(bytes: Uint8Array, spec: VersionSpec): number[] {
  const bits: number[] = []
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1)
  }
  // Byte mode indicator (0100) + character count indicator + UTF-8 bytes
  pushBits(0b0100, 4)
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16)
  for (const b of bytes) pushBits(b, 8)

  const capBits = spec.totalData * 8
  const termLen = Math.min(4, capBits - bits.length)
  for (let i = 0; i < termLen; i++) bits.push(0)
  while (bits.length % 8 !== 0) bits.push(0)

  const data: number[] = []
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0
    for (let j = 0; j < 8; j++) byte = (byte << 1) | (bits[i + j] ?? 0)
    data.push(byte)
  }
  const pads = [0xec, 0x11]
  let p = 0
  while (data.length < spec.totalData) {
    data.push(pads[p % 2] ?? 0xec)
    p++
  }

  const blocks: number[][] = []
  const eccBlocks: number[][] = []
  const baseLen = Math.floor(spec.totalData / spec.blocks)
  const extraBlocks = spec.totalData % spec.blocks
  let offset = 0
  for (let b = 0; b < spec.blocks; b++) {
    const len = baseLen + (b >= spec.blocks - extraBlocks ? 1 : 0)
    const slice = data.slice(offset, offset + len)
    offset += len
    blocks.push(slice)
    eccBlocks.push(rsRemainder(slice, spec.eccPerBlock))
  }

  const out: number[] = []
  const maxDataLen = baseLen + (extraBlocks > 0 ? 1 : 0)
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of blocks) {
      if (i < blk.length) out.push(blk[i] ?? 0)
    }
  }
  for (let i = 0; i < spec.eccPerBlock; i++) {
    for (const ecc of eccBlocks) {
      if (i < ecc.length) out.push(ecc[i] ?? 0)
    }
  }
  return out
}

function computeFormatBits(eccFormatBits: number, mask: number): number {
  const data = (eccFormatBits << 3) | mask
  let rem = data
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537)
  }
  return ((data << 10) | rem) ^ 0x5412
}

function computeVersionBits(version: number): number {
  let rem = version
  for (let i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25)
  }
  return (version << 12) | rem
}

function shouldInvertMask(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0
    case 1:
      return r % 2 === 0
    case 2:
      return c % 3 === 0
    case 3:
      return (r + c) % 3 === 0
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
    default:
      return false
  }
}

function writeFormatBits(
  grid: number[][],
  reserved: boolean[][],
  size: number,
  eccFormatBits: number,
  mask: number,
): void {
  const bits = computeFormatBits(eccFormatBits, mask)
  const setFn = (r: number, c: number, val: number) => {
    const row = grid[r]
    const resRow = reserved[r]
    if (!row || !resRow) return
    row[c] = val
    resRow[c] = true
  }

  // Copy 1: around top-left finder pattern (LSB i=0 at (0,8) -> MSB i=14 at (8,0))
  for (let i = 0; i <= 5; i++) setFn(i, 8, (bits >>> i) & 1)
  setFn(7, 8, (bits >>> 6) & 1)
  setFn(8, 8, (bits >>> 7) & 1)
  setFn(8, 7, (bits >>> 8) & 1)
  for (let i = 9; i < 15; i++) setFn(8, 14 - i, (bits >>> i) & 1)

  // Copy 2: top-right horizontal & bottom-left vertical
  for (let i = 0; i < 8; i++) setFn(8, size - 1 - i, (bits >>> i) & 1)
  for (let i = 8; i < 15; i++) setFn(size - 15 + i, 8, (bits >>> i) & 1)

  // Fixed dark module
  setFn(size - 8, 8, 1)
}

function computePenalty(grid: number[][], size: number): number {
  let penalty = 0

  // Rule 1 & Rule 3 helper along a 1D line
  const scoreLine = (getVal: (idx: number) => number) => {
    let runColor = getVal(0)
    let runLen = 1
    for (let i = 1; i < size; i++) {
      const v = getVal(i)
      if (v === runColor) {
        runLen++
        if (runLen === 5) penalty += 3
        else if (runLen > 5) penalty += 1
      } else {
        runColor = v
        runLen = 1
      }
    }

    // Rule 3: finder-like 1:1:3:1:1 with 4 light modules on either side (length 11)
    for (let i = 0; i <= size - 11; i++) {
      const a0 = getVal(i)
      const a1 = getVal(i + 1)
      const a2 = getVal(i + 2)
      const a3 = getVal(i + 3)
      const a4 = getVal(i + 4)
      const a5 = getVal(i + 5)
      const a6 = getVal(i + 6)
      const a7 = getVal(i + 7)
      const a8 = getVal(i + 8)
      const a9 = getVal(i + 9)
      const a10 = getVal(i + 10)
      const pat1 =
        a0 === 1 && a1 === 0 && a2 === 1 && a3 === 1 && a4 === 1 && a5 === 0 && a6 === 1 &&
        a7 === 0 && a8 === 0 && a9 === 0 && a10 === 0
      const pat2 =
        a0 === 0 && a1 === 0 && a2 === 0 && a3 === 0 &&
        a4 === 1 && a5 === 0 && a6 === 1 && a7 === 1 && a8 === 1 && a9 === 0 && a10 === 1
      if (pat1 || pat2) penalty += 40
    }
  }

  for (let r = 0; r < size; r++) {
    const row = grid[r]!
    scoreLine((c) => row[c] ?? 0)
  }
  for (let c = 0; c < size; c++) {
    scoreLine((r) => grid[r]?.[c] ?? 0)
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < size - 1; r++) {
    const row0 = grid[r]!
    const row1 = grid[r + 1]!
    for (let c = 0; c < size - 1; c++) {
      const v = row0[c]
      if (v === row0[c + 1] && v === row1[c] && v === row1[c + 1]) {
        penalty += 3
      }
    }
  }

  // Rule 4: balance of dark modules
  let dark = 0
  for (let r = 0; r < size; r++) {
    const row = grid[r]!
    for (let c = 0; c < size; c++) {
      if (row[c] === 1) dark++
    }
  }
  const total = size * size
  const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1
  if (k > 0) penalty += k * 10

  return penalty
}

export function buildQrSvg(text: string, sizePx = 184): string | null {
  if (!text || !text.trim()) return null
  const bytes = new TextEncoder().encode(text)
  const spec = chooseVersion(bytes.length)
  if (!spec) return null

  const size = spec.version * 4 + 17
  const baseGrid: number[][] = Array.from({ length: size }, () => new Array<number>(size).fill(0))
  const reserved: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false))

  const setFunction = (r: number, c: number, val: number) => {
    const row = baseGrid[r]
    const resRow = reserved[r]
    if (!row || !resRow) return
    row[c] = val
    resRow[c] = true
  }

  // 1. Timing patterns
  for (let i = 0; i < size; i++) {
    const bit = i % 2 === 0 ? 1 : 0
    setFunction(6, i, bit)
    setFunction(i, 6, bit)
  }

  // 2. Three 7x7 finder patterns + 1-module separators
  const drawFinder = (top: number, left: number) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = top + r
        const cc = left + c
        if (rr < 0 || rr >= size || cc < 0 || cc >= size) continue
        const inBorder = r === 0 || r === 6 || c === 0 || c === 6
        const inCenter = r >= 2 && r <= 4 && c >= 2 && c <= 4
        const dark = r >= 0 && r <= 6 && c >= 0 && c <= 6 && (inBorder || inCenter) ? 1 : 0
        setFunction(rr, cc, dark)
      }
    }
  }
  drawFinder(0, 0)
  drawFinder(0, size - 7)
  drawFinder(size - 7, 0)

  // 3. 5x5 alignment patterns (skipping the 3 finder corners)
  const centers = spec.align
  const numAlign = centers.length
  for (let i = 0; i < numAlign; i++) {
    for (let j = 0; j < numAlign; j++) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === numAlign - 1) ||
        (i === numAlign - 1 && j === 0)
      ) {
        continue
      }
      const cr = centers[i]!
      const cc = centers[j]!
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1 ? 1 : 0
          setFunction(cr + dr, cc + dc, dark)
        }
      }
    }
  }

  // 4. Reserve format information modules (both copies + fixed dark module)
  writeFormatBits(baseGrid, reserved, size, spec.formatBits, 0)

  // 5. Mandatory 18-bit Golay (18,6) Version Information blocks for Versions >= 7
  if (spec.version >= 7) {
    const versionBits = computeVersionBits(spec.version)
    for (let i = 0; i < 18; i++) {
      const bit = (versionBits >>> i) & 1
      const a = size - 11 + (i % 3)
      const b = Math.floor(i / 3)
      setFunction(b, a, bit)
      setFunction(a, b, bit)
    }
  }

  // 6. Place unmasked codeword bits + remainder zero bits in zigzag order
  const codewords = encodeCodewords(bytes, spec)
  const bitStream: number[] = []
  for (const cw of codewords) {
    for (let b = 7; b >= 0; b--) bitStream.push((cw >>> b) & 1)
  }

  let bitIdx = 0
  let upward = true
  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc
        if (reserved[r]?.[c]) continue
        baseGrid[r]![c] = bitIdx < bitStream.length ? (bitStream[bitIdx++] ?? 0) : 0
      }
    }
    upward = !upward
  }

  // 7. Evaluate all 8 mask patterns and select the lowest-penalty symbol
  let bestMask = 0
  let bestPenalty = Number.POSITIVE_INFINITY
  let bestGrid = baseGrid

  for (let mask = 0; mask < 8; mask++) {
    const candidate: number[][] = baseGrid.map((row) => [...row])
    for (let r = 0; r < size; r++) {
      const row = candidate[r]!
      const resRow = reserved[r]!
      for (let c = 0; c < size; c++) {
        if (!resRow[c] && shouldInvertMask(mask, r, c)) {
          row[c] = (row[c] ?? 0) ^ 1
        }
      }
    }
    writeFormatBits(candidate, reserved, size, spec.formatBits, mask)
    const penalty = computePenalty(candidate, size)
    if (penalty < bestPenalty) {
      bestPenalty = penalty
      bestMask = mask
      bestGrid = candidate
    }
  }
  void bestMask

  // 8. Render crisp SVG with ISO/IEC 18004 standard 4-module quiet zone
  const quiet = 4
  const total = size + quiet * 2
  const rects: string[] = []
  for (let r = 0; r < size; r++) {
    const row = bestGrid[r]
    if (!row) continue
    for (let c = 0; c < size; c++) {
      if (row[c] === 1) {
        rects.push(`<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1"/>`)
      }
    }
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${sizePx}" height="${sizePx}" shape-rendering="crispEdges" role="img" aria-label="TOTP 二维码"><rect width="${total}" height="${total}" fill="#ffffff"/><g fill="#0f172a">${rects.join('')}</g></svg>`
}
