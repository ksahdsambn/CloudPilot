// Lightweight QR code (Byte mode, ECC Level L, Versions 1-10) SVG renderer for TOTP otpauth URIs.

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

interface VersionSpec {
  version: number
  totalData: number
  eccPerBlock: number
  blocks: number
  align: number[]
}

const VERSION_SPECS: readonly VersionSpec[] = [
  { version: 1, totalData: 19, eccPerBlock: 7, blocks: 1, align: [] },
  { version: 2, totalData: 34, eccPerBlock: 10, blocks: 1, align: [6, 18] },
  { version: 3, totalData: 55, eccPerBlock: 15, blocks: 1, align: [6, 22] },
  { version: 4, totalData: 80, eccPerBlock: 20, blocks: 1, align: [6, 26] },
  { version: 5, totalData: 108, eccPerBlock: 26, blocks: 1, align: [6, 30] },
  { version: 6, totalData: 136, eccPerBlock: 18, blocks: 2, align: [6, 34] },
  { version: 7, totalData: 156, eccPerBlock: 20, blocks: 2, align: [6, 22, 38] },
  { version: 8, totalData: 194, eccPerBlock: 24, blocks: 2, align: [6, 24, 42] },
  { version: 9, totalData: 232, eccPerBlock: 30, blocks: 2, align: [6, 26, 46] },
  { version: 10, totalData: 274, eccPerBlock: 18, blocks: 4, align: [6, 28, 50] },
]

function chooseVersion(byteLen: number): VersionSpec | null {
  for (const spec of VERSION_SPECS) {
    const countBits = spec.version <= 9 ? 8 : 16
    const overheadBits = 4 + countBits
    const maxBytes = Math.floor((spec.totalData * 8 - overheadBits) / 8)
    if (byteLen <= maxBytes) return spec
  }
  return null
}

function encodeCodewords(bytes: Uint8Array, spec: VersionSpec): number[] {
  const bits: number[] = []
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1)
  }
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

export function buildQrSvg(text: string, sizePx = 184): string | null {
  const bytes = new TextEncoder().encode(text)
  const spec = chooseVersion(bytes.length)
  if (!spec) return null

  const size = spec.version * 4 + 17
  const grid: number[][] = Array.from({ length: size }, () => new Array<number>(size).fill(-1))
  const reserved: boolean[][] = Array.from({ length: size }, () => new Array<boolean>(size).fill(false))

  const setModule = (r: number, c: number, val: number, lock = true) => {
    const row = grid[r]
    const resRow = reserved[r]
    if (!row || !resRow) return
    row[c] = val
    if (lock) resRow[c] = true
  }

  const drawFinder = (top: number, left: number) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = top + r
        const cc = left + c
        if (rr < 0 || rr >= size || cc < 0 || cc >= size) continue
        const inBorder = r === 0 || r === 6 || c === 0 || c === 6
        const inCenter = r >= 2 && r <= 4 && c >= 2 && c <= 4
        const dark = r >= 0 && r <= 6 && c >= 0 && c <= 6 && (inBorder || inCenter) ? 1 : 0
        setModule(rr, cc, dark)
      }
    }
  }

  drawFinder(0, 0)
  drawFinder(0, size - 7)
  drawFinder(size - 7, 0)

  const centers = spec.align
  for (const cr of centers) {
    for (const cc of centers) {
      if (reserved[cr]?.[cc]) continue
      for (let r = -2; r <= 2; r++) {
        for (let c = -2; c <= 2; c++) {
          const dark = Math.abs(r) === 2 || Math.abs(c) === 2 || (r === 0 && c === 0) ? 1 : 0
          setModule(cr + r, cc + c, dark)
        }
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    const bit = i % 2 === 0 ? 1 : 0
    if (!reserved[6]?.[i]) setModule(6, i, bit)
    if (!reserved[i]?.[6]) setModule(i, 6, bit)
  }

  setModule(size - 8, 8, 1)
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      if (!reserved[8]?.[i]) setModule(8, i, 0)
      if (!reserved[i]?.[8]) setModule(i, 8, 0)
    }
  }
  for (let i = 0; i < 8; i++) {
    setModule(8, size - 1 - i, 0)
    if (i < 7) setModule(size - 1 - i, 8, 0)
  }

  const codewords = encodeCodewords(bytes, spec)
  const bitStream: number[] = []
  for (const cw of codewords) {
    for (let b = 7; b >= 0; b--) bitStream.push((cw >> b) & 1)
  }

  let bitIdx = 0
  let upward = true
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc
        if (reserved[r]?.[c]) continue
        const rawBit = bitIdx < bitStream.length ? (bitStream[bitIdx++] ?? 0) : 0
        const masked = (r + c) % 2 === 0 ? rawBit ^ 1 : rawBit
        setModule(r, c, masked, false)
      }
    }
    upward = !upward
  }

  const fmt = 0x77c4
  const fmtBit = (idx: number) => (fmt >> (14 - idx)) & 1
  const fmtCoords1: [number, number][] = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ]
  const fmtCoords2: [number, number][] = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8], [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5], [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ]
  for (let i = 0; i < 15; i++) {
    const bit = fmtBit(i)
    const c1 = fmtCoords1[i]
    const c2 = fmtCoords2[i]
    if (c1) setModule(c1[0], c1[1], bit)
    if (c2) setModule(c2[0], c2[1], bit)
  }

  const quiet = 2
  const total = size + quiet * 2
  const rects: string[] = []
  for (let r = 0; r < size; r++) {
    const row = grid[r]
    if (!row) continue
    for (let c = 0; c < size; c++) {
      if (row[c] === 1) {
        rects.push(`<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1"/>`)
      }
    }
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${sizePx}" height="${sizePx}" shape-rendering="crispEdges" role="img" aria-label="TOTP 二维码"><rect width="${total}" height="${total}" fill="#ffffff"/><g fill="#0f172a">${rects.join('')}</g></svg>`
}