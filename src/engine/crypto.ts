/**
 * Zero-dependency, synchronous, deterministic crypto primitives for NandaMesh.
 *
 *  - SHA-256  (32-bit word implementation)
 *  - SHA-512  (BigInt implementation, needed by Ed25519)
 *  - Ed25519  (RFC 8032, pure BigInt, memoised)
 *
 * The SHA round constants are *derived* (fractional parts of square / cube roots
 * of the first primes, per FIPS 180-4) instead of being pasted in, so there is
 * nothing to mistype. Everything is cross-checked against `node:crypto` in the
 * unit tests, including RFC 8032 Ed25519 vectors.
 *
 * This code exists so the demo can show *real* signature verification offline
 * and deterministically. It is not constant-time and must not be used to
 * protect production secrets.
 */

const MASK32 = 0xffffffffn
const MASK64 = (1n << 64n) - 1n

// ───────────────────────────── helpers ─────────────────────────────

export function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i++) out += (bytes[i] as number).toString(16).padStart(2, '0')
  return out
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('invalid hex string')
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

function firstPrimes(count: number): number[] {
  const primes: number[] = []
  for (let n = 2; primes.length < count; n++) {
    if (primes.every((p) => n % p !== 0)) primes.push(n)
  }
  return primes
}

function isqrt(n: bigint): bigint {
  if (n < 2n) return n
  let x = 1n << BigInt((n.toString(2).length + 1) >> 1)
  for (;;) {
    const y = (x + n / x) >> 1n
    if (y >= x) return x
    x = y
  }
}

function icbrt(n: bigint): bigint {
  if (n < 2n) return n
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / 3))
  for (;;) {
    const y = (2n * x + n / (x * x)) / 3n
    if (y >= x) return x
    x = y
  }
}

// ───────────────────────────── SHA-256 ─────────────────────────────

const PRIMES_80 = firstPrimes(80)
const K256 = PRIMES_80.slice(0, 64).map((p) => Number(icbrt(BigInt(p) << 96n) & MASK32))
const H256 = PRIMES_80.slice(0, 8).map((p) => Number(isqrt(BigInt(p) << 64n) & MASK32))

const rotr32 = (x: number, n: number): number => (x >>> n) | (x << (32 - n))

export function sha256(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8
  const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6)
  padded.set(data)
  padded[data.length] = 0x80
  const view = new DataView(padded.buffer)
  view.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32))
  view.setUint32(padded.length - 4, bitLen >>> 0)

  const h = H256.slice()
  const w = new Uint32Array(64)
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4)
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15] as number
      const w2 = w[i - 2] as number
      const s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >>> 3)
      const s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >>> 10)
      w[i] = ((w[i - 16] as number) + s0 + (w[i - 7] as number) + s1) >>> 0
    }
    let [a, b, c, d, e, f, g, hh] = h as [number, number, number, number, number, number, number, number]
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
      const ch = (e & f) ^ (~e & g)
      const t1 = (hh + S1 + ch + (K256[i] as number) + (w[i] as number)) >>> 0
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const t2 = (S0 + maj) >>> 0
      hh = g
      g = f
      f = e
      e = (d + t1) >>> 0
      d = c
      c = b
      b = a
      a = (t1 + t2) >>> 0
    }
    const next = [a, b, c, d, e, f, g, hh]
    for (let i = 0; i < 8; i++) h[i] = ((h[i] as number) + (next[i] as number)) >>> 0
  }
  const out = new Uint8Array(32)
  const outView = new DataView(out.buffer)
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, h[i] as number)
  return out
}

export function sha256Hex(text: string | Uint8Array): string {
  return bytesToHex(sha256(typeof text === 'string' ? utf8(text) : text))
}

// ───────────────────────────── SHA-512 ─────────────────────────────

const K512 = PRIMES_80.map((p) => icbrt(BigInt(p) << 192n) & MASK64)
const H512 = PRIMES_80.slice(0, 8).map((p) => isqrt(BigInt(p) << 128n) & MASK64)

const rotr64 = (x: bigint, n: bigint): bigint => ((x >> n) | (x << (64n - n))) & MASK64

export function sha512(data: Uint8Array): Uint8Array {
  const bitLen = BigInt(data.length) * 8n
  const padded = new Uint8Array(((data.length + 17 + 127) >> 7) << 7)
  padded.set(data)
  padded[data.length] = 0x80
  const view = new DataView(padded.buffer)
  view.setBigUint64(padded.length - 8, bitLen & MASK64)
  view.setBigUint64(padded.length - 16, bitLen >> 64n)

  const h = H512.slice()
  const w: bigint[] = new Array(80).fill(0n)
  for (let off = 0; off < padded.length; off += 128) {
    for (let i = 0; i < 16; i++) w[i] = view.getBigUint64(off + i * 8)
    for (let i = 16; i < 80; i++) {
      const w15 = w[i - 15] as bigint
      const w2 = w[i - 2] as bigint
      const s0 = rotr64(w15, 1n) ^ rotr64(w15, 8n) ^ (w15 >> 7n)
      const s1 = rotr64(w2, 19n) ^ rotr64(w2, 61n) ^ (w2 >> 6n)
      w[i] = ((w[i - 16] as bigint) + s0 + (w[i - 7] as bigint) + s1) & MASK64
    }
    let [a, b, c, d, e, f, g, hh] = h as bigint[] as [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint]
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n)
      const ch = (e & f) ^ (~e & MASK64 & g)
      const t1 = (hh + S1 + ch + (K512[i] as bigint) + (w[i] as bigint)) & MASK64
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n)
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const t2 = (S0 + maj) & MASK64
      hh = g
      g = f
      f = e
      e = (d + t1) & MASK64
      d = c
      c = b
      b = a
      a = (t1 + t2) & MASK64
    }
    const next = [a, b, c, d, e, f, g, hh]
    for (let i = 0; i < 8; i++) h[i] = ((h[i] as bigint) + (next[i] as bigint)) & MASK64
  }
  const out = new Uint8Array(64)
  const outView = new DataView(out.buffer)
  for (let i = 0; i < 8; i++) outView.setBigUint64(i * 8, h[i] as bigint)
  return out
}

// ───────────────────────────── Ed25519 (RFC 8032) ─────────────────────────────

const P = (1n << 255n) - 19n
const L = (1n << 252n) + 27742317777372353535851937790883648493n

const mod = (a: bigint, m: bigint = P): bigint => {
  const r = a % m
  return r >= 0n ? r : r + m
}

function invert(value: bigint, modulo: bigint = P): bigint {
  let a = mod(value, modulo)
  let b = modulo
  let x = 0n
  let y = 1n
  let u = 1n
  let v = 0n
  while (a !== 0n) {
    const q = b / a
    const r = b % a
    const m = x - u * q
    const n = y - v * q
    b = a
    a = r
    x = u
    y = v
    u = m
    v = n
  }
  if (b !== 1n) throw new Error('no modular inverse')
  return mod(x, modulo)
}

function modPow(base: bigint, exp: bigint, modulo: bigint): bigint {
  let result = 1n
  let b = mod(base, modulo)
  let e = exp
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulo
    b = (b * b) % modulo
    e >>= 1n
  }
  return result
}

const D = mod(-121665n * invert(121666n))
const SQRT_M1 = modPow(2n, (P - 1n) / 4n, P)

/** Extended twisted-Edwards coordinates (X, Y, Z, T). */
type Point = readonly [bigint, bigint, bigint, bigint]

const NEUTRAL: Point = [0n, 1n, 1n, 0n]

function pointAdd(p: Point, q: Point): Point {
  const [x1, y1, z1, t1] = p
  const [x2, y2, z2, t2] = q
  const A = mod((y1 - x1) * (y2 - x2))
  const B = mod((y1 + x1) * (y2 + x2))
  const C = mod(2n * t1 * t2 * D)
  const DD = mod(2n * z1 * z2)
  const E = B - A
  const F = DD - C
  const G = DD + C
  const H = B + A
  return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)]
}

function pointMul(scalar: bigint, point: Point): Point {
  let s = scalar
  let q: Point = NEUTRAL
  let base = point
  while (s > 0n) {
    if (s & 1n) q = pointAdd(q, base)
    base = pointAdd(base, base)
    s >>= 1n
  }
  return q
}

function pointEqual(p: Point, q: Point): boolean {
  return mod(p[0] * q[2] - q[0] * p[2]) === 0n && mod(p[1] * q[2] - q[1] * p[2]) === 0n
}

function recoverX(y: bigint, sign: bigint): bigint | null {
  if (y >= P) return null
  const x2 = mod((y * y - 1n) * invert(D * y * y + 1n))
  if (x2 === 0n) return sign ? null : 0n
  let x = modPow(x2, (P + 3n) / 8n, P)
  if (mod(x * x - x2) !== 0n) x = mod(x * SQRT_M1)
  if (mod(x * x - x2) !== 0n) return null
  if ((x & 1n) !== sign) x = P - x
  return x
}

const GY = mod(4n * invert(5n))
const GX = recoverX(GY, 0n) as bigint
const G: Point = [GX, GY, 1n, mod(GX * GY)]

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let n = 0n
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i] as number)
  return n
}

function bigIntToBytesLE(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length)
  let v = n
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return out
}

function pointCompress(p: Point): Uint8Array {
  const zinv = invert(p[2])
  const x = mod(p[0] * zinv)
  const y = mod(p[1] * zinv)
  return bigIntToBytesLE(y | ((x & 1n) << 255n), 32)
}

function pointDecompress(bytes: Uint8Array): Point | null {
  if (bytes.length !== 32) return null
  const raw = bytesToBigIntLE(bytes)
  const sign = raw >> 255n
  const y = raw & ((1n << 255n) - 1n)
  const x = recoverX(y, sign)
  if (x === null) return null
  return [x, y, 1n, mod(x * y)]
}

const sha512ModL = (...parts: Uint8Array[]): bigint => mod(bytesToBigIntLE(sha512(concat(...parts))), L)

function expandSecret(seed: Uint8Array): { scalar: bigint; prefix: Uint8Array } {
  const h = sha512(seed)
  let a = bytesToBigIntLE(h.slice(0, 32))
  a &= (1n << 254n) - 8n
  a |= 1n << 254n
  return { scalar: a, prefix: h.slice(32) }
}

const MEMO_LIMIT = 2048
const publicKeyMemo = new Map<string, string>()
const signMemo = new Map<string, string>()
const verifyMemo = new Map<string, boolean>()

function remember<V>(memo: Map<string, V>, key: string, value: V): V {
  if (memo.size >= MEMO_LIMIT) memo.delete(memo.keys().next().value as string)
  memo.set(key, value)
  return value
}

/** Derive the Ed25519 public key (hex) for a 32-byte seed (hex). */
export function ed25519PublicKey(seedHex: string): string {
  const hit = publicKeyMemo.get(seedHex)
  if (hit) return hit
  const { scalar } = expandSecret(hexToBytes(seedHex))
  return remember(publicKeyMemo, seedHex, bytesToHex(pointCompress(pointMul(scalar, G))))
}

/** Deterministic Ed25519 signature (hex) over `message`. */
export function ed25519Sign(message: Uint8Array, seedHex: string): string {
  const memoKey = `${seedHex}|${sha256Hex(message)}`
  const hit = signMemo.get(memoKey)
  if (hit) return hit
  const seed = hexToBytes(seedHex)
  const { scalar, prefix } = expandSecret(seed)
  const A = pointCompress(pointMul(scalar, G))
  const r = sha512ModL(prefix, message)
  const R = pointCompress(pointMul(r, G))
  const k = sha512ModL(R, A, message)
  const s = mod(r + k * scalar, L)
  return remember(signMemo, memoKey, bytesToHex(concat(R, bigIntToBytesLE(s, 32))))
}

/** Verify an Ed25519 signature. Never throws — malformed input is simply `false`. */
export function ed25519Verify(signatureHex: string, message: Uint8Array, publicKeyHex: string): boolean {
  const memoKey = `${publicKeyHex}|${signatureHex}|${sha256Hex(message)}`
  const hit = verifyMemo.get(memoKey)
  if (hit !== undefined) return hit
  let ok = false
  try {
    if (/^[0-9a-fA-F]{128}$/.test(signatureHex) && /^[0-9a-fA-F]{64}$/.test(publicKeyHex)) {
      const sig = hexToBytes(signatureHex)
      const pub = hexToBytes(publicKeyHex)
      const A = pointDecompress(pub)
      const Rbytes = sig.slice(0, 32)
      const R = pointDecompress(Rbytes)
      const s = bytesToBigIntLE(sig.slice(32))
      if (A && R && s < L) {
        const k = sha512ModL(Rbytes, pub, message)
        ok = pointEqual(pointMul(s, G), pointAdd(R, pointMul(k, A)))
      }
    }
  } catch {
    ok = false
  }
  return remember(verifyMemo, memoKey, ok)
}

/** Deterministic demo seed so that presets are reproducible byte-for-byte. */
export function deriveDemoSeed(label: string): string {
  return sha256Hex(`nandamesh-demo-key|${label}`)
}
