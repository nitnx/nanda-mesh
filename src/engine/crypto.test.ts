import { createHash, createPrivateKey, createPublicKey, sign as nodeSign } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  bytesToHex,
  deriveDemoSeed,
  ed25519PublicKey,
  ed25519Sign,
  ed25519Verify,
  sha256Hex,
  sha512,
  utf8,
} from './crypto'

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

describe('crypto primitives (cross-checked against node:crypto)', () => {
  it('SHA-256 and SHA-512 match node for assorted inputs', () => {
    const inputs = ['', 'abc', 'nanda-mesh', 'x'.repeat(55), 'y'.repeat(64), 'z'.repeat(1000), 'héllo wörld ✓']
    for (const input of inputs) {
      expect(sha256Hex(input)).toBe(createHash('sha256').update(input).digest('hex'))
      expect(bytesToHex(sha512(utf8(input)))).toBe(createHash('sha512').update(input).digest('hex'))
    }
  })

  it('Ed25519 reproduces RFC 8032 test vector 1', () => {
    const seed = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'
    expect(ed25519PublicKey(seed)).toBe('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    const sig = ed25519Sign(new Uint8Array(0), seed)
    expect(sig).toBe(
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
    )
    expect(ed25519Verify(sig, new Uint8Array(0), ed25519PublicKey(seed))).toBe(true)
  })

  it('Ed25519 signatures are byte-identical to node and verify both ways', () => {
    const seed = deriveDemoSeed('did:web:crosscheck.example')
    const message = utf8('{"capability":"travel.flight.book"}')
    const priv = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(seed, 'hex')]), format: 'der', type: 'pkcs8' })
    const spki = createPublicKey(priv).export({ format: 'der', type: 'spki' })
    expect(ed25519PublicKey(seed)).toBe(spki.subarray(spki.length - 32).toString('hex'))
    expect(ed25519Sign(message, seed)).toBe(nodeSign(null, Buffer.from(message), priv).toString('hex'))
  })

  it('Ed25519 rejects tampered messages, wrong keys and malformed input without throwing', () => {
    const seed = deriveDemoSeed('a')
    const other = deriveDemoSeed('b')
    const pub = ed25519PublicKey(seed)
    const sig = ed25519Sign(utf8('hello'), seed)
    expect(ed25519Verify(sig, utf8('hello'), pub)).toBe(true)
    expect(ed25519Verify(sig, utf8('hellO'), pub)).toBe(false)
    expect(ed25519Verify(sig, utf8('hello'), ed25519PublicKey(other))).toBe(false)
    expect(ed25519Verify('00'.repeat(64), utf8('hello'), pub)).toBe(false)
    expect(ed25519Verify('not-hex', utf8('hello'), pub)).toBe(false)
    expect(ed25519Verify(sig, utf8('hello'), 'ff'.repeat(32))).toBe(false)
  })
})
