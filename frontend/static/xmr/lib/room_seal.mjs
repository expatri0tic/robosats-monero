// Per-trade-room envelope sealing (zero NPM, browser + Node).
//
// ed25519 ECDH -> HKDF-SHA256 -> ChaCha20 (RFC 8439, counter 1) -> HMAC-SHA256.
// Envelope shape matches a NIP-59 gift wrap (kind 1059, single ["p", peer] tag)
// but the wire crypto is NOT NIP-44 v2: NIP-44 is defined over secp256k1, and
// this client has no secp256k1 stack. Interop with a real NIP-44 client would
// need a secp256k1 port. Until then only this client can open these envelopes.
import { ed25519SharedSecret, bytesToHex, hexToBytes, utf8Bytes } from "./ed25519.mjs";

const HKDF_SALT = utf8Bytes("xmr-counter-room-v1");
const SEAL_VERSION = 0x01;

const b64encode = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
};

const b64decode = (str) => {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
};

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function chacha20Block(keyBytes, counter, nonce12) {
  const st = new Uint32Array(16);
  st[0] = 0x61707865;
  st[1] = 0x3320646e;
  st[2] = 0x79622d32;
  st[3] = 0x6b206574;
  const k = new DataView(keyBytes.buffer, keyBytes.byteOffset, 32);
  for (let i = 0; i < 8; i++) st[4 + i] = k.getUint32(i * 4, true);
  st[12] = counter >>> 0;
  const n = new DataView(nonce12.buffer, nonce12.byteOffset, 12);
  st[13] = n.getUint32(0, true);
  st[14] = n.getUint32(4, true);
  st[15] = n.getUint32(8, true);

  const x = st.slice();
  const qr = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl32(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const dv = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) dv.setUint32(i * 4, (x[i] + st[i]) >>> 0, true);
  return out;
}

export function chacha20(keyBytes, nonce12, plaintext, counter = 1) {
  if (keyBytes.length !== 32 || nonce12.length !== 12) throw new Error("CHACHA_BAD_KEY_OR_NONCE");
  const out = new Uint8Array(plaintext.length);
  let blk = 0;
  for (let off = 0; off < plaintext.length; off += 64, blk++) {
    const ks = chacha20Block(keyBytes, (counter + blk) >>> 0, nonce12);
    const n = Math.min(64, plaintext.length - off);
    for (let i = 0; i < n; i++) out[off + i] = plaintext[off + i] ^ ks[i];
  }
  return out;
}

async function hkdf(shared, info) {
  const base = await globalThis.crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info },
    base,
    512
  );
  return new Uint8Array(bits);
}

async function hmacSha256(key, msg) {
  const k = await globalThis.crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", k, msg));
}

function concat(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

async function deriveKeys(mySeed32, peerPub32, info) {
  const shared = await ed25519SharedSecret(mySeed32, peerPub32);
  const okm = await hkdf(shared, info);
  return { encKey: okm.subarray(0, 32), macKey: okm.subarray(32, 64) };
}

/**
 * Seal plaintext bytes to one peer. `info` binds the envelope to a trade/round
 * so a packet cannot be replayed into another room.
 */
export async function sealToPeer({ plaintext, mySeed32, peerPub32, info, nonce12 }) {
  const { encKey, macKey } = await deriveKeys(mySeed32, peerPub32, info);
  const nonce = nonce12 || globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = chacha20(encKey, nonce, plaintext, 1);
  const tag = await hmacSha256(macKey, concat(nonce, ct));
  return b64encode(concat(new Uint8Array([SEAL_VERSION]), nonce, ct, tag));
}

/** Open a sealed envelope. Throws on any tamper or wrong key. */
export async function openFromPeer({ sealedB64, mySeed32, peerPub32, info }) {
  const raw = b64decode(String(sealedB64 || ""));
  if (raw.length < 1 + 12 + 16 || raw[0] !== SEAL_VERSION) throw new Error("SEAL_BAD_FORMAT");
  const nonce = raw.subarray(1, 13);
  const ct = raw.subarray(13, raw.length - 32);
  const tag = raw.subarray(raw.length - 32);
  const { encKey, macKey } = await deriveKeys(mySeed32, peerPub32, info);
  const expected = await hmacSha256(macKey, concat(nonce, ct));
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= expected[i] ^ tag[i];
  if (diff !== 0) throw new Error("SEAL_MAC_FAILED");
  return chacha20(encKey, nonce, ct, 1);
}

export const sealHelpers = { bytesToHex, hexToBytes, utf8Bytes };
