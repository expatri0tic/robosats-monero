// NIP-44 v2 (secp256k1 ECDH + HKDF-SHA256 + ChaCha20 + HMAC-SHA256).
// Zero NPM. The secp256k1 ECDH step comes from the wasm signer via the
// injected `ecdh(sk, peer)` callback; everything else is WebCrypto/JS.
//
// Strict fail-closed: unknown version (# or != 2), short payloads, bad base64,
// bad MAC, invalid padding, zero/non-zero suffix and bad UTF-8 all throw.
import { chacha20 } from "./room_seal.mjs";

const V2 = 2;
const MIN_PAYLOAD_CHARS = 132;
const MIN_DECODED_BYTES = 99;
const MAX_PLAINTEXT = 0xffffffff;
const EXTENDED_PREFIX_THRESHOLD = 65536;

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function bytesEqualCT(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function b64encode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64decode(str) {
  if (typeof str !== "string" || str.length === 0 || str.length % 4 !== 0 || !B64_RE.test(str)) {
    throw new Error("NIP44_BAD_BASE64");
  }
  let bin;
  try {
    bin = atob(str);
  } catch (_) {
    throw new Error("NIP44_BAD_BASE64");
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacSha256(key, msg) {
  const k = await globalThis.crypto.subtle.importKey(
    "raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", k, msg));
}

async function hkdfExpand(prk, info, length) {
  let t = new Uint8Array(0);
  const out = new Uint8Array(length);
  let pos = 0;
  let counter = 1;
  while (pos < length) {
    if (counter > 255) throw new Error("NIP44_HKDF_TOO_LONG");
    const data = new Uint8Array(t.length + info.length + 1);
    data.set(t, 0);
    data.set(info, t.length);
    data[t.length + info.length] = counter;
    t = await hmacSha256(prk, data);
    const take = Math.min(t.length, length - pos);
    out.set(t.subarray(0, take), pos);
    pos += take;
    counter++;
  }
  return out;
}

export function calcPaddedLen(unpaddedLen) {
  if (!Number.isInteger(unpaddedLen) || unpaddedLen < 1 || unpaddedLen > MAX_PLAINTEXT) {
    throw new Error("NIP44_BAD_PLAINTEXT_LENGTH");
  }
  if (unpaddedLen <= 32) return 32;
  const nextPower = Math.pow(2, Math.floor(Math.log2(unpaddedLen - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
}

export function pad(unpadded) {
  if (!(unpadded instanceof Uint8Array)) throw new Error("NIP44_BAD_PLAINTEXT");
  const n = unpadded.length;
  if (n < 1 || n > MAX_PLAINTEXT) throw new Error("NIP44_BAD_PLAINTEXT_LENGTH");
  const prefixLen = n >= EXTENDED_PREFIX_THRESHOLD ? 6 : 2;
  const paddedLen = calcPaddedLen(n);
  const out = new Uint8Array(prefixLen + paddedLen);
  if (prefixLen === 6) {
    out[0] = 0; out[1] = 0;
    new DataView(out.buffer).setUint32(2, n, false);
  } else {
    new DataView(out.buffer).setUint16(0, n, false);
  }
  out.set(unpadded, prefixLen);
  return out;
}

export function unpad(padded) {
  if (!(padded instanceof Uint8Array) || padded.length < 34) {
    throw new Error("NIP44_BAD_PADDING");
  }
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const firstTwo = dv.getUint16(0, false);
  let prefixLen;
  let n;
  if (firstTwo === 0) {
    if (padded.length < 6) throw new Error("NIP44_BAD_PADDING");
    n = dv.getUint32(2, false);
    if (n < EXTENDED_PREFIX_THRESHOLD) throw new Error("NIP44_BAD_PADDING");
    prefixLen = 6;
  } else {
    n = firstTwo;
    prefixLen = 2;
  }
  if (n === 0) throw new Error("NIP44_BAD_PADDING");
  if (padded.length !== prefixLen + calcPaddedLen(n)) throw new Error("NIP44_BAD_PADDING");
  for (let i = prefixLen + n; i < padded.length; i++) {
    if (padded[i] !== 0) throw new Error("NIP44_BAD_PADDING");
  }
  return padded.subarray(prefixLen, prefixLen + n).slice();
}

/** HKDF-Extract(salt="nip44-v2", IKM=shared_x) — conversation key. */
export async function conversationKeyFromShared(sharedX) {
  if (!(sharedX instanceof Uint8Array) || sharedX.length !== 32) {
    throw new Error("NIP44_BAD_SHARED_SECRET");
  }
  return hmacSha256(te.encode("nip44-v2"), sharedX);
}

/**
 * Derive the NIP-44 v2 conversation key. `ecdh(skBytes, peerXonlyBytes)` must
 * resolve to the 32-byte raw shared x-coordinate (ABI v6 `SECP_ECDH`).
 */
export async function getConversationKey(secretKey, peerPubXonly, ecdh) {
  if (typeof ecdh !== "function") throw new Error("NIP44_ECDH_REQUIRED");
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) {
    throw new Error("NIP44_BAD_SECRET_KEY");
  }
  if (!(peerPubXonly instanceof Uint8Array) || peerPubXonly.length !== 32) {
    throw new Error("NIP44_BAD_PUBLIC_KEY");
  }
  const shared = await ecdh(secretKey, peerPubXonly);
  if (!(shared instanceof Uint8Array) || shared.length !== 32) {
    throw new Error("NIP44_BAD_SHARED_SECRET");
  }
  return conversationKeyFromShared(shared);
}

/** Convenience wrapper for the signer ABI: `signer("SECP_ECDH", ...)`. */
export async function conversationKeyFromSigner({ skHex, peerPubHex, signer }) {
  const ecdh = async (sk, peer) => {
    const { sharedHex } = await signer("SECP_ECDH", {
      skHex: toHex(sk),
      peerPubHex: toHex(peer)
    });
    return fromHex(sharedHex);
  };
  return getConversationKey(fromHex(skHex), fromHex(peerPubHex), ecdh);
}

export async function getMessageKeys(conversationKey, nonce) {
  if (!(conversationKey instanceof Uint8Array) || conversationKey.length !== 32) {
    throw new Error("NIP44_BAD_CONVERSATION_KEY");
  }
  if (!(nonce instanceof Uint8Array) || nonce.length !== 32) {
    throw new Error("NIP44_BAD_NONCE");
  }
  const keys = await hkdfExpand(conversationKey, nonce, 76);
  return {
    chachaKey: keys.subarray(0, 32),
    chachaNonce: keys.subarray(32, 44),
    hmacKey: keys.subarray(44, 76)
  };
}

export async function encrypt(plaintext, conversationKey, nonce) {
  const bytes = typeof plaintext === "string" ? te.encode(plaintext) : plaintext;
  if (!(bytes instanceof Uint8Array)) throw new Error("NIP44_BAD_PLAINTEXT");
  if (bytes.length < 1 || bytes.length > MAX_PLAINTEXT) {
    throw new Error("NIP44_BAD_PLAINTEXT_LENGTH");
  }
  let n = nonce;
  if (n === undefined) {
    n = globalThis.crypto.getRandomValues(new Uint8Array(32));
  }
  if (!(n instanceof Uint8Array) || n.length !== 32) throw new Error("NIP44_BAD_NONCE");
  const { chachaKey, chachaNonce, hmacKey } = await getMessageKeys(conversationKey, n);
  const padded = pad(bytes);
  const ciphertext = chacha20(chachaKey, chachaNonce, padded, 0);
  const aad = new Uint8Array(n.length + ciphertext.length);
  aad.set(n, 0);
  aad.set(ciphertext, n.length);
  const mac = await hmacSha256(hmacKey, aad);
  const payload = new Uint8Array(1 + n.length + ciphertext.length + mac.length);
  payload[0] = V2;
  payload.set(n, 1);
  payload.set(ciphertext, 33);
  payload.set(mac, 33 + ciphertext.length);
  return b64encode(payload);
}

export async function decrypt(payload, conversationKey) {
  if (typeof payload !== "string" || payload.length === 0) {
    throw new Error("NIP44_BAD_PAYLOAD_LENGTH");
  }
  if (payload[0] === "#") throw new Error("NIP44_UNKNOWN_VERSION");
  if (payload.length < MIN_PAYLOAD_CHARS) throw new Error("NIP44_BAD_PAYLOAD_LENGTH");
  const raw = b64decode(payload);
  if (raw.length < MIN_DECODED_BYTES) throw new Error("NIP44_BAD_PAYLOAD_LENGTH");
  if (raw[0] !== V2) throw new Error("NIP44_UNKNOWN_VERSION");
  const nonce = raw.subarray(1, 33);
  const ciphertext = raw.subarray(33, raw.length - 32);
  if (ciphertext.length < 34) throw new Error("NIP44_BAD_PAYLOAD_LENGTH");
  const mac = raw.subarray(raw.length - 32);
  const { chachaKey, chachaNonce, hmacKey } = await getMessageKeys(conversationKey, nonce);
  const aad = new Uint8Array(nonce.length + ciphertext.length);
  aad.set(nonce, 0);
  aad.set(ciphertext, nonce.length);
  const expected = await hmacSha256(hmacKey, aad);
  if (!bytesEqualCT(mac, expected)) throw new Error("NIP44_BAD_MAC");
  const padded = chacha20(chachaKey, chachaNonce, ciphertext, 0);
  const plain = unpad(padded);
  return td.decode(plain);
}

function toHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("NIP44_BAD_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
