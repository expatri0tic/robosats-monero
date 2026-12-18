// Pure C-ABI wrapper for monero_2of3.wasm. No DOM, no network.
// Shared by the airgapped WebWorker (client/vault-worker.js) and the Node
// trade-room integration test, so both drive the exact same code path.
import { bytesToHex } from "./ed25519.mjs";

export const SIGNER_OPS = new Set([
  "DKG_ID_PUB",
  "DKG_R1",
  "DKG_R2",
  "DKG_FINALIZE",
  "ENCODE_ADDRESS",
  "TEST_RING",
  "TEST_INPUT",
  "BUILD_TX",
  "SIGN_PREPROCESS",
  "SIGN_SHARE",
  "SIGN_COMPLETE",
  "TX_PREPROCESS",
  "TX_SHARE",
  "TX_COMPLETE",
  "VERIFY_SIGNED_TX",
  "SECP_XONLY_PUB",
  "BIP340_SIGN",
  "BIP340_VERIFY",
  "SECP_ECDH"
]);

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("BAD_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const toHex = (b) => bytesToHex(b instanceof Uint8Array ? b : new Uint8Array(b));

function frameAll(list) {
  const chunks = [];
  let total = 0;
  for (const item of list) {
    const body = hexToBytes(item.bytesHex);
    const head = new Uint8Array(6);
    const dv = new DataView(head.buffer);
    dv.setUint16(0, item.participant, true);
    dv.setUint32(2, body.length, true);
    chunks.push(head, body);
    total += 6 + body.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function u32le(b, off) {
  return new DataView(b.buffer, b.byteOffset + off, 4).getUint32(0, true);
}

function u64le(b, off) {
  return new DataView(b.buffer, b.byteOffset + off, 8).getBigUint64(0, true);
}

const dec = new TextDecoder();
const enc = new TextEncoder();

export function createSignerAbi(e) {
  function abiCall(inBlobs, outCap, invoke) {
    const allocated = [];
    const ptrs = [];
    try {
      for (const b of inBlobs) {
        if (!b || b.length === 0) {
          ptrs.push(0);
          continue;
        }
        const p = e.xalloc(b.length);
        if (!p) throw new Error("XALLOC_FAILED");
        allocated.push([p, b.length]);
        new Uint8Array(e.memory.buffer, p, b.length).set(b);
        ptrs.push(p);
      }
      const outPtr = e.xalloc(outCap);
      if (!outPtr) throw new Error("XALLOC_FAILED");
      allocated.push([outPtr, outCap]);
      const n = invoke(e, ptrs, outPtr, outCap);
      if (n < 0) throw new Error(`WASM_ABI_ERROR:${n}`);
      if (n === 0) return new Uint8Array(0);
      return new Uint8Array(e.memory.buffer, outPtr, n).slice();
    } finally {
      for (const [p, len] of allocated) {
        try {
          e.xfree(p, len);
        } catch (_) {
          // best-effort free
        }
      }
    }
  }

  function call(op, payload = {}) {
    if (op === "DKG_ID_PUB") {
      const idPriv = hexToBytes(payload.idPrivHex);
      const out = abiCall([idPriv], 64, (ex, p, o, cap) => ex.xmr_dkg_id_pub(p[0], 32, o, cap));
      return { pubHex: toHex(out) };
    }
    if (op === "DKG_R1") {
      const seed = hexToBytes(payload.seedHex);
      const idPriv = hexToBytes(payload.idPrivHex);
      const out = abiCall([seed, idPriv], 1024, (ex, p, o, cap) =>
        ex.xmr_dkg_r1(payload.index, payload.t, payload.n, p[0], 32, p[1], 32, o, cap)
      );
      return { handle: u32le(out, 0), packetHex: toHex(out.subarray(4)) };
    }
    if (op === "DKG_R2") {
      const seed = hexToBytes(payload.seedHex);
      const r1 = hexToBytes(payload.r1Hex);
      const pins = hexToBytes(payload.pinsHex);
      const out = abiCall([seed, r1, pins], 4096, (ex, p, o, cap) =>
        ex.xmr_dkg_r2(payload.handle, p[0], 32, p[1], r1.length, p[2], pins.length, o, cap)
      );
      return { r2Hex: toHex(out) };
    }
    if (op === "DKG_FINALIZE") {
      const r1 = hexToBytes(payload.r1Hex);
      const pins = hexToBytes(payload.pinsHex);
      const r2 = hexToBytes(payload.r2Hex);
      const out = abiCall([r1, pins, r2], 4096, (ex, p, o, cap) =>
        ex.xmr_dkg_finalize(payload.handle, p[0], r1.length, p[1], pins.length, p[2], r2.length, o, cap)
      );
      const groupPub = out.subarray(0, 32);
      const keys = out.subarray(32);
      const vs = abiCall([groupPub], 64, (ex, p, o, cap) => ex.xmr_view_scalar(p[0], 32, o, cap));
      return {
        groupPubHex: toHex(groupPub),
        keysHex: toHex(keys),
        viewScalarHex: toHex(vs)
      };
    }
    if (op === "TEST_RING") {
      const groupPub = hexToBytes(payload.groupPubHex);
      const out = abiCall([groupPub], 4096, (ex, p, o, cap) =>
        ex.xmr_test_ring(p[0], 32, BigInt(payload.seed), o, cap)
      );
      const count = u32le(out, 0);
      const ringEnd = 4 + count * 72;
      return {
        ringHex: toHex(out.subarray(0, ringEnd)),
        maskHex: toHex(out.subarray(ringEnd, ringEnd + 32)),
        pseudoHex: toHex(out.subarray(ringEnd + 32, ringEnd + 64)),
        msgHex: toHex(out.subarray(ringEnd + 64, ringEnd + 96)),
        realIndex: 3,
        amount: "2395898000000"
      };
    }
    if (op === "ENCODE_ADDRESS") {
      const spend = hexToBytes(payload.spendPubHex);
      const view = hexToBytes(payload.viewScalarHex);
      const out = abiCall([spend, view], 256, (ex, p, o, cap) =>
        ex.xmr_encode_address(payload.net, p[0], spend.length, p[1], view.length, o, cap)
      );
      return { address: dec.decode(out) };
    }
    if (op === "TEST_INPUT") {
      const group = hexToBytes(payload.groupPubHex);
      const out = abiCall([group], 4096, (ex, p, o, cap) =>
        ex.xmr_test_input(p[0], 32, BigInt(payload.seed), o, cap)
      );
      return { inputsHex: toHex(out) };
    }
    if (op === "BUILD_TX") {
      const ovk = hexToBytes(payload.ovkHex);
      const inputs = hexToBytes(payload.inputsHex);
      const recipient = enc.encode(payload.recipient);
      const tip = payload.tip ? enc.encode(payload.tip) : new Uint8Array(0);
      const change = payload.change ? enc.encode(payload.change) : new Uint8Array(0);
      const out = abiCall([ovk, inputs, recipient, tip, change], 24576, (ex, p, o, cap) =>
        ex.xmr_build_tx(
          payload.hf, payload.net,
          p[0], ovk.length,
          p[1], inputs.length,
          p[2], recipient.length,
          p[3], tip.length,
          payload.tipBps || 0,
          p[4], change.length,
          BigInt(payload.feePerWeight), BigInt(payload.feeMask),
          o, cap
        )
      );
      if (out[0] !== 1) throw new Error("BUILD_TX_BAD_VERSION");
      const minerFee = u64le(out, 1);
      const principal = u64le(out, 9);
      const tipAmount = u64le(out, 17);
      const txLen = u32le(out, 25);
      let off = 29;
      const txHex = toHex(out.subarray(off, off + txLen));
      off += txLen;
      const nkeys = u32le(out, off);
      off += 4;
      const txKeys = [];
      for (let i = 0; i < nkeys; i++) {
        txKeys.push(toHex(out.subarray(off, off + 32)));
        off += 32;
      }
      if (off + 32 !== out.length) throw new Error("BUILD_TX_BAD_LENGTH");
      const txLockDigestHex = toHex(out.subarray(off, off + 32));
      return {
        minerFee: minerFee.toString(),
        principal: principal.toString(),
        tip: tipAmount.toString(),
        txHex,
        txKeys,
        txLockDigestHex
      };
    }
    if (op === "SIGN_PREPROCESS") {
      const keys = hexToBytes(payload.keysHex);
      const ring = hexToBytes(payload.ringHex);
      const mask = hexToBytes(payload.maskHex);
      const pseudo = hexToBytes(payload.pseudoHex);
      const msg = hexToBytes(payload.msgHex);
      const seed = hexToBytes(payload.seedHex);
      const amount = BigInt(payload.amount);
      const out = abiCall([keys, ring, mask, pseudo, msg, seed], 4096, (ex, p, o, cap) =>
        ex.xmr_sign_preprocess(
          p[0], keys.length, p[1], ring.length, payload.realIndex,
          p[2], mask.length, amount, p[3], pseudo.length,
          p[4], msg.length, p[5], seed.length, o, cap
        )
      );
      return { handle: u32le(out, 0), preprocessHex: toHex(out.subarray(4)) };
    }
    if (op === "SIGN_SHARE") {
      const others = frameAll(payload.others || []);
      const msg = hexToBytes(payload.msgHex);
      const out = abiCall([others, msg], 1024, (ex, p, o, cap) =>
        ex.xmr_sign_share(payload.handle, p[0], others.length, p[1], 32, o, cap)
      );
      return { shareHex: toHex(out) };
    }
    if (op === "SIGN_COMPLETE") {
      const shares = frameAll(payload.shares || []);
      const out = abiCall([shares], 4096, (ex, p, o, cap) =>
        ex.xmr_sign_complete(payload.handle, p[0], shares.length, o, cap)
      );
      return { sigHex: toHex(out) };
    }
    if (op === "TX_PREPROCESS") {
      const keys = hexToBytes(payload.keysHex);
      const tx = hexToBytes(payload.txHex);
      const seed = hexToBytes(payload.seedHex);
      const expected = payload.txLockDigestHex ? hexToBytes(payload.txLockDigestHex) : new Uint8Array(0);
      const out = abiCall([keys, tx, seed, expected], 8192, (ex, p, o, cap) =>
        ex.xmr_tx_preprocess(
          p[0], keys.length, p[1], tx.length, p[2], seed.length,
          p[3], expected.length, o, cap
        )
      );
      return { handle: u32le(out, 0), preprocessHex: toHex(out.subarray(4)) };
    }
    if (op === "TX_SHARE") {
      const others = frameAll(payload.others || []);
      const out = abiCall([others], 8192, (ex, p, o, cap) =>
        ex.xmr_tx_share(payload.handle, p[0], others.length, o, cap)
      );
      return { shareHex: toHex(out) };
    }
    if (op === "TX_COMPLETE") {
      const shares = frameAll(payload.shares || []);
      const out = abiCall([shares], 32768, (ex, p, o, cap) =>
        ex.xmr_tx_complete(payload.handle, p[0], shares.length, o, cap)
      );
      return { txidHex: toHex(out.subarray(0, 32)), txHex: toHex(out.subarray(32)) };
    }
    if (op === "VERIFY_SIGNED_TX") {
      if (typeof e.xmr_verify_signed_tx !== "function") {
        throw new Error("WASM_EXPORT_MISSING:xmr_verify_signed_tx");
      }
      const proposal = hexToBytes(payload.proposalHex);
      const signed = hexToBytes(payload.signedTxHex);
      const out = abiCall([proposal, signed], 64, (ex, p, o, cap) =>
        ex.xmr_verify_signed_tx(p[0], proposal.length, p[1], signed.length, o, cap)
      );
      return { txidHex: toHex(out.subarray(0, 32)) };
    }
    if (op === "SECP_XONLY_PUB") {
      const sk = hexToBytes(payload.skHex);
      const out = abiCall([sk], 64, (ex, p, o, cap) => ex.xmr_secp_xonly_pub(p[0], sk.length, o, cap));
      return { pubHex: toHex(out) };
    }
    if (op === "BIP340_SIGN") {
      const sk = hexToBytes(payload.skHex);
      const msg = hexToBytes(payload.msgHex);
      const aux = hexToBytes(payload.auxHex);
      const out = abiCall([sk, msg, aux], 128, (ex, p, o, cap) =>
        ex.xmr_bip340_sign(p[0], sk.length, p[1], msg.length, p[2], aux.length, o, cap)
      );
      return { sigHex: toHex(out) };
    }
    if (op === "BIP340_VERIFY") {
      const pub = hexToBytes(payload.pubHex);
      const msg = hexToBytes(payload.msgHex);
      const sig = hexToBytes(payload.sigHex);
      const allocated = [];
      const ptrs = [];
      try {
        for (const b of [pub, msg, sig]) {
          if (!b.length) { ptrs.push(0); continue; }
          const p = e.xalloc(b.length);
          if (!p) throw new Error("XALLOC_FAILED");
          allocated.push([p, b.length]);
          new Uint8Array(e.memory.buffer, p, b.length).set(b);
          ptrs.push(p);
        }
        const r = e.xmr_bip340_verify(ptrs[0], pub.length, ptrs[1], msg.length, ptrs[2], sig.length);
        if (r < 0) throw new Error(`WASM_ABI_ERROR:${r}`);
        return { valid: r === 1 };
      } finally {
        for (const [p, len] of allocated) {
          try { e.xfree(p, len); } catch (_) { /* best-effort free */ }
        }
      }
    }
    if (op === "SECP_ECDH") {
      const sk = hexToBytes(payload.skHex);
      const peer = hexToBytes(payload.peerPubHex);
      const out = abiCall([sk, peer], 64, (ex, p, o, cap) =>
        ex.xmr_secp_ecdh(p[0], sk.length, p[1], peer.length, o, cap)
      );
      return { sharedHex: toHex(out) };
    }
    throw new Error(`UNKNOWN_SIGNER_OP: ${op}`);
  }

  return {
    ops: SIGNER_OPS,
    call,
    abiCall,
    frameAll,
    hasVerifySignedTx: () => typeof e.xmr_verify_signed_tx === "function"
  };
}
