// Coordinator side of the RoboSats-Monero 2-of-3 FROST escrow.
// Speaks the real monero_2of3.wasm ABI v7 via signer_abi.mjs (createSignerAbi).
// Every call is stateless: WASM handles live in process memory, so each call
// replays the deterministic seed(s) to rebuild the same handle.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createSignerAbi } from "./signer_abi.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_WASM = path.join(HERE, "monero_2of3.wasm");

async function loadAbi(wasmPath) {
  const bytes = fs.readFileSync(wasmPath || DEFAULT_WASM);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return createSignerAbi(instance.exports);
}

export async function runOp(req, abi) {
  const call = (op, payload) => abi.call(op, payload);
  switch (req.op) {
    case "COORD_ID": {
      const id = call("DKG_ID_PUB", { idPrivHex: req.idPrivHex });
      return { pubkeyHex: id.pubHex };
    }
    case "DKG_R1": {
      const r1 = call("DKG_R1", {
        index: req.index,
        t: 2,
        n: 3,
        seedHex: req.seedHex,
        idPrivHex: req.idPrivHex
      });
      return { r1PackageHex: r1.packetHex };
    }
    case "DKG_R2": {
      const r1 = call("DKG_R1", {
        index: req.index,
        t: 2,
        n: 3,
        seedHex: req.r1SeedHex,
        idPrivHex: req.idPrivHex
      });
      const r2 = call("DKG_R2", {
        handle: r1.handle,
        seedHex: req.seedHex,
        r1Hex: req.r1Hex,
        pinsHex: req.pinsHex
      });
      return { r2Hex: r2.r2Hex };
    }
    case "DKG_FINALIZE": {
      const r1 = call("DKG_R1", {
        index: req.index,
        t: 2,
        n: 3,
        seedHex: req.r1SeedHex,
        idPrivHex: req.idPrivHex
      });
      const r2 = call("DKG_R2", {
        handle: r1.handle,
        seedHex: req.r2SeedHex,
        r1Hex: req.r1Hex,
        pinsHex: req.pinsHex
      });
      const fin = call("DKG_FINALIZE", {
        handle: r1.handle,
        r1Hex: req.r1Hex,
        pinsHex: req.pinsHex,
        r2Hex: req.r2Hex
      });
      const addr = call("ENCODE_ADDRESS", {
        net: req.network,
        spendPubHex: fin.groupPubHex,
        viewScalarHex: fin.viewScalarHex
      });
      return {
        groupPubHex: fin.groupPubHex,
        viewScalarHex: fin.viewScalarHex,
        keysHex: fin.keysHex,
        depositAddress: addr.address
      };
    }
    case "VERIFY_SIGNED_TX": {
      if (!abi.hasVerifySignedTx || !abi.hasVerifySignedTx()) {
        return { supported: false };
      }
      const v = call("VERIFY_SIGNED_TX", {
        proposalHex: req.proposalHex,
        signedTxHex: req.signedTxHex
      });
      return { supported: true, txidHex: v.txidHex };
    }
    case "VERIFY_PROPOSAL": {
      if (typeof req.txLockDigestHex !== "string" || req.txLockDigestHex.length !== 64) {
        throw new Error("VERIFY_PROPOSAL requires 32-byte txLockDigestHex");
      }
      call("TX_PREPROCESS", {
        keysHex: req.keysHex,
        txHex: req.txHex,
        seedHex: "00".repeat(32),
        txLockDigestHex: req.txLockDigestHex
      });
      return { valid: true };
    }
    case "TX_PREPROCESS": {
      const pre = call("TX_PREPROCESS", {
        keysHex: req.keysHex,
        txHex: req.txHex,
        seedHex: req.seedHex,
        txLockDigestHex: req.txLockDigestHex
      });
      return { preprocessHex: pre.preprocessHex };
    }
    case "TX_SHARE": {
      const pre = call("TX_PREPROCESS", {
        keysHex: req.keysHex,
        txHex: req.txHex,
        seedHex: req.seedHex,
        txLockDigestHex: req.txLockDigestHex
      });
      const share = call("TX_SHARE", { handle: pre.handle, others: req.others });
      return { shareHex: share.shareHex };
    }
    case "TX_COMPLETE": {
      const pre = call("TX_PREPROCESS", {
        keysHex: req.keysHex,
        txHex: req.txHex,
        seedHex: req.seedHex,
        txLockDigestHex: req.txLockDigestHex
      });
      // tx_share moves the session from Preprocessed -> Signing; replay it so
      // TX_COMPLETE sees the state it expects.
      call("TX_SHARE", { handle: pre.handle, others: req.others });
      const done = call("TX_COMPLETE", { handle: pre.handle, shares: req.shares });
      return { txidHex: done.txidHex, finalTxHex: done.txHex };
    }
    default:
      throw new Error(`Unsupported signer op: ${req.op}`);
  }
}

async function cli() {
  const req = JSON.parse(fs.readFileSync(0, "utf8"));
  const abi = await loadAbi(req.wasmPath);
  const result = await runOp(req, abi);
  process.stdout.write(JSON.stringify({ ok: true, result }));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cli().catch((err) => {
    process.stdout.write(JSON.stringify({ ok: false, error: String(err?.message || err) }));
    process.exitCode = 1;
  });
}
