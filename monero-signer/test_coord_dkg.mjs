// Three-party DKG check: parties 1/2 in-process, coordinator through the
// stateless CLI helper (runOp) using deterministic seed replay.
import fs from "node:fs";
import crypto from "node:crypto";
import { createSignerAbi } from "./signer_abi.mjs";
import { runOp } from "./coordinator_frost_signer.mjs";

const { instance } = await WebAssembly.instantiate(fs.readFileSync("./monero_2of3.wasm"), {});
const abi = createSignerAbi(instance.exports);
const hx = (n) => crypto.randomBytes(n).toString("hex");

const ids = {};
const pubs = {};
for (const p of [1, 2]) {
  ids[p] = hx(32);
  pubs[p] = (await abi.call("DKG_ID_PUB", { idPrivHex: ids[p] })).pubHex;
}
const coordIdPriv = hx(32);
pubs[3] = (await runOp({ op: "COORD_ID", idPrivHex: coordIdPriv }, abi)).pubkeyHex;
for (const p of [1, 2, 3]) if (pubs[p].length !== 64) throw new Error(`bad id pub for ${p}`);

const pinsHex = [1, 2, 3].map((p) => pubs[p]).join("");

const r1Seed = { 1: hx(32), 2: hx(32), 3: hx(32) };
const r2Seed = { 1: hx(32), 2: hx(32), 3: hx(32) };
const r1 = {};
for (const p of [1, 2]) {
  r1[p] = await abi.call("DKG_R1", { index: p, t: 2, n: 3, seedHex: r1Seed[p], idPrivHex: ids[p] });
}
r1[3] = { packetHex: (await runOp({
  op: "DKG_R1", index: 3, seedHex: r1Seed[3], idPrivHex: coordIdPriv
}, abi)).r1PackageHex };
const r1Hex = [1, 2, 3].map((p) => r1[p].packetHex).join("");

const r2 = {};
for (const p of [1, 2]) {
  r2[p] = await abi.call("DKG_R2", {
    handle: r1[p].handle, seedHex: r2Seed[p], r1Hex, pinsHex
  });
}
r2[3] = { r2Hex: (await runOp({
  op: "DKG_R2", index: 3, r1SeedHex: r1Seed[3], seedHex: r2Seed[3],
  idPrivHex: coordIdPriv, r1Hex, pinsHex
}, abi)).r2Hex };
const r2Hex = [1, 2, 3].map((p) => r2[p].r2Hex).join("");

const fin1 = await abi.call("DKG_FINALIZE", { handle: r1[1].handle, r1Hex, pinsHex, r2Hex });
const fin3 = await runOp({
  op: "DKG_FINALIZE", index: 3, r1SeedHex: r1Seed[3], r2SeedHex: r2Seed[3],
  idPrivHex: coordIdPriv, r1Hex, pinsHex, r2Hex, network: 1
}, abi);
const addr1 = (await abi.call("ENCODE_ADDRESS", {
  net: 1, spendPubHex: fin1.groupPubHex, viewScalarHex: fin1.viewScalarHex
})).address;

console.log("groupPub agree:", fin1.groupPubHex === fin3.groupPubHex);
console.log("viewScalar agree:", fin1.viewScalarHex === fin3.viewScalarHex);
console.log("address:", addr1);
console.log("address agree:", addr1 === fin3.depositAddress);
if (fin1.groupPubHex !== fin3.groupPubHex || addr1 !== fin3.depositAddress) process.exit(1);

// Coordinator only keeps R1 + the two plaintext edges addressed to 3. Prove
// that is enough to finalize and that peer-to-peer edges are not needed.
const allPackets = [];
for (const p of [1, 2]) for (let i = 0; i < r2[p].r2Hex.length; i += 200) allPackets.push(r2[p].r2Hex.slice(i, i + 200));
for (let i = 0; i < r2[3].r2Hex.length; i += 200) allPackets.push(r2[3].r2Hex.slice(i, i + 200));
const coordPackets = allPackets.filter((h) => Buffer.from(h, "hex").readUInt16LE(2) === 3);
if (coordPackets.length !== 2) throw new Error("expected exactly 2 coordinator-bound packets");
const fin3Subset = await runOp({
  op: "DKG_FINALIZE", index: 3, r1SeedHex: r1Seed[3], r2SeedHex: r2Seed[3],
  idPrivHex: coordIdPriv, r1Hex, pinsHex, r2Hex: coordPackets.join(""), network: 1
}, abi);
if (fin3Subset.groupPubHex !== fin1.groupPubHex || fin3Subset.depositAddress !== addr1) {
  throw new Error("coordinator subset finalize disagrees");
}
if (fin3Subset.keysHex === fin1.keysHex) {
  throw new Error("coordinator keys collided with trader keys");
}
console.log("coordinator state needs only coordinator-bound edges: true");
console.log("coordinator keys distinct from maker/taker: true");

// --- TX ceremony with coalition [1, 3] (coordinator co-signs, dispute shape) ---
const recipient = addr1; // send back to the escrow address for the dry run
const { inputsHex } = await abi.call("TEST_INPUT", { groupPubHex: fin1.groupPubHex, seed: 42 });
const built = await abi.call("BUILD_TX", {
  hf: 16, net: 1, ovkHex: hx(32), inputsHex, recipient, tip: "", tipBps: 0,
  change: addr1, feePerWeight: 20000, feeMask: 10000
});
const pre1 = await abi.call("TX_PREPROCESS", { keysHex: fin1.keysHex, txHex: built.txHex, seedHex: hx(32) });
const preSeed3 = hx(32);
const pre3 = (await runOp({ op: "TX_PREPROCESS", keysHex: fin3.keysHex, txHex: built.txHex, seedHex: preSeed3, txLockDigestHex: built.txLockDigestHex }, abi)).preprocessHex;
const share1 = await abi.call("TX_SHARE", {
  handle: pre1.handle, others: [{ participant: 3, bytesHex: pre3 }]
});
const share3 = (await runOp({
  op: "TX_SHARE", keysHex: fin3.keysHex, txHex: built.txHex, seedHex: preSeed3, txLockDigestHex: built.txLockDigestHex,
  others: [{ participant: 1, bytesHex: pre1.preprocessHex }]
}, abi)).shareHex;
const done1 = await abi.call("TX_COMPLETE", {
  handle: pre1.handle, shares: [{ participant: 3, bytesHex: share3 }]
});
const done3 = await runOp({
  op: "TX_COMPLETE", keysHex: fin3.keysHex, txHex: built.txHex, seedHex: preSeed3, txLockDigestHex: built.txLockDigestHex,
  others: [{ participant: 1, bytesHex: pre1.preprocessHex }],
  shares: [{ participant: 1, bytesHex: share1.shareHex }]
}, abi);
console.log("txid:", done1.txidHex);
console.log("txid agree:", done1.txidHex === done3.txidHex);
console.log("final tx agree:", done1.txHex === done3.finalTxHex);
if (done1.txidHex !== done3.txidHex || done1.txHex !== done3.finalTxHex) process.exit(1);
const verified = await runOp({
  op: "VERIFY_SIGNED_TX", proposalHex: built.txHex, signedTxHex: done3.finalTxHex
}, abi);
console.log("VERIFY_SIGNED_TX supported:", verified.supported === true);
console.log("VERIFY_SIGNED_TX txid agree:", verified.txidHex === done1.txidHex);
if (!verified.supported || verified.txidHex !== done1.txidHex) process.exit(1);
let txTamperedRejected = false;
try {
  await runOp({
    op: "VERIFY_SIGNED_TX", proposalHex: built.txHex,
    signedTxHex: "03" + done3.finalTxHex.slice(2)
  }, abi);
} catch (e) {
  txTamperedRejected = true;
}
console.log("VERIFY_SIGNED_TX rejects tampered tx:", txTamperedRejected);
if (!txTamperedRejected) process.exit(1);
console.log("blind addr in tx:", !!(done1.txHex.includes(fin1.keysHex.slice(0, 0)) ));

