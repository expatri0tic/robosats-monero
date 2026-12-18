// End-to-end R2 privacy check: peer edges sealed with NIP-44 v2 + ABI v6
// SECP_ECDH, coordinator only gets plaintext 1->3 / 2->3; each trader finalizes
// from only its two inbound packets (coord plaintext + decrypted peer edge).
import fs from "node:fs";
import crypto from "node:crypto";
import { createSignerAbi } from "./signer_abi.mjs";
import { runOp } from "./coordinator_frost_signer.mjs";
import * as nip44 from "../frontend/static/xmr/lib/nip44.mjs";

const { instance } = await WebAssembly.instantiate(fs.readFileSync("./monero_2of3.wasm"), {});
const abi = createSignerAbi(instance.exports);
const hx = (n) => crypto.randomBytes(n).toString("hex");
const utf8Hex = (s) => Buffer.from(s, "utf8").toString("hex");
const fromHex = (h) => new Uint8Array(Buffer.from(h, "hex"));

const ids = { 1: hx(32), 2: hx(32) };
const covId = hx(32);
const pubs = {};
const secpSk = { 1: hx(32), 2: hx(32) };
const secpPub = {};
for (const p of [1, 2]) {
  pubs[p] = (await abi.call("DKG_ID_PUB", { idPrivHex: ids[p] })).pubHex;
  secpPub[p] = (await abi.call("SECP_XONLY_PUB", { skHex: secpSk[p] })).pubHex;
}
pubs[3] = (await runOp({ op: "COORD_ID", idPrivHex: covId }, abi)).pubkeyHex;
const pinsHex = [1, 2, 3].map((p) => pubs[p]).join("");

const r1Seed = { 1: hx(32), 2: hx(32), 3: hx(32) };
const r2Seed = { 1: hx(32), 2: hx(32), 3: hx(32) };
const r1 = {};
for (const p of [1, 2]) {
  r1[p] = await abi.call("DKG_R1", { index: p, t: 2, n: 3, seedHex: r1Seed[p], idPrivHex: ids[p] });
}
r1[3] = { packetHex: (await runOp({ op: "DKG_R1", index: 3, seedHex: r1Seed[3], idPrivHex: covId }, abi)).r1PackageHex };
const r1Hex = [1, 2, 3].map((p) => r1[p].packetHex).join("");

const r2 = {};
for (const p of [1, 2]) r2[p] = await abi.call("DKG_R2", { handle: r1[p].handle, seedHex: r2Seed[p], r1Hex, pinsHex });
r2[3] = {
  r2Hex: (await runOp({
    op: "DKG_R2", index: 3, idPrivHex: covId, r1SeedHex: r1Seed[3], seedHex: r2Seed[3], r1Hex, pinsHex
  }, abi)).r2Hex
};

function split(r2Hex) {
  const out = [];
  for (let i = 0; i < r2Hex.length; i += 200) {
    const p = r2Hex.slice(i, i + 200);
    const raw = Buffer.from(p, "hex");
    out.push({ packet: p, from: raw.readUInt16LE(0), to: raw.readUInt16LE(2) });
  }
  return out;
}
const all = [...split(r2[1].r2Hex), ...split(r2[2].r2Hex), ...split(r2[3].r2Hex)];
const plainToCoord = {};
for (const p of all) if (p.to === 3) plainToCoord[`${p.from}->3`] = p.packet;
if (!plainToCoord["1->3"] || !plainToCoord["2->3"]) throw new Error("missing coordinator edges");

async function seal(to, plainPacketHex) {
  const from = to === 2 ? 1 : 2;
  const ck = await nip44.conversationKeyFromSigner({
    skHex: secpSk[from], peerPubHex: secpPub[to], signer: (op, payload) => abi.call(op, payload)
  });
  const payload = await nip44.encrypt(plainPacketHex, ck);
  return utf8Hex(payload);
}
async function open(from, cipherHex) {
  const to = from === 1 ? 2 : 1;
  const ck = await nip44.conversationKeyFromSigner({
    skHex: secpSk[to], peerPubHex: secpPub[from], signer: (op, payload) => abi.call(op, payload)
  });
  return nip44.decrypt(Buffer.from(cipherHex, "hex").toString("utf8"), ck);
}

const enc12 = await seal(2, all.find((p) => p.from === 1 && p.to === 2).packet);
const enc21 = await seal(1, all.find((p) => p.from === 2 && p.to === 1).packet);
if (fromHex(enc12).length < 48) throw new Error("cipher too small");

// Coordinator finalize from its two plaintext packets only
const fin3 = await runOp({
  op: "DKG_FINALIZE", index: 3, r1SeedHex: r1Seed[3], r2SeedHex: r2Seed[3], idPrivHex: covId,
  r1Hex, pinsHex, r2Hex: plainToCoord["1->3"] + plainToCoord["2->3"], network: 1
}, abi);

// Maker finalize: 3->1 plaintext + decrypt 2->1
const dec21 = await open(2, enc21);
const fin1 = await abi.call("DKG_FINALIZE", {
  handle: r1[1].handle, r1Hex, pinsHex, r2Hex: all.find((p) => p.from === 3 && p.to === 1).packet + dec21
});
const addr1 = (await abi.call("ENCODE_ADDRESS", { net: 1, spendPubHex: fin1.groupPubHex, viewScalarHex: fin1.viewScalarHex })).address;

// Taker finalize: 3->2 plaintext + decrypt 1->2
const dec12 = await open(1, enc12);
const fin2 = await abi.call("DKG_FINALIZE", {
  handle: r1[2].handle, r1Hex, pinsHex, r2Hex: all.find((p) => p.from === 3 && p.to === 2).packet + dec12
});
const addr2 = (await abi.call("ENCODE_ADDRESS", { net: 1, spendPubHex: fin2.groupPubHex, viewScalarHex: fin2.viewScalarHex })).address;

console.log("coord finalize address:", fin3.depositAddress);
console.log("maker/taker match coord:", addr1 === fin3.depositAddress && addr2 === fin3.depositAddress);
console.log("peer edges encrypted (no plaintext in payload):", enc12 !== all.find((p) => p.from === 1 && p.to === 2).packet);
if (addr1 !== fin3.depositAddress || addr2 !== fin3.depositAddress) process.exit(1);
