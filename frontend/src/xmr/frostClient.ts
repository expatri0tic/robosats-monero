// Frontend client for the RoboSats-Monero 2-of-3 FROST escrow API.
// Static worker/ABI assets live under /static/xmr/ (RoboSats serves
// frontend/static at /static/). No network access happens inside the worker.

export type XmrState = {
  phase: string;
  network: number;
  caller_participant_id: 1 | 2;
  revision: number;
  peer_pins: Record<string, string>;
  peer_secp: Record<string, string>;
  pins: string[];
  r1: Record<string, string>;
  r2_plain_for_caller: Record<string, string>;
  r2_encrypted_for_caller: Record<string, string>;
  r2_submitted_edges?: string[];
  deposit_address: string;
  group_pub_hex: string;
  locked_tx_digest_hex: string;
  active_attempt_hex: string;
  tx_proposal_hex: string;
  signer_quorum: number[];
  tx_preprocess: Record<string, string>;
  tx_shares: Record<string, string>;
  final_txid_hex: string;
  final_tx_hex?: string;
  broadcast_status?: string;
};

const WASM_URL = "/static/xmr/monero_2of3.wasm";
const WORKER_URL = "/static/xmr/vault-worker.js";

export function wasmSupported(): boolean {
  return typeof WebAssembly === "object" && typeof Worker !== "undefined";
}

export function wasmBlockedMessage(): string {
  return "RoboSats Monero escrow requires WebAssembly. In Tor Browser: NoScript -> allow WebAssembly for this .onion origin, then reload.";
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  if (!/^[0-9a-f]*$/i.test(hex) || hex.length % 2) throw new Error("BAD_HEX");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export async function sha256Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return toHex(new Uint8Array(d));
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WEBCRYPTO_SUBTLE_UNAVAILABLE: open RoboSats over .onion or HTTPS secure context");
  }
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return toHex(new Uint8Array(sig));
}

/** Deterministic per-order seeds derived from the RoboSats robot token. */
export async function deriveOrderMaterial(robotToken: string, orderId: number | string) {
  const idPrivHex = await hmacSha256Hex(robotToken, `robosats-xmr-frost-v1|id|${orderId}`);
  const r1SeedHex = await hmacSha256Hex(robotToken, `robosats-xmr-frost-v1|r1|${orderId}`);
  const r2SeedHex = await hmacSha256Hex(robotToken, `robosats-xmr-frost-v1|r2|${orderId}`);
  const secpSkHex = await hmacSha256Hex(robotToken, `robosats-xmr-secp-v1|${orderId}`);
  return { idPrivHex, r1SeedHex, r2SeedHex, secpSkHex };
}

/** Thin RPC around /static/xmr/vault-worker.js (airgapped WASM worker). */
export class SignerWorker {
  private worker: Worker | null = null;
  private seq = 0;
  private pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();

  private failAll(err: Error): void {
    for (const [, p] of this.pending) {
      p.reject(err);
    }
    this.pending.clear();
  }

  async start(): Promise<void> {
    if (!wasmSupported()) throw new Error(wasmBlockedMessage());
    this.worker = new Worker(WORKER_URL, { type: "module" });
    this.worker.onmessage = (ev: MessageEvent) => {
      const { id, ok, error, ...rest } = ev.data || {};
      const p = this.pending.get(id);
      if (!p) return;
      this.pending.delete(id);
      if (ok) p.resolve(rest);
      else p.reject(new Error(error || "WORKER_ERROR"));
    };
    this.worker.onerror = (ev: ErrorEvent) => {
      this.failAll(new Error(ev.message || "WORKER_SCRIPT_ERROR"));
    };
    this.worker.onmessageerror = () => {
      this.failAll(new Error("WORKER_MESSAGE_ERROR"));
    };
    const wasmRes = await fetch(WASM_URL);
    if (!wasmRes.ok) throw new Error(`WASM_FETCH_HTTP_${wasmRes.status}`);
    const bytes = new Uint8Array(await wasmRes.arrayBuffer());
    const status = await this.rpc("INIT_WASM", { bytes });
    if (!status.ready) throw new Error(status.error || "WASM_SELFTEST_FAILED");
  }

  rpc(op: string, payload: Record<string, any> = {}): Promise<any> {
    if (!this.worker) return Promise.reject(new Error("WORKER_NOT_STARTED"));
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker!.postMessage({ id, op, payload });
    });
  }

  call(op: string, payload: Record<string, any> = {}): Promise<any> {
    return this.rpc(op, payload);
  }

  stop(): void {
    this.failAll(new Error("WORKER_STOPPED"));
    this.worker?.terminate();
    this.worker = null;
  }
}

/** NIP-44 v2 helpers loaded lazily from the static lib. */
async function loadNip44(): Promise<any> {
  const url = "/static/xmr/lib/nip44.mjs";
  // webpackIgnore keeps webpack from trying to bundle a runtime static URL.
  return import(/* webpackIgnore: true */ url);
}

export class XmrEscrowClient {
  constructor(
    private orderId: number,
    private robotToken: string,
    private authToken: string,
    private worker: SignerWorker,
    private apiBase = "/api/xmr/orders"
  ) {}

  private async api(path: string, init: RequestInit = {}): Promise<any> {
    const res = await fetch(`${this.apiBase}/${this.orderId}/${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Token ${this.authToken}`,
        ...(init.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP_${res.status}`);
    return data;
  }

  async identity() {
    const mat = await deriveOrderMaterial(this.robotToken, this.orderId);
    const id = await this.worker.call("DKG_ID_PUB", { idPrivHex: mat.idPrivHex });
    const secp = await this.worker.call("SECP_XONLY_PUB", { skHex: mat.secpSkHex });
    return {
      ...mat,
      pinHex: id.pubHex as string,
      secpPubHex: secp.pubHex as string,
    };
  }

  async registerPin(network = 1): Promise<XmrState> {
    const id = await this.identity();
    return this.api("pin/", {
      method: "POST",
      body: JSON.stringify({
        pin_hex: id.pinHex,
        secp_pub_hex: id.secpPubHex,
        network,
      }),
    });
  }

  /** Run our DKG_R1 locally and submit the packet. Replays deterministically. */
  async submitDkgR1(state: XmrState): Promise<XmrState> {
    const id = await this.identity();
    const r1 = await this.worker.call("DKG_R1", {
      index: state.caller_participant_id,
      t: 2,
      n: 3,
      seedHex: id.r1SeedHex,
      idPrivHex: id.idPrivHex,
    });
    return this.api("dkg/r1/", {
      method: "POST",
      body: JSON.stringify({ r1_package_hex: r1.packetHex }),
    });
  }

  /** Split own DKG_R2 packets, encrypt peer edge, submit both edges. */
  async submitDkgR2(state: XmrState): Promise<XmrState> {
    const id = await this.identity();
    const r1 = await this.worker.call("DKG_R1", {
      index: state.caller_participant_id,
      t: 2,
      n: 3,
      seedHex: id.r1SeedHex,
      idPrivHex: id.idPrivHex,
    });
    const r1Hex = [1, 2, 3].map((i) => state.r1[String(i)]).join("");
    const r2 = await this.worker.call("DKG_R2", {
      handle: r1.handle,
      seedHex: id.r2SeedHex,
      r1Hex,
      pinsHex: state.pins.join(""),
    });
    const packets = (r2.r2Hex as string).match(/.{1,200}/g) || [];
    const me = String(state.caller_participant_id);
    const peer = me === "1" ? "2" : "1";
    let plainForCoord = "";
    let peerPacket = "";
    for (const p of packets) {
      const raw = fromHex(p);
      const to = raw[2] | (raw[3] << 8);
      if (to === 3) plainForCoord = p;
      else if (String(to) === peer) peerPacket = p;
    }
    if (!plainForCoord || !peerPacket) throw new Error("DKG_R2_BAD_PACKETS");
    const peerPub = state.peer_secp[peer];
    if (!peerPub) throw new Error("PEER_SECP_MISSING");
    const nip44 = await loadNip44();
    const ck = await nip44.conversationKeyFromSigner({
      skHex: id.secpSkHex,
      peerPubHex: peerPub,
      signer: (op: string, payload: any) => this.worker.call(op, payload),
    });
    const sealed = await nip44.encrypt(peerPacket, ck);
    return this.api("dkg/r2/", {
      method: "POST",
      body: JSON.stringify({
        packages: {
          [peer]: toHex(enc.encode(sealed)),
          "3": plainForCoord,
        },
      }),
    });
  }

  /** Decrypt inbound peer R2 edge and finalize locally, checking server address. */
  async finalizeDkg(state: XmrState): Promise<{ depositAddress: string; keysHex: string }> {
    const id = await this.identity();
    const me = String(state.caller_participant_id);
    const peer = me === "1" ? "2" : "1";
    const sealedHex = state.r2_encrypted_for_caller[`${peer}->${me}`];
    if (!sealedHex) throw new Error("PEER_R2_MISSING");
    const peerSecp = state.peer_secp[peer];
    if (!peerSecp) throw new Error("PEER_SECP_MISSING");
    const nip44 = await loadNip44();
    const ck = await nip44.conversationKeyFromSigner({
      skHex: id.secpSkHex,
      peerPubHex: peerSecp,
      signer: (op: string, payload: any) => this.worker.call(op, payload),
    });
    const sealed = dec.decode(fromHex(sealedHex));
    const peerPacket = await nip44.decrypt(sealed, ck);
    if (typeof peerPacket !== "string" || !/^[0-9a-f]{200}$/i.test(peerPacket)) {
      throw new Error("PEER_R2_INVALID_PACKET");
    }
    const peerRaw = fromHex(peerPacket);
    const pktFrom = peerRaw[0] | (peerRaw[1] << 8);
    const pktTo = peerRaw[2] | (peerRaw[3] << 8);
    if (String(pktFrom) !== peer || String(pktTo) !== me) {
      throw new Error("PEER_R2_HEADER_MISMATCH");
    }
    const fromCoord = state.r2_plain_for_caller[`3->${me}`];
    if (!fromCoord) throw new Error("COORD_R2_MISSING");
    const r1 = await this.worker.call("DKG_R1", {
      index: state.caller_participant_id,
      t: 2,
      n: 3,
      seedHex: id.r1SeedHex,
      idPrivHex: id.idPrivHex,
    });
    const r1Hex = [1, 2, 3].map((i) => state.r1[String(i)]).join("");
    const fin = await this.worker.call("DKG_FINALIZE", {
      handle: r1.handle,
      r1Hex,
      pinsHex: state.pins.join(""),
      r2Hex: fromCoord + peerPacket,
      network: state.network,
    });
    const addr = await this.worker.call("ENCODE_ADDRESS", {
      net: state.network,
      spendPubHex: fin.groupPubHex,
      viewScalarHex: fin.viewScalarHex,
    });
    if (state.deposit_address && addr.address !== state.deposit_address) {
      throw new Error("DEPOSIT_ADDRESS_MISMATCH");
    }
    return { depositAddress: addr.address, keysHex: fin.keysHex };
  }

  async getState(): Promise<XmrState> {
    return this.api("state/");
  }
}
