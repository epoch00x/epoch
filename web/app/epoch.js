// Epoch core for the browser. Byte-compatible with the Python SDK:
// same canonical JSON, same RFC 6962 Merkle tree, same checkpoint and
// proof-bundle formats, same Ed25519 domain separation.

export const VERSION = 1;
export const CONTEXT = "epoch/checkpoint/v1";
export const GENESIS = "0".repeat(64);
export const KINDS = ["memory", "knowledge", "decision", "observation", "action"];

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------------------------------------------------------------- encoding

export function canonical(value) {
  return enc.encode(canonicalString(value));
}

function canonicalString(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new TypeError("Epoch records only hold integers; store decimals as strings");
    return String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalString).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).filter(k => v[k] !== undefined).sort(byCodepoint);
    return "{" + keys.map(k => JSON.stringify(k) + ":" + canonicalString(v[k])).join(",") + "}";
  }
  throw new TypeError("unsupported value in record");
}

// Python sorts keys by code point; JS default sort uses UTF-16 units.
function byCodepoint(a, b) {
  const A = [...a], B = [...b];
  for (let i = 0; i < Math.min(A.length, B.length); i++) {
    const d = A[i].codePointAt(0) - B[i].codePointAt(0);
    if (d) return d;
  }
  return A.length - B.length;
}

export const toHex = u => [...u].map(b => b.toString(16).padStart(2, "0")).join("");
export const fromHex = s => {
  if (typeof s !== "string" || !/^([0-9a-fA-F]{2})*$/.test(s)) throw new Error("bad hex");
  return Uint8Array.from(s.match(/../g) || [], h => parseInt(h, 16));
};
export const b64e = u => { let s = ""; for (const b of u) s += String.fromCharCode(b); return btoa(s); };
export const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0; for (const p of parts) { out.set(p, i); i += p.length; } return out;
};
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
export const leafHash = raw => sha256(cat([0], raw));
export const nodeHash = (l, r) => sha256(cat([1], l, r));

// ---------------------------------------------------------------- merkle

const split = n => { let k = 1; while (k * 2 < n) k *= 2; return k; };

export async function merkleRoot(leaves) {
  if (leaves.length === 0) return sha256(new Uint8Array());
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return nodeHash(await merkleRoot(leaves.slice(0, k)), await merkleRoot(leaves.slice(k)));
}

export async function inclusionProof(leaves, index) {
  const n = leaves.length;
  if (n === 1) return [];
  const k = split(n);
  if (index < k) return [...await inclusionProof(leaves.slice(0, k), index), await merkleRoot(leaves.slice(k))];
  return [...await inclusionProof(leaves.slice(k), index - k), await merkleRoot(leaves.slice(0, k))];
}

export async function verifyInclusion(leaf, index, size, path, root) {
  if (index < 0 || index >= size) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of path) {
    if (sn === 0) return false;
    if ((fn & 1) || fn === sn) {
      r = await nodeHash(p, r);
      if (!(fn & 1)) while (fn && !(fn & 1)) { fn >>= 1; sn >>= 1; }
    } else r = await nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && eq(r, root);
}

// ---------------------------------------------------------------- keys

export function ed25519Supported() {
  return crypto?.subtle && typeof crypto.subtle.generateKey === "function";
}

export async function generateKey() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { jwk, publicKey: toHex(pub) };
}

async function importPrivate(jwk) {
  return crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
}

export async function verifyEd25519(publicKeyHex, message, signature) {
  try {
    const k = await crypto.subtle.importKey("raw", fromHex(publicKeyHex), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, k, signature, cat(enc.encode(CONTEXT), message));
  } catch { return false; }
}

// ---------------------------------------------------------------- ledger

// State is plain JSON so it can live in localStorage and be exported:
// { identity, secret_jwk, records: [canonical string], checkpoints: [{checkpoint, sig}] }
export class Ledger {
  constructor(state) {
    this.state = state;
    this._key = null;
  }

  static async create(agent) {
    const { jwk, publicKey } = await generateKey();
    return new Ledger({
      identity: { v: VERSION, agent, scheme: "ed25519", public_key: publicKey, hash_based: false, created_ms: Date.now() },
      secret_jwk: jwk,
      records: [],
      checkpoints: [],
    });
  }

  get agent() { return this.state.identity.agent; }
  get publicKey() { return this.state.identity.public_key; }

  records() {
    return this.state.records.map(raw => ({ raw: enc.encode(raw), data: JSON.parse(raw) }));
  }
  checkpoints() {
    return this.state.checkpoints.map(c => ({ raw: enc.encode(c.checkpoint), data: JSON.parse(c.checkpoint), sig: b64d(c.sig) }));
  }

  async remember(content, { kind = "memory", model, env, tags } = {}) {
    if (!KINDS.includes(kind)) throw new Error("kind must be one of " + KINDS.join(", "));
    const recs = this.state.records;
    const prev = recs.length ? toHex(await sha256(enc.encode(recs[recs.length - 1]))) : GENESIS;
    const record = { v: VERSION, agent: this.agent, seq: recs.length, prev, ts_ms: Date.now(), kind, content };
    if (model) record.model = model;
    if (env) record.env = env;
    if (tags && tags.length) record.tags = tags;
    const raw = dec.decode(canonical(record));
    recs.push(raw);
    return { seq: record.seq, data: record };
  }

  unsignedCount() {
    const cps = this.state.checkpoints;
    const signedUpTo = cps.length ? JSON.parse(cps[cps.length - 1].checkpoint).last_seq + 1 : 0;
    return this.state.records.length - signedUpTo;
  }

  async checkpoint() {
    const cps = this.checkpoints();
    const last = cps[cps.length - 1];
    const start = last ? last.data.last_seq + 1 : 0;
    const batch = this.records().slice(start);
    if (!batch.length) return null;
    const leaves = await Promise.all(batch.map(r => leafHash(r.raw)));
    const cp = {
      v: VERSION, agent: this.agent, public_key: this.publicKey, scheme: "ed25519",
      index: last ? last.data.index + 1 : 0,
      prev: last ? toHex(await sha256(last.raw)) : GENESIS,
      first_seq: batch[0].data.seq, last_seq: batch[batch.length - 1].data.seq, count: batch.length,
      last_record: toHex(await sha256(batch[batch.length - 1].raw)),
      root: toHex(await merkleRoot(leaves)),
      ts_ms: Date.now(),
    };
    const raw = canonical(cp);
    this._key ||= await importPrivate(this.state.secret_jwk);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, this._key, cat(enc.encode(CONTEXT), raw)));
    this.state.checkpoints.push({ checkpoint: dec.decode(raw), sig: b64e(sig) });
    return cp;
  }

  async prove(seq) {
    const cp = this.checkpoints().find(c => c.data.first_seq <= seq && seq <= c.data.last_seq);
    if (!cp) throw new Error(`memory #${seq} isn't sealed yet. Seal it first.`);
    const batch = this.records().slice(cp.data.first_seq, cp.data.last_seq + 1);
    const leaves = await Promise.all(batch.map(r => leafHash(r.raw)));
    const index = seq - cp.data.first_seq;
    const path = await inclusionProof(leaves, index);
    return {
      epoch_bundle: VERSION,
      record: b64e(batch[index].raw),
      leaf_index: index,
      tree_size: batch.length,
      path: path.map(toHex),
      checkpoint: b64e(cp.raw),
      signature: b64e(cp.sig),
    };
  }

  // Same checks as the Python SDK's audit(). Also reports which seqs are
  // trustworthy so an agent can refuse to use tampered memories.
  async audit() {
    const problems = [];
    const bad = new Set();
    const recs = this.records();
    let prev = GENESIS;
    const models = [];
    for (let i = 0; i < recs.length; i++) {
      const d = recs[i].data;
      if (d.seq !== i) { problems.push(`memory #${i}: wrong sequence number`); bad.add(i); }
      if (d.prev !== prev) { problems.push(`memory #${i}: hash chain broken`); bad.add(i); }
      if (d.model && !models.includes(d.model)) models.push(d.model);
      prev = toHex(await sha256(recs[i].raw));
    }
    const cps = this.checkpoints();
    let prevCp = GENESIS, expectedFirst = 0;
    for (let i = 0; i < cps.length; i++) {
      const d = cps[i].data;
      const range = [];
      for (let s = d.first_seq; s <= d.last_seq; s++) range.push(s);
      let ok = true;
      if (d.index !== i || d.prev !== prevCp) { problems.push(`seal #${i}: seal chain broken`); ok = false; }
      if (d.first_seq !== expectedFirst) { problems.push(`seal #${i}: gap or overlap in sealed memories`); ok = false; }
      const batch = recs.slice(d.first_seq, d.last_seq + 1);
      const root = batch.length ? toHex(await merkleRoot(await Promise.all(batch.map(r => leafHash(r.raw))))) : "";
      if (batch.length !== d.count || root !== d.root) { problems.push(`seal #${i}: memories don't match what was signed (tampering)`); ok = false; }
      if (d.public_key !== this.publicKey) { problems.push(`seal #${i}: signed by an unexpected key`); ok = false; }
      if (!(await verifyEd25519(d.public_key, cps[i].raw, cps[i].sig))) { problems.push(`seal #${i}: invalid signature`); ok = false; }
      if (!ok) range.forEach(s => bad.add(s));
      prevCp = toHex(await sha256(cps[i].raw));
      expectedFirst = d.last_seq + 1;
    }
    // Everything after a broken link can't be trusted either.
    const firstBad = Math.min(...[...bad], Infinity);
    for (let s = firstBad; s < recs.length; s++) if (Number.isFinite(firstBad)) bad.add(s);
    return {
      valid: problems.length === 0,
      problems,
      records: recs.length,
      checkpoints: cps.length,
      unsigned: recs.length - expectedFirst,
      sealedUpTo: expectedFirst,
      untrusted: bad,
      models,
    };
  }
}

// ---------------------------------------------------------------- bundles

export async function verifyBundle(bundle, trustedKey) {
  const checks = [];
  let rec, cp, recRaw, cpRaw;
  try {
    recRaw = b64d(bundle.record); cpRaw = b64d(bundle.checkpoint);
    rec = JSON.parse(dec.decode(recRaw)); cp = JSON.parse(dec.decode(cpRaw));
  } catch (e) {
    return { valid: false, checks: [["Readable bundle", false]], error: e.message };
  }
  checks.push(["Same agent in memory and seal", rec.agent === cp.agent]);
  checks.push(["Memory sits inside the sealed range", bundle.tree_size === cp.count && cp.first_seq + bundle.leaf_index === rec.seq]);
  let inc = false;
  try { inc = await verifyInclusion(await leafHash(recRaw), bundle.leaf_index, bundle.tree_size, bundle.path.map(fromHex), fromHex(cp.root)); } catch {}
  checks.push(["Merkle inclusion", inc]);
  checks.push([`Signature (${cp.scheme})`, cp.scheme === "ed25519" ? await verifyEd25519(cp.public_key, cpRaw, b64d(bundle.signature)) : "check with epoch verify"]);
  if (trustedKey) checks.push(["Signed by the trusted key", trustedKey.toLowerCase() === cp.public_key]);
  const vals = checks.map(c => c[1]);
  return { valid: vals.every(v => v === true), checks, record: rec, checkpoint: cp };
}
