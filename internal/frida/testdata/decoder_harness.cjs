// Runs a script from GenerateFridaScriptWithOptions against a minimal
// emulation of the Frida globals it touches (UInt64, NativePointer, Process,
// Interceptor, setTimeout) and prints what it decoded and installed as JSON.
// Driven by TestGeneratedDecoderExecutes; usage:
//   node decoder_harness.cjs <script.js> <observer|poll|mismatch|never>
"use strict";
const fs = require("fs");
const vm = require("vm");

const M64 = (1n << 64n) - 1n;
const mem = new Map(); // BigInt address -> byte
function wr(addr, bytes) { for (let i = 0; i < bytes.length; i++) mem.set(BigInt(addr) + BigInt(i), bytes[i]); }
function wrU32(addr, v) { const b = []; for (let i = 0; i < 4; i++) b.push(Number((BigInt(v) >> BigInt(8 * i)) & 0xffn)); wr(addr, b); }
function wrU64(addr, v) { const b = []; v = BigInt.asUintN(64, BigInt(v)); for (let i = 0; i < 8; i++) b.push(Number((v >> BigInt(8 * i)) & 0xffn)); wr(addr, b); }
function rd(addr, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const k = BigInt(addr) + BigInt(i);
    if (!mem.has(k)) throw new Error("access violation at 0x" + k.toString(16));
    out.push(mem.get(k));
  }
  return out;
}

function toBig(x) {
  if (x instanceof U64) return x.v;
  if (typeof x === "bigint") return BigInt.asUintN(64, x);
  if (typeof x === "number" || typeof x === "string") return BigInt.asUintN(64, BigInt(x));
  throw new Error("bad value " + x);
}
class U64 {
  constructor(v) { this.v = toBig(v); }
  and(o) { return new this.constructor(this.v & toBig(o)); }
  or(o) { return new this.constructor(this.v | toBig(o)); }
  shl(n) { return new this.constructor((this.v << BigInt(Number(toBig(n)))) & M64); }
  shr(n) { return new this.constructor(this.v >> BigInt(Number(toBig(n)))); }
  not() { return new this.constructor(~this.v & M64); }
  add(o) { return new this.constructor((this.v + toBig(o)) & M64); }
  sub(o) { return new this.constructor((this.v - toBig(o)) & M64); }
  equals(o) { return this.v === toBig(o); }
  compare(o) { const b = toBig(o); return this.v < b ? -1 : this.v > b ? 1 : 0; }
  toNumber() { return Number(this.v); }
  toString(radix) { return this.v.toString(radix || 10); }
}
class NP extends U64 {
  toString(radix) { return radix ? this.v.toString(radix) : "0x" + this.v.toString(16); }
  isNull() { return this.v === 0n; }
  readU32() { const b = rd(this.v, 4); return (b[0] | b[1] << 8 | b[2] << 16 | b[3] << 24) >>> 0; }
  readS32() { return this.readU32() | 0; }
  readU64() { const b = rd(this.v, 8); let r = 0n; for (let i = 7; i >= 0; i--) r = (r << 8n) | BigInt(b[i]); return new U64(r); }
  readS64() { const u = this.readU64(); return { toString: () => BigInt.asIntN(64, u.v).toString() }; }
  readDouble() { return Buffer.from(rd(this.v, 8)).readDoubleLE(0); }
  readPointer() { return new NP(this.readU64().v); }
  readByteArray(n) { return new Uint8Array(rd(this.v, n)).buffer; }
}

const mode = process.argv[3];
const logs = [];
const attached = [];
const timeouts = [];
let observer = null;
let loaded = null; // the emulated module, once "loaded"
const sandbox = {
  console: { log: (...a) => logs.push(a.join(" ")), info: (...a) => logs.push(a.join(" ")), warn: (...a) => logs.push(a.join(" ")) },
  uint64: (x) => new U64(x instanceof U64 ? x.v : x),
  ptr: (x) => new NP(x instanceof U64 ? x.v : x),
  Process: {
    findModuleByName: (n) => (loaded && loaded.name === n ? loaded : null),
    findModuleByAddress: () => null,
    enumerateThreads: () => [],
  },
  Interceptor: { attach: (t) => { attached.push(t.toString()); return {}; } },
  setTimeout: (fn, ms) => { timeouts.push({ fn, ms }); },
  BigInt, JSON, Math, String, Uint8Array, Object,
};
if (mode === "observer" || mode === "mismatch") {
  sandbox.Process.attachModuleObserver = (cbs) => { observer = cbs; return { detach() { observer = null; } }; };
}
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), sandbox);
const out = {};

if (mode === "never") {
  // The module never loads: 40 polls (10 s at the initial 250 ms period).
  for (let i = 0; i < 40 && timeouts.length; i++) timeouts.shift().fn();
  out.waitingLines = logs.filter((l) => l.includes("waiting for")).length;
  out.pendingPolls = timeouts.length;
  out.lastDelay = timeouts.length ? timeouts[0].ms : 0;
  console.log(JSON.stringify(out));
  process.exit(0);
}

const L = vm.runInContext("DART_LAYOUT", sandbox);
const decode = vm.runInContext("decodeDartVal", sandbox);
const dec = (v, ctx) => decode(new NP(v), ctx);

const HEAP = 0x7a00000000n; // 4 GiB-aligned heap base
const NULLOBJ = HEAP + 0x80001n;
const THR = 0x5000n;
const ctx = {};
if (L.nullReg) ctx[L.nullReg] = new NP(NULLOBJ);
if (L.thrReg) {
  ctx[L.thrReg] = new NP(THR);
  wrU64(THR + BigInt(L.thrNullOff), NULLOBJ);
}
if (L.heapBaseMode === "heap_bits") ctx[L.heapReg] = new NP((0x4n << 32n) | (HEAP >> 32n));
if (L.heapBaseMode === "heap_base_reg") ctx[L.heapReg] = new NP(HEAP);
if (L.heapBaseMode === "thr_heap_base") wrU64(THR + BigInt(L.thrHeapBaseOff), HEAP);

if (L.compressed) {
  out.smiNeg3HeapBits = dec(HEAP | 0xfffffffan, ctx);
  out.smiNeg3 = dec(0xfffffffffffffffan, ctx);
} else {
  out.smiNeg3 = dec(0xfffffffffffffffan, ctx);
  out.smiBig = dec(1n << 41n, ctx);
}
out.nul = dec(NULLOBJ, ctx);
out.tru = dec(NULLOBJ + 0x20n, ctx);
out.fal = dec(NULLOBJ + 0x30n, ctx);
const S = HEAP + 0x100000n; // OneByteString "héllo" (Latin-1 0xe9)
wrU32(S, (L.oneByteStringCid << L.cidBitOffset) >>> 0);
wrU32(S + 4n, 0);
if (L.compressed) wrU32(S + BigInt(L.stringLenOff), 5 << 1); else wrU64(S + BigInt(L.stringLenOff), 5n << 1n);
wr(S + BigInt(L.oneByteDataOff), [0x68, 0xe9, 0x6c, 0x6c, 0x6f]);
out.str = dec(S + 1n, ctx);
if (L.compressed) out.strCompressedRef = dec((S + 1n) & 0xffffffffn, ctx);
const MI = HEAP + 0x200000n;
wrU32(MI, (L.mintCid << L.cidBitOffset) >>> 0);
wrU32(MI + 4n, 0);
wrU64(MI + BigInt(L.mintValOff), -123456789012345n);
out.mint = dec(MI + 1n, ctx);
const D = HEAP + 0x300000n;
wrU32(D, (L.doubleCid << L.cidBitOffset) >>> 0);
wrU32(D + 4n, 0);
const db = Buffer.alloc(8);
db.writeDoubleLE(3.25);
wr(D + BigInt(L.doubleValOff), [...db]);
out.dbl = dec(D + 1n, ctx);
out.unmapped = dec(HEAP + 0x900001n, ctx);

// Install: the module loads after the script starts.
out.attachedBeforeLoad = attached.length;
const BASE = 0x10000000n;
loaded = { name: vm.runInContext("MODULE_NAME", sandbox), base: new NP(BASE) };
const hook = vm.runInContext("hooks[0]", sandbox);
wr(BASE + BigInt(hook.va), mode === "mismatch" ? new Array(hook.guard.length / 2).fill(0) : [...Buffer.from(hook.guard, "hex")]);
if (observer) observer.onAdded(loaded); else if (timeouts.length) timeouts.shift().fn();
out.attached = attached;
out.logs = logs;
console.log(JSON.stringify(out));
