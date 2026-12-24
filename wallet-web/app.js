const VAULT_STORAGE_KEY = 'quantapay_vault_v1';
const SCANCACHE_PREFIX = 'quantapay_scancache_v1_';
const SWAP_SECRETS_PREFIX = 'quantapay_swapsecrets_v1_';
const RPC_STORAGE_KEY = 'quantapay_rpc_v1';
const RPC_POOL_STORAGE_KEY = 'quantapay_rpc_pool_v1';
const SCAN_SERVER_URL_KEY = 'quantapay_scan_server_v1';
const SCAN_SERVER_ADMIN_TOKEN_KEY = 'quantapay_scan_admin_token_v1';
const CONTACTS_STORAGE_KEY = 'quantapay_contacts_v1';
const EXT_ADDRS_STORAGE_KEY = 'quantapay_ext_addrs_v1';
const DEFAULT_RPC = 'https://explorer.quantapay.org';
const ATOMIC_PER_QTP = 100_000_000;
const PBKDF2_ITERS = 310000;
const AUTO_LOCK_MS = 15 * 60 * 1000;
const WASM_SCAN_SLICE_SIZE = 50; // Tiny micro-slice (~25ms per WASM call) so browser UI stays 60fps responsive!

function parseRpcEndpoints(raw) {
  const items = String(raw || '')
    .split(/[\n,]+/)
    .map(s => s.trim().replace(/\/+$/, ''))
    .filter(s => /^https?:\/\/.+/i.test(s));
  const dedup = [];
  for (const u of items) {
    if (!dedup.includes(u)) dedup.push(u);
  }
  return dedup.length ? dedup : [DEFAULT_RPC];
}

const initialRpcEndpoints = parseRpcEndpoints(
  localStorage.getItem(RPC_POOL_STORAGE_KEY) || localStorage.getItem(RPC_STORAGE_KEY) || DEFAULT_RPC
);

const state = {
  wasmReady: false,
  wasmSha256: '',
  offlineEmbedded: Boolean(window.__EMBEDDED_WASM_GZIP_B64__),
  wallet: null,        // { seed_hex, mnemonic, address, viewing_key, spend_pk_hash, validator_id }
  ephemeral: true,
  rpcEndpoints: initialRpcEndpoints,
  rpcUrl: initialRpcEndpoints[0],
  scanServerUrl: (localStorage.getItem(SCAN_SERVER_URL_KEY) || '').trim().replace(/\/+$/, ''),
  scanServerAdminToken: (localStorage.getItem(SCAN_SERVER_ADMIN_TOKEN_KEY) || '').trim(),
  scanServerAuthToken: '',
  scanServerUsedLastSync: false,
  sseErrorCount: 0,
  lastOutputs: [],
  scannedUntil: 0,
  ownedNotesByLeaf: {},
  compactMode: true,
  lastHeight: 0,
  lastRoot: '',
  minTxFee: 10000,
  unspentNotes: [],
  pendingSpentLeaves: new Map(), // leaf_index -> expiryMs (prevents double-spend races across back-to-back sends & auto-merge)
  balanceAtomic: 0,
  lastPaymentProof: '',
  lastPaymentProofs: [],
  lastPaymentURI: '',
  myDirHandle: '',
  myDirLabel: '',
  myDirRegistered: false,
  resolvedRecipient: null, // { query, address, pointer, handle, label }
  activeCheckout: null,    // { id, to, title, merchant, amount, origin }
  lastInvoiceUrl: '',
  lastInvoiceCode: '',
  qrStream: null,
  qrScanRaf: null,
  sendCancelRequested: false,
  sendRunning: false,
  consolidateRunning: false,
  consolidateCancel: false,
  consolidatePromise: null,
  autoConsolidateEnabled: localStorage.getItem('quantapay_auto_consolidate_v1') === 'on',
  autoConsolidateTimer: null,
  autoConsolidateDoneTxs: 0,
  sseSource: null,
  sseConnected: false,
  sseQueue: Promise.resolve(),
  posActive: null,
  posTimer: null,
  posSoundEnabled: localStorage.getItem('quantapay_pos_sound_v1') !== 'off',
  posHedgePct: (function () {
    try {
      const raw = localStorage.getItem('quantapay_pos_hedge_pct_v1');
      if (raw !== null && raw !== '') {
        const n = parseInt(raw, 10);
        if (Number.isFinite(n) && n >= 0 && n <= 100) return n;
      }
    } catch (_) {}
    return 80;
  })(),
  posAutoHedge: localStorage.getItem('quantapay_pos_auto_hedge_v1') === 'on',
  posMaxSlippageBps: (function () {
    try {
      const raw = localStorage.getItem('quantapay_pos_max_slippage_bps_v1');
      if (raw !== null && raw !== '') {
        const n = parseInt(raw, 10);
        if (Number.isFinite(n) && n >= 10 && n <= 1000) return n;
      }
    } catch (_) {}
    return 150;
  })(),
  externalAddrs: (function () {
    try {
      const raw = localStorage.getItem('quantapay_ext_addrs_v1');
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          return {
            evm: String(parsed.evm || ''),
            btc: String(parsed.btc || ''),
            xmr: String(parsed.xmr || ''),
            zec: String(parsed.zec || ''),
          };
        }
      }
    } catch (_) {}
    return { evm: '', btc: '', xmr: '', zec: '' };
  })(),
  posSales: [],
  syncInFlight: false,
  syncCancelToken: 0,
  generatedShares: [],
  importedVaultFileObj: null,
  deferredInstallPrompt: null,
  highValueThresholdQTP: (function () {
    try {
      const raw = localStorage.getItem('quantapay_hv_guard_qtp_v1');
      if (raw !== null && raw !== '') {
        const v = parseFloat(raw);
        if (Number.isFinite(v) && v >= 0) return v;
      }
    } catch (_) {}
    return 100;
  })(),
  hvConfirmTimer: null,
  inactivityTimer: null,
  swapSecret: null,
  lastQtpSwapId: '',
  swapSecrets: {},
  swapOffersCache: [],
  swapAutoRefreshTimer: null,
  swapUiMode: 'quick',
  quickSwapSide: 'BUY_QTP',
  desktopMode: false,
  desktopTorProxy: false,
};

// ---------- Utility Helpers ----------
function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove('show'), 3200);
}

function copyText(text, msg) {
  navigator.clipboard.writeText(text).then(() => showToast(msg || 'Copied!')).catch(() => {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); document.body.removeChild(ta);
    showToast(msg || 'Copied!');
  });
}

function formatQTP(atomic) {
  const whole = Math.floor(atomic / ATOMIC_PER_QTP);
  const frac = Math.abs(atomic % ATOMIC_PER_QTP).toString().padStart(8, '0').replace(/0+$/, '') || '0';
  return `${whole.toLocaleString()}.${frac} QTP`;
}

function b64Encode(bytes) {
  const CHUNK = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += CHUNK) {
    parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
  }
  return btoa(parts.join(''));
}

function b64Decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexDigest(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function resetAutoLock() {
  clearTimeout(state.inactivityTimer);
  if (state.wallet) {
    state.inactivityTimer = setTimeout(() => {
      lockWallet();
      showToast('Vault auto-locked after 15 minutes of inactivity.');
    }, AUTO_LOCK_MS);
  }
}
['click', 'keydown', 'mousemove'].forEach(ev => window.addEventListener(ev, resetAutoLock, { passive: true }));

// ---------- WebCrypto AES-256-GCM + PBKDF2-SHA256 (310k iters) ----------
async function deriveVaultKey(passphrase, saltBytes) {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error('Local passphrase encryption requires HTTPS (wallet.quantapay.org) or localhost; leave passphrase blank for RAM-only offline mode.');
  }
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptVaultPayload(seedHex, address, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveVaultKey(passphrase, salt);
  const plain = new TextEncoder().encode(JSON.stringify({ seed_hex: seedHex, created_at: new Date().toISOString() }));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);
  return {
    format: 'quantapay-vault-v1',
    kdf: 'PBKDF2-HMAC-SHA256',
    iterations: PBKDF2_ITERS,
    cipher: 'AES-256-GCM',
    address_hint: address.slice(0, 18) + '…' + address.slice(-8),
    salt_b64: b64Encode(salt),
    iv_b64: b64Encode(iv),
    ct_b64: b64Encode(new Uint8Array(ct)),
  };
}

async function decryptVaultPayload(vaultObj, passphrase) {
  if (!vaultObj || vaultObj.format !== 'quantapay-vault-v1') {
    throw new Error('Unrecognized vault format');
  }
  const salt = b64Decode(vaultObj.salt_b64);
  const iv = b64Decode(vaultObj.iv_b64);
  const ct = b64Decode(vaultObj.ct_b64);
  const key = await deriveVaultKey(passphrase, salt);
  let plainBuf;
  try {
    plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  } catch {
    throw new Error('Incorrect passphrase (AES-256-GCM authentication failed)');
  }
  const parsed = JSON.parse(new TextDecoder().decode(plainBuf));
  if (!parsed.seed_hex) throw new Error('Vault missing seed_hex');
  return parsed.seed_hex;
}

// ---------- Go-WASM Boot (+ Parallel Multi-Core Web Worker Pool for Desktop; 1-Worker Cap on Mobile/Low-RAM) ----------
const IS_MOBILE_OR_CONSTRAINED = (typeof navigator !== 'undefined') && (
  /iPhone|iPad|iPod|Android|Mobile/i.test(navigator.userAgent || '') ||
  (typeof navigator.deviceMemory === 'number' && navigator.deviceMemory <= 4)
);
const WASM_POOL_MAX = IS_MOBILE_OR_CONSTRAINED
  ? 1
  : Math.max(1, Math.min(4, (navigator.hardwareConcurrency || 4) - 1 || 2));
const WASM_HEAVY_PROVE_FNS = new Set(['buildAndProvePayment']);
const WASM_WORKER_MAX_HEAVY_CALLS = 1;
const WASM_WORKER_MAX_TOTAL_CALLS = 150;
let compiledWasmModule = null;
let cachedWasmBytes = null;
const wasmWorkerPool = [];
let wasmPoolBootPromise = null;
let wasmPoolGeneration = 0;
let wasmWorkerSeq = 0;
const wasmTaskQueue = [];

function drainWasmTaskQueue() {
  for (const slot of wasmWorkerPool) {
    if (!slot.ready || slot.busy || slot.recycling) continue;
    const task = wasmTaskQueue.shift();
    if (!task) return;
    slot.busy = true;
    slot.pending.set(task.id, task);
    slot.worker.postMessage({ type: 'call', id: task.id, fn: task.fn, args: task.args });
  }
}

function recycleWasmWorkerSlot(slot) {
  if (!slot || slot.recycling || slot.pending.size > 0) return;
  slot.recycling = true;
  slot.ready = false;
  slot.busy = false;
  const idx = wasmWorkerPool.indexOf(slot);
  if (idx >= 0) wasmWorkerPool.splice(idx, 1);

  const w = slot.worker;
  if (w) {
    let terminated = false;
    const killNow = () => {
      if (terminated) return;
      terminated = true;
      try { w.terminate(); } catch (_) {}
    };
    try {
      w.onmessage = (ev) => {
        if (ev && ev.data && ev.data.type === 'zeroized') killNow();
      };
      w.onerror = killNow;
      w.postMessage({ type: 'zeroize' });
      setTimeout(killNow, 60);
    } catch (_) {
      killNow();
    }
  }

  // Only respawn if the pool is still active in the same unlocked session generation.
  drainWasmTaskQueue();
  const spawnGen = slot.generation;
  if (!state.offlineEmbedded && cachedWasmBytes && spawnGen === wasmPoolGeneration && (wasmTaskQueue.length > 0 || wasmWorkerPool.length === 0)) {
    wasmPoolBootPromise = spawnOneWasmWorker(spawnGen).catch(() => null);
  }
}

function spawnOneWasmWorker(expectedGen = wasmPoolGeneration) {
  if (state.offlineEmbedded || typeof Worker === 'undefined' || window.location.protocol === 'file:' || expectedGen !== wasmPoolGeneration) {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const w = new Worker('./wallet-worker.js');
      const slot = {
        worker: w,
        ready: false,
        busy: false,
        recycling: false,
        heavyCalls: 0,
        totalCalls: 0,
        generation: expectedGen,
        pending: new Map(),
      };
      let settled = false;
      const timeout = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { w.terminate(); } catch {}
          resolve(null);
        }
      }, 15000);
      w.onmessage = (ev) => {
        const msg = ev.data || {};
        if (msg.type === 'ready') {
          clearTimeout(timeout);
          if (expectedGen !== wasmPoolGeneration) {
            try { w.terminate(); } catch {}
            if (!settled) { settled = true; resolve(null); }
            return;
          }
          slot.ready = true;
          wasmWorkerPool.push(slot);
          if (!settled) { settled = true; resolve(slot); }
          drainWasmTaskQueue();
          return;
        }
        if (msg.type === 'init_error') {
          clearTimeout(timeout);
          try { w.terminate(); } catch {}
          if (!settled) { settled = true; resolve(null); }
          return;
        }
        const p = slot.pending.get(msg.id);
        if (!p) return;
        slot.pending.delete(msg.id);
        slot.busy = slot.pending.size > 0;
        slot.totalCalls++;
        if (WASM_HEAVY_PROVE_FNS.has(p.fn)) {
          slot.heavyCalls++;
        }
        if (msg.type === 'result') p.resolve(msg.raw);
        else p.reject(new Error(msg.error || 'Worker WASM call failed'));

        if (!slot.busy && (slot.heavyCalls >= WASM_WORKER_MAX_HEAVY_CALLS || slot.totalCalls >= WASM_WORKER_MAX_TOTAL_CALLS)) {
          recycleWasmWorkerSlot(slot);
        } else {
          drainWasmTaskQueue();
        }
      };
      w.onerror = () => {
        clearTimeout(timeout);
        const idx = wasmWorkerPool.indexOf(slot);
        if (idx >= 0) wasmWorkerPool.splice(idx, 1);
        for (const p of slot.pending.values()) {
          p.reject(new Error('Background WASM worker crashed; retrying'));
        }
        slot.pending.clear();
        if (!settled) { settled = true; resolve(null); }
        drainWasmTaskQueue();
      };
      if (compiledWasmModule) {
        w.postMessage({ type: 'init', wasmModule: compiledWasmModule });
      } else if (cachedWasmBytes) {
        const copy = cachedWasmBytes.slice();
        w.postMessage({ type: 'init', wasmBytes: copy }, [copy.buffer]);
      } else {
        clearTimeout(timeout);
        try { w.terminate(); } catch {}
        resolve(null);
      }
    } catch (_) {
      resolve(null);
    }
  });
}

function startBackgroundWasmWorker(wasmBytes) {
  cachedWasmBytes = wasmBytes;
  if (state.offlineEmbedded || typeof Worker === 'undefined' || window.location.protocol === 'file:') {
    return;
  }
  const bootGen = ++wasmPoolGeneration;
  wasmPoolBootPromise = (async () => {
    try {
      if (typeof WebAssembly.compile === 'function') {
        compiledWasmModule = await WebAssembly.compile(wasmBytes);
      }
    } catch (_) {
      compiledWasmModule = null;
    }
    const first = await spawnOneWasmWorker(bootGen);
    return first ? wasmWorkerPool.length : 0;
  })();
}

async function ensureWorkerPool(desiredCount) {
  if (state.offlineEmbedded || typeof Worker === 'undefined' || window.location.protocol === 'file:') {
    return 1;
  }
  if (wasmPoolBootPromise) await wasmPoolBootPromise;
  const target = Math.max(1, Math.min(WASM_POOL_MAX, desiredCount || 1));
  const missing = target - wasmWorkerPool.length;
  if (missing > 0) {
    await Promise.all(Array.from({ length: missing }, () => spawnOneWasmWorker()));
  }
  return Math.max(1, wasmWorkerPool.length);
}

// Phase 9.6: Zeroize cached Go-WASM SpendKey/ViewKey buffers AND terminate every background
// Web Worker on lockWallet() so zero key material remains resident in WASM linear RAM.
function zeroizeAndTerminateWasmWorkers() {
  wasmPoolGeneration++;
  try {
    if (window.QuantaPayWASM && typeof window.QuantaPayWASM.zeroizeMemory === 'function') {
      window.QuantaPayWASM.zeroizeMemory();
    }
  } catch (_) {}

  while (wasmTaskQueue.length > 0) {
    const task = wasmTaskQueue.shift();
    try { task.reject(new Error('Vault locked; WASM worker memory zeroized')); } catch (_) {}
  }

  const activeSlots = wasmWorkerPool.splice(0, wasmWorkerPool.length);
  for (const slot of activeSlots) {
    for (const p of slot.pending.values()) {
      try { p.reject(new Error('Vault locked; WASM worker memory zeroized')); } catch (_) {}
    }
    slot.pending.clear();
    slot.ready = false;
    slot.busy = false;
    const w = slot.worker;
    if (!w) continue;
    let terminated = false;
    const killNow = () => {
      if (terminated) return;
      terminated = true;
      try { w.terminate(); } catch (_) {}
    };
    try {
      w.onmessage = (ev) => {
        if (ev && ev.data && ev.data.type === 'zeroized') killNow();
      };
      w.onerror = killNow;
      w.postMessage({ type: 'zeroize' });
      setTimeout(killNow, 60);
    } catch (_) {
      killNow();
    }
  }
  wasmPoolBootPromise = null;
}

// ---------- Multi-Sentry RPC Auto-Failover & Cross-Node Header Verification ----------
function updateRPCStatusBadge() {
  const act = document.getElementById('rpc-active-pill');
  if (act) {
    const host = state.rpcUrl.replace(/^https?:\/\//i, '');
    act.textContent = `Active: ${host}`;
  }
  const cc = document.getElementById('rpc-cross-check-pill');
  if (cc && state.rpcEndpoints.length <= 1) {
    cc.className = 'pill';
    cc.textContent = '1 Sentry (add backup for cross-check)';
  }
}

function orderedRpcCandidates() {
  const cur = (state.rpcUrl || DEFAULT_RPC).replace(/\/+$/, '');
  const list = [cur];
  for (const ep of (state.rpcEndpoints || [])) {
    const clean = ep.replace(/\/+$/, '');
    if (clean && !list.includes(clean)) list.push(clean);
  }
  return list;
}

async function rpcFetch(path, init = {}, opts = {}) {
  const candidates = orderedRpcCandidates();
  const timeoutMs = opts.timeoutMs || (path.includes('/api/tx/submit') ? 25000 : 12000);
  let lastErr = null;
  let lastResp = null;

  for (let i = 0; i < candidates.length; i++) {
    const base = candidates[i];
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const resp = await fetch(`${base}${path}`, ctrl ? { ...init, signal: ctrl.signal } : init);
      if (timer) clearTimeout(timer);
      if (resp.status >= 500 && i < candidates.length - 1) {
        lastResp = resp;
        continue;
      }
      if (base !== state.rpcUrl.replace(/\/+$/, '')) {
        state.rpcUrl = base;
        localStorage.setItem(RPC_STORAGE_KEY, base);
        updateRPCStatusBadge();
        showToast(`Auto-failover: switched active sentry to ${base.replace(/^https?:\/\//i, '')}`);
        if (state.wallet) connectLiveSSE();
      }
      return resp;
    } catch (err) {
      if (timer) clearTimeout(timer);
      lastErr = err;
    }
  }
  if (lastResp) return lastResp;
  throw lastErr || new Error('All configured RPC sentry endpoints failed');
}

async function verifyCrossSentryConsensus() {
  const cc = document.getElementById('rpc-cross-check-pill');
  const eps = state.rpcEndpoints || [state.rpcUrl];
  if (eps.length < 2) {
    if (cc) { cc.className = 'pill'; cc.textContent = '1 Sentry (add 2+ URLs to cross-check)'; }
    showToast('Add 2+ comma-separated sentry URLs to enable cross-node header root verification.');
    return;
  }
  if (cc) { cc.className = 'pill'; cc.textContent = `Checking ${eps.length} sentries…`; }
  const results = await Promise.all(eps.map(async (ep) => {
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const t = ctrl ? setTimeout(() => ctrl.abort(), 8000) : null;
    try {
      const r = await fetch(`${ep}/api/status`, ctrl ? { signal: ctrl.signal } : {});
      if (t) clearTimeout(t);
      if (!r.ok) return { ep, ok: false, error: `HTTP ${r.status}` };
      const d = await r.json();
      return { ep, ok: true, height: Number(d.height || 0), root: String(d.state_root || '') };
    } catch (e) {
      if (t) clearTimeout(t);
      return { ep, ok: false, error: e.message || 'unreachable' };
    }
  }));
  const healthy = results.filter(x => x.ok && x.height > 0);
  if (healthy.length < 2) {
    if (cc) { cc.className = 'pill pill-amber'; cc.textContent = `${healthy.length}/${eps.length} Sentries Online`; }
    showToast(`Cross-sentry check: ${healthy.length}/${eps.length} endpoints reachable.`);
    return;
  }
  const maxH = Math.max(...healthy.map(x => x.height));
  const minH = Math.min(...healthy.map(x => x.height));
  // Check exact root equality for any sentries at identical height AND tip skew <= 3 blocks.
  const byHeight = new Map();
  let rootConflict = false;
  for (const h of healthy) {
    if (byHeight.has(h.height) && byHeight.get(h.height) !== h.root) rootConflict = true;
    byHeight.set(h.height, h.root);
  }
  if (rootConflict || (maxH - minH) > 4) {
    if (cc) { cc.className = 'pill pill-rose'; cc.textContent = `⚠ Sentry Divergence (Δ${maxH - minH} blks)`; }
    showToast('WARNING: Sentry height/root divergence detected — inspect endpoints before sending!');
  } else {
    if (cc) { cc.className = 'pill pill-emerald'; cc.textContent = `✓ Cross-Sentry Verified (${healthy.length}/${eps.length} · #${maxH.toLocaleString()})`; }
    showToast(`Cross-sentry verified: ${healthy.length}/${eps.length} sentries agree at #${maxH.toLocaleString()}.`);
  }
}

async function bootWASM() {
  const go = new Go();
  let wasmBytes;
  if (window.__EMBEDDED_WASM_GZIP_B64__) {
    const gzBytes = b64Decode(window.__EMBEDDED_WASM_GZIP_B64__);
    const ds = new DecompressionStream('gzip');
    const decompressedStream = new Blob([gzBytes]).stream().pipeThrough(ds);
    wasmBytes = new Uint8Array(await new Response(decompressedStream).arrayBuffer());
  } else {
    const resp = await fetch('./quantapay-wallet.wasm');
    if (!resp.ok) throw new Error(`Failed to fetch WASM (${resp.status})`);
    wasmBytes = new Uint8Array(await resp.arrayBuffer());
  }

  if (crypto && crypto.subtle) {
    state.wasmSha256 = hexDigest(await crypto.subtle.digest('SHA-256', wasmBytes));
  } else {
    state.wasmSha256 = 'WebCrypto unavailable (requires HTTPS or localhost)';
  }

  // Pre-compile WASM once and spin up primary background Web Worker immediately!
  startBackgroundWasmWorker(wasmBytes);

  const readyPromise = new Promise(resolve => { window.__onQuantaPayWASMReady = resolve; });
  const { instance } = await WebAssembly.instantiate(wasmBytes, go.importObject);
  go.run(instance);
  await readyPromise;

  state.wasmReady = true;
  const pill = document.getElementById('wasm-status-pill');
  pill.className = 'pill pill-emerald';
  pill.innerHTML = `<span class="dot"></span> PQ-WASM Ready${state.offlineEmbedded ? ' (Offline)' : ` · ${WASM_POOL_MAX}x Pool`}`;
  document.getElementById('wasm-sha256').textContent = state.wasmSha256;

  await initDesktopIntegration();
  initPWASupport();
  updateVaultDelayPreview();
  updateHighValueGuardLabel();
  initPOSHedgeUI();
  initExternalAddressesUI();

  document.getElementById('view-loading').classList.add('hidden');
  renderWelcomeScreen();
}

function initPWASupport() {
  try {
    if (
      !state.offlineEmbedded &&
      !state.desktopMode &&
      (window.location.protocol === 'https:' ||
        window.location.hostname === 'localhost' ||
        window.location.hostname === '127.0.0.1') &&
      'serviceWorker' in navigator
    ) {
      navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {});
    }
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      state.deferredInstallPrompt = e;
      document.getElementById('btn-install-pwa')?.classList.remove('hidden');
    });
    window.addEventListener('appinstalled', () => {
      state.deferredInstallPrompt = null;
      document.getElementById('btn-install-pwa')?.classList.add('hidden');
      showToast('QuantaPay Vault installed as an app!');
    });
  } catch (_) {}
}

async function promptInstallPWA() {
  if (!state.deferredInstallPrompt) {
    showToast('Use your browser menu -> Add to Home Screen / Install App.');
    return;
  }
  const promptEvt = state.deferredInstallPrompt;
  state.deferredInstallPrompt = null;
  document.getElementById('btn-install-pwa')?.classList.add('hidden');
  try {
    await promptEvt.prompt();
    await promptEvt.userChoice;
  } catch (_) {}
}

async function initDesktopIntegration() {
  if (location.hostname !== '127.0.0.1' && location.hostname !== 'localhost') return;
  try {
    const resp = await fetch('/desktop-api/info', { cache: 'no-store' });
    if (!resp.ok) return;
    const info = await resp.json();
    if (!info || !info.desktop) return;
    state.desktopMode = true;
    state.desktopTorProxy = Boolean(info.tor_proxy_enabled);
    const dPill = document.getElementById('desktop-mode-pill');
    if (dPill) {
      dPill.textContent = state.desktopTorProxy
        ? '🖥️ Desktop App · OS 0600 Vault · Tor'
        : '🖥️ Desktop App · OS 0600 Vault';
      dPill.classList.remove('hidden');
    }
    if (info.vault_exists && !localStorage.getItem(VAULT_STORAGE_KEY)) {
      const vResp = await fetch('/desktop-api/vault', { cache: 'no-store' });
      if (vResp.ok) {
        const vObj = await vResp.json();
        if (vObj && vObj.format === 'quantapay-vault-v1') {
          localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(vObj));
        }
      }
    }
  } catch (_) {}
}

function wasmCall(fnName, ...args) {
  const raw = window.QuantaPayWASM[fnName](...args);
  const res = JSON.parse(raw);
  if (!res.ok) throw new Error(res.error || `WASM error in ${fnName}`);
  return res;
}

async function wasmCallAsync(fnName, ...args) {
  if (wasmWorkerPool.length === 0 && wasmPoolBootPromise) {
    await wasmPoolBootPromise;
  }
  if (wasmWorkerPool.length === 0 && !state.offlineEmbedded && cachedWasmBytes && typeof Worker !== 'undefined' && window.location.protocol !== 'file:') {
    wasmPoolBootPromise = spawnOneWasmWorker(wasmPoolGeneration).catch(() => null);
    await wasmPoolBootPromise;
  }
  if (wasmWorkerPool.length > 0) {
    const id = ++wasmWorkerSeq;
    const raw = await new Promise((resolve, reject) => {
      wasmTaskQueue.push({ id, fn: fnName, args, resolve, reject });
      drainWasmTaskQueue();
    });
    const res = JSON.parse(raw);
    if (!res.ok) throw new Error(res.error || `Worker WASM error in ${fnName}`);
    return res;
  }
  return wasmCall(fnName, ...args);
}

// ---------- Welcome & Unlock Flows ----------
function renderWelcomeScreen() {
  document.getElementById('view-wallet').classList.add('hidden');
  document.getElementById('view-welcome').classList.remove('hidden');
  document.getElementById('btn-lock-top').classList.add('hidden');
  document.getElementById('mode-pill').classList.add('hidden');

  const savedRaw = localStorage.getItem(VAULT_STORAGE_KEY);
  const savedCard = document.getElementById('saved-vault-card');
  if (savedRaw) {
    try {
      const obj = JSON.parse(savedRaw);
      document.getElementById('saved-vault-addr-preview').textContent = obj.address_hint || 'Encrypted Vault';
      savedCard.classList.remove('hidden');
    } catch {
      savedCard.classList.add('hidden');
    }
  } else {
    savedCard.classList.add('hidden');
  }
}

function hideSetupModals() {
  ['panel-create', 'panel-shamir', 'panel-import'].forEach(id => document.getElementById(id).classList.add('hidden'));
}

function showSetupModal(which) {
  hideSetupModals();
  document.getElementById(`panel-${which}`).classList.remove('hidden');
  if (which === 'shamir' && document.getElementById('shamir-inputs-list').children.length === 0) {
    addShamirInputRow();
    addShamirInputRow();
    addShamirInputRow();
  }
  document.getElementById(`panel-${which}`).scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function validatePassphrasePair(p1, p2) {
  if (!p1 && !p2) return { ephemeral: true, pass: '' };
  if (p1 !== p2) throw new Error('Passphrases do not match');
  if (p1.length < 8) throw new Error('Passphrase must be at least 8 characters (or leave both blank for RAM-only mode)');
  return { ephemeral: false, pass: p1 };
}

async function openWalletSession(walletObj, passCfg, showBackupBanner, isBrandNewWallet = false) {
  if (!passCfg.ephemeral) {
    const encrypted = await encryptVaultPayload(walletObj.seed_hex, walletObj.address, passCfg.pass);
    const encJson = JSON.stringify(encrypted);
    localStorage.setItem(VAULT_STORAGE_KEY, encJson);
    if (state.desktopMode) {
      try {
        await fetch('/desktop-api/vault', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json', 'X-QuantaPay-Desktop': '1' },
          body: encJson,
        });
      } catch (_) {}
    }
  }
  state.syncCancelToken++;
  state.syncInFlight = false;
  state.wallet = walletObj;
  state.ephemeral = passCfg.ephemeral;
  state.lastOutputs = [];
  state.scannedUntil = 0;
  state.ownedNotesByLeaf = {};
  state.compactMode = true;
  state.lastHeight = 0;
  state.lastRoot = '';
  state.unspentNotes = [];
  state.balanceAtomic = 0;
  state.lastPaymentProof = '';
  state.lastPaymentURI = '';
  state.generatedShares = [];

  // Restore AES-256-GCM encrypted incremental scan cache for persistent vaults (instant 0.05s resume!)
  if (!state.ephemeral && !isBrandNewWallet) {
    await loadEncryptedScanCache();
  }
  state.swapSecrets = {};
  if (!state.ephemeral) {
    await loadEncryptedSwapSecrets();
  } else {
    updateSwapSecretsPill();
  }

  document.getElementById('view-welcome').classList.add('hidden');
  document.getElementById('view-wallet').classList.remove('hidden');
  document.getElementById('btn-lock-top').classList.remove('hidden');

  const modePill = document.getElementById('mode-pill');
  modePill.classList.remove('hidden');
  if (state.ephemeral) {
    modePill.className = 'pill pill-amber';
    modePill.textContent = 'RAM-Only Session';
  } else {
    modePill.className = 'pill pill-cyan';
    modePill.textContent = 'AES-256-GCM Encrypted';
  }

  if (!walletObj.short_pointer && walletObj.address) {
    try { walletObj.short_pointer = wasmCall('computeShortPointer', walletObj.address).pointer; } catch (_) {}
  }
  state.myDirHandle = '';
  state.myDirLabel = '';
  state.myDirRegistered = false;
  state.resolvedRecipient = null;

  document.getElementById('backup-reminder').classList.toggle('hidden', !showBackupBanner);
  document.getElementById('wallet-address-box').textContent = walletObj.address;
  const ptrBox = document.getElementById('wallet-short-ptr');
  if (ptrBox) ptrBox.textContent = walletObj.short_pointer || '';
  document.getElementById('wallet-spend-pk').textContent = walletObj.spend_pk_hash;
  document.getElementById('wallet-val-id').textContent = walletObj.validator_id;
  document.getElementById('wallet-vk-box').textContent = walletObj.viewing_key || '';
  document.getElementById('wallet-vk-box').classList.add('hidden');
  document.getElementById('wallet-vk-hidden').classList.remove('hidden');
  document.getElementById('btn-toggle-vk').textContent = 'Reveal Viewing Key';
  document.getElementById('req-amount').value = '';
  document.getElementById('req-memo').value = '';
  renderContactsSelect();
  updatePaymentURI();
  refreshMyDirectoryStatus();
  refreshOracleTelemetry();
  document.getElementById('rpc-url-input').value = state.rpcEndpoints.join(', ');
  updateRPCStatusBadge();
  const scanUrlEl = document.getElementById('scan-server-url-input');
  const scanTokEl = document.getElementById('scan-server-token-input');
  if (scanUrlEl) scanUrlEl.value = state.scanServerUrl || '';
  if (scanTokEl) scanTokEl.value = state.scanServerAdminToken || '';
  updateScanServerBadge();
  if (state.rpcEndpoints.length >= 2) verifyCrossSentryConsensus();
  document.getElementById('security-mode-info').textContent =
    `${state.ephemeral ? 'RAM-Only (nothing saved to disk)' : 'Encrypted localStorage (AES-256-GCM + 310k PBKDF2)'} · Auto-lock 15m`;

  // Reset sensitive UI fields
  document.getElementById('mnemonic-grid').classList.add('hidden');
  document.getElementById('mnemonic-hidden-placeholder').classList.remove('hidden');
  document.getElementById('btn-toggle-mnemonic').textContent = 'Reveal 24 Words';
  document.getElementById('shamir-output-section').classList.add('hidden');
  document.getElementById('btn-print-shares').classList.add('hidden');
  document.getElementById('btn-verify-shares').classList.add('hidden');
  document.getElementById('shamir-verify-banner').classList.add('hidden');

  switchTab('overview');
  applyPendingDeepLinkPayment();
  resetAutoLock();
  updatePOSSoundButton();
  syncChainState({ birthdaySkip: isBrandNewWallet });
  connectLiveSSE();
}

async function doCreateWallet() {
  const errEl = document.getElementById('create-error');
  errEl.classList.add('hidden');
  try {
    const passCfg = validatePassphrasePair(
      document.getElementById('create-pass1').value,
      document.getElementById('create-pass2').value
    );
    const w = wasmCall('generateWallet');
    document.getElementById('create-pass1').value = '';
    document.getElementById('create-pass2').value = '';
    await openWalletSession(w, passCfg, true, true);
    showToast('Post-quantum wallet generated locally!');
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

async function unlockSavedVault() {
  const errEl = document.getElementById('unlock-error');
  errEl.classList.add('hidden');
  try {
    const pass = document.getElementById('unlock-passphrase').value;
    if (!pass) throw new Error('Enter your vault passphrase');
    const vaultObj = JSON.parse(localStorage.getItem(VAULT_STORAGE_KEY));
    const seedHex = await decryptVaultPayload(vaultObj, pass);
    const w = wasmCall('importSeed', seedHex);
    document.getElementById('unlock-passphrase').value = '';
    await openWalletSession(w, { ephemeral: false, pass }, false);
    showToast('Vault unlocked!');
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

function forgetSavedVault() {
  if (!confirm('Remove the encrypted vault from this browser? Make sure you have your Shamir shares or 24-word recovery phrase backed up first!')) return;
  localStorage.removeItem(VAULT_STORAGE_KEY);
  for (let i = localStorage.length - 1; i >= 0; i--) {
    const k = localStorage.key(i);
    if (k && (k.startsWith(SCANCACHE_PREFIX) || k.startsWith(SWAP_SECRETS_PREFIX))) localStorage.removeItem(k);
  }
  if (state.desktopMode) {
    fetch('/desktop-api/vault', {
      method: 'DELETE',
      headers: { 'X-QuantaPay-Desktop': '1' },
    }).catch(() => {});
  }
  renderWelcomeScreen();
  showToast('Browser vault removed.');
}

function lockWallet() {
  closeQRScanner();
  state.syncCancelToken++;
  state.syncInFlight = false;
  state.sendCancelRequested = true;
  state.consolidateCancel = true;
  state.wallet = null;
  state.generatedShares = [];
  state.unspentNotes = [];
  state.pendingSpentLeaves = new Map();
  state.ownedNotesByLeaf = {};
  state.scannedUntil = 0;
  state.lastOutputs = [];
  state.lastPaymentProof = '';
  state.lastPaymentProofs = [];
  state.lastPaymentURI = '';
  state.swapSecret = null;
  state.lastQtpSwapId = '';
  state.swapSecrets = {};
  state.swapOffersCache = [];
  stopSwapAutoRefresh();
  updateSwapSecretsPill();
  state.scanServerAuthToken = '';
  state.scanServerUsedLastSync = false;
  clearTimeout(state.inactivityTimer);
  clearTimeout(state.autoConsolidateTimer);
  state.autoConsolidateTimer = null;
  state.autoConsolidateDoneTxs = 0;
  disconnectLiveSSE();
  cancelPOSCheckout(true);
  zeroizeAndTerminateWasmWorkers();
  document.getElementById('sync-progress-wrap')?.classList.add('hidden');
  document.getElementById('send-split-preview')?.classList.add('hidden');
  document.getElementById('send-progress-wrap')?.classList.add('hidden');
  document.getElementById('consolidate-panel')?.classList.add('hidden');
  document.getElementById('consolidate-progress-wrap')?.classList.add('hidden');
  document.getElementById('auto-consolidate-status')?.classList.add('hidden');
  document.getElementById('mnemonic-grid').innerHTML = '';
  document.getElementById('shamir-cards-container').innerHTML = '';
  document.getElementById('wallet-vk-box').textContent = '';
  document.getElementById('wallet-uri-box').textContent = '';
  document.getElementById('swap-secret-box').innerHTML = '';
  document.getElementById('swap-secret-box').classList.add('hidden');
  document.getElementById('qs-error')?.classList.add('hidden');
  document.getElementById('qs-result')?.classList.add('hidden');
  document.getElementById('swap-action-banner')?.classList.add('hidden');
  document.getElementById('evm-preimage').value = '';
  renderWelcomeScreen();
}

// ---------- Shamir Recovery Inputs ----------
function addShamirInputRow() {
  const list = document.getElementById('shamir-inputs-list');
  const idx = list.children.length + 1;
  const wrap = document.createElement('div');
  wrap.className = 'form-row';
  wrap.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px;">
      <label class="field-label" style="margin:0;">Recovery Share Slot #${idx}</label>
      <span class="pill share-slot-status">Empty</span>
    </div>
    <input type="text" class="mono shamir-share-input" placeholder="qtpshare1-2of3-s1-..." data-input="liveValidateShamirSlots()" />
  `;
  list.appendChild(wrap);
}

function liveValidateShamirSlots() {
  const inputs = Array.from(document.querySelectorAll('.shamir-share-input'));
  let validCount = 0, needK = 0, groupId = '';
  const seenIdx = new Set();
  let mismatch = false;

  for (const inp of inputs) {
    const badge = inp.parentElement.querySelector('.share-slot-status');
    const val = inp.value.trim();
    if (!val) {
      badge.className = 'pill share-slot-status';
      badge.textContent = 'Empty';
      continue;
    }
    try {
      const info = wasmCall('parseShareInfo', val);
      if (!groupId) { groupId = info.group_id; needK = info.threshold; }
      if (info.group_id !== groupId) {
        badge.className = 'pill pill-rose share-slot-status';
        badge.textContent = `Group mismatch (${info.group_id})`;
        mismatch = true;
      } else if (seenIdx.has(info.index)) {
        badge.className = 'pill pill-amber share-slot-status';
        badge.textContent = `Duplicate Share #${info.index}`;
      } else {
        seenIdx.add(info.index);
        validCount++;
        badge.className = 'pill pill-emerald share-slot-status';
        badge.textContent = `Valid Share #${info.index} of ${info.total} (group ${info.group_id})`;
      }
    } catch (e) {
      badge.className = 'pill pill-rose share-slot-status';
      badge.textContent = e.message;
    }
  }

  const prog = document.getElementById('shamir-progress-pill');
  if (mismatch) {
    prog.className = 'pill pill-rose';
    prog.textContent = 'Error: shares belong to different backups';
  } else if (needK > 0 && validCount >= needK) {
    prog.className = 'pill pill-emerald';
    prog.textContent = `Ready! ${validCount}/${needK} shares valid (group ${groupId})`;
  } else if (needK > 0) {
    prog.className = 'pill pill-amber';
    prog.textContent = `${validCount}/${needK} valid shares — need ${needK - validCount} more`;
  } else {
    prog.className = 'pill';
    prog.textContent = 'Paste shares to check threshold';
  }
}

async function doRecoverShamir() {
  const errEl = document.getElementById('shamir-recover-error');
  errEl.classList.add('hidden');
  try {
    const shares = Array.from(document.querySelectorAll('.shamir-share-input'))
      .map(i => i.value.trim()).filter(Boolean);
    const passCfg = validatePassphrasePair(
      document.getElementById('shamir-pass1').value,
      document.getElementById('shamir-pass2').value
    );
    const w = wasmCall('combineShamir', JSON.stringify(shares));
    document.getElementById('shamir-pass1').value = '';
    document.getElementById('shamir-pass2').value = '';
    await openWalletSession(w, passCfg, false);
    showToast('Wallet cryptographically recovered from Shamir shares!');
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

// ---------- Import Phrase / Seed / Vault JSON ----------
function handleImportVaultFile(input) {
  const file = input.files && input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      state.importedVaultFileObj = JSON.parse(reader.result);
      document.getElementById('import-file-pass-wrap').classList.remove('hidden');
      showToast('Encrypted vault file loaded — enter its passphrase below.');
    } catch {
      showToast('Invalid JSON file.');
    }
  };
  reader.readAsText(file);
}

async function doImportWallet() {
  const errEl = document.getElementById('import-error');
  errEl.classList.add('hidden');
  try {
    const passCfg = validatePassphrasePair(
      document.getElementById('import-pass1').value,
      document.getElementById('import-pass2').value
    );
    let w;
    const secretText = document.getElementById('import-secret').value.trim();
    if (secretText) {
      if (/^[0-9a-fA-F]{64}$/.test(secretText)) {
        w = wasmCall('importSeed', secretText);
      } else {
        w = wasmCall('importMnemonic', secretText);
      }
    } else if (state.importedVaultFileObj) {
      const fpass = document.getElementById('import-file-pass').value;
      const seedHex = await decryptVaultPayload(state.importedVaultFileObj, fpass);
      w = wasmCall('importSeed', seedHex);
    } else {
      throw new Error('Paste a 24-word phrase, 64-char hex seed, or select an encrypted vault JSON file.');
    }
    document.getElementById('import-secret').value = '';
    document.getElementById('import-pass1').value = '';
    document.getElementById('import-pass2').value = '';
    state.importedVaultFileObj = null;
    await openWalletSession(w, passCfg, false);
    showToast('Wallet imported locally!');
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

// ---------- Tabs ----------
function switchTab(name) {
  ['overview', 'send', 'pos', 'audit', 'stake', 'swap', 'recovery', 'vault', 'security'].forEach(t => {
    document.getElementById(`tab-${t}`).classList.toggle('hidden', t !== name);
  });
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.tab === name);
  });
  if (name === 'pos') { refreshSubscriptions(); }
  if (name === 'stake') refreshDelegatedStaking();
  if (name === 'vault') refreshSocialVaults();
  if (name === 'swap') {
    refreshSwapTabAll();
    startSwapAutoRefresh();
  } else {
    stopSwapAutoRefresh();
  }
}

// ---------- Phase 5A: Public Rate-Limited Testnet Faucet ----------
async function checkFaucetAvailability() {
  const btn = document.getElementById('btn-faucet');
  try {
    const base = state.rpcUrl.replace(/\/+$/, '');
    const st = await rpcFetch(`/api/status`).then(r => r.json());
    if (st && st.faucet_enabled) {
      btn.textContent = `🚰 Claim ${st.faucet_amount_qtp || 10} Free Testnet QTP`;
      btn.classList.remove('hidden');
    } else {
      btn.classList.add('hidden');
    }
  } catch {
    btn.classList.add('hidden');
  }
}

async function claimTestnetFaucet() {
  if (!state.wallet) return;
  const btn = document.getElementById('btn-faucet');
  const banner = document.getElementById('faucet-status');
  banner.classList.add('hidden');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Claiming Testnet QTP…';
  try {
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/faucet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ address: state.wallet.address }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.innerHTML = `<strong>Dispensed ${escapeHtml(data.amount_formatted || (data.amount_qtp + ' QTP'))} via Dandelion++!</strong> <span class="mono" style="font-size:12px;">SigHash: ${escapeHtml((data.tx_sighash || '').slice(0, 20))}… · Proof ${data.proof_kb} KB</span> (auto-syncing in ~6s…)`;
    banner.classList.remove('hidden');
    showToast('Testnet QTP dispensed! Syncing in 6 seconds…');
    setTimeout(() => syncChainState(), 6500);
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    checkFaucetAvailability();
  }
}

// ---------- Phase 5B: Post-Quantum Timelocked Social Recovery & Inheritance Vaults ----------
function formatBlocksDuration(blocks) {
  const b = Math.max(0, Number(blocks) || 0);
  const secs = b * 3;
  if (secs < 120) return `${secs} sec`;
  if (secs < 7200) return `${(secs / 60).toFixed(1)} min`;
  if (secs < 172800) return `${(secs / 3600).toFixed(1)} hr`;
  const days = secs / 86400;
  if (days >= 365) return `${days.toFixed(0)} days (${(days / 365).toFixed(2)} yr)`;
  return `${days.toFixed(1)} days`;
}

function updateVaultDelayPreview() {
  const el = document.getElementById('vault-delay-human');
  const inp = document.getElementById('vault-delay');
  if (!el || !inp) return;
  const blocks = parseInt(inp.value, 10);
  if (!Number.isFinite(blocks) || blocks < 2) {
    el.textContent = 'Minimum 2 blocks (~6 sec at 3s/block)';
    return;
  }
  el.textContent = `≈ ${formatBlocksDuration(blocks)} at 3s/block · Owner can veto any time before execution`;
}

function applyVaultPreset(kind) {
  const labelEl = document.getElementById('vault-label');
  const threshEl = document.getElementById('vault-threshold');
  const delayEl = document.getElementById('vault-delay');
  if (!labelEl || !threshEl || !delayEl) return;
  const presets = {
    inheritance_1y: { label: 'Family Inheritance Vault (1-Year Switch)', threshold: 2, delay: 10512000 },
    inheritance_90d: { label: 'Family Inheritance Vault (90-Day Switch)', threshold: 2, delay: 2592000 },
    cooldown_24h: { label: 'High-Value Cooldown Vault (24h Owner Veto)', threshold: 2, delay: 28800 },
    testnet_demo: { label: 'My PQ Savings Vault (Testnet Demo)', threshold: 2, delay: 6 },
  };
  const cfg = presets[kind];
  if (!cfg) return;
  labelEl.value = cfg.label;
  threshEl.value = String(cfg.threshold);
  delayEl.value = String(cfg.delay);
  updateVaultDelayPreview();
  showToast(`Applied vault preset (${formatBlocksDuration(cfg.delay)} veto window)`);
}

async function doCreateSocialVault() {
  const errEl = document.getElementById('vault-create-err');
  const okEl = document.getElementById('vault-create-ok');
  errEl.classList.add('hidden');
  okEl.classList.add('hidden');
  try {
    const label = document.getElementById('vault-label').value.trim();
    const threshold = parseInt(document.getElementById('vault-threshold').value, 10);
    const delay = parseInt(document.getElementById('vault-delay').value, 10);
    const guardians = document.getElementById('vault-guardians').value
      .split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
    if (guardians.length < 2) throw new Error('Enter at least 2 guardian 64-char hex ML-DSA-87 Spend PK Hashes');
    const nonce = Math.floor(Date.now() / 1000);
    const signed = wasmCall('signCreateVault', state.wallet.seed_hex, label, JSON.stringify(guardians), threshold, delay, nonce);
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/vaults/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    okEl.innerHTML = `<strong>Social Recovery Vault Deployed!</strong> <span class="mono" style="font-size:12px;">ID: ${escapeHtml(data.vault.id)} · PredicateHash: ${escapeHtml(data.vault.predicate_hash.slice(0, 18))}…</span>`;
    okEl.classList.remove('hidden');
    showToast('PQ Social Recovery Vault created!');
    refreshSocialVaults();
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

async function refreshSocialVaults() {
  const box = document.getElementById('vaults-list-container');
  try {
    const base = state.rpcUrl.replace(/\/+$/, '');
    const data = await rpcFetch(`/api/vaults`).then(r => r.json());
    const list = data.vaults || [];
    const curH = data.height || 0;
    const myPK = state.wallet ? state.wallet.spend_pk_hash : '';
    if (list.length === 0) {
      box.innerHTML = '<div class="muted">No social recovery vaults deployed on this network yet. Create one above!</div>';
      return;
    }
    box.innerHTML = list.map(v => {
      const isOwner = v.owner_pk_hash === myPK;
      const isGuardian = (v.guardians || []).includes(myPK);
      const roleBadge = isOwner ? '<span class="pill pill-emerald">You: Owner</span>' : (isGuardian ? '<span class="pill pill-violet">You: Guardian</span>' : '<span class="pill">Observer</span>');
      const statusBadge = v.status === 'ACTIVE' ? '<span class="pill pill-emerald">ACTIVE</span>' : '<span class="pill pill-amber">RECOVERY_PENDING</span>';
      const pr = v.pending_recovery;
      let prHtml = '';
      if (pr) {
        const approvals = Object.keys(pr.approvals || {}).length;
        const unlocked = v.status === 'RECOVERY_PENDING' && curH >= pr.execute_after_height;
        const remBlocks = pr.execute_after_height ? Math.max(0, pr.execute_after_height - curH) : 0;
        const countdownNote = pr.execute_after_height
          ? (unlocked
              ? ` · <strong style="color:var(--emerald);">Timelock Unlocked (Ready to Execute)</strong>`
              : ` · Timelock Unlock: <strong>#${pr.execute_after_height}</strong> (${remBlocks} blocks / ≈ ${formatBlocksDuration(remBlocks)} left · Owner Veto Window Active)`)
          : '';
        prHtml = `
          <div class="banner banner-warn" style="margin-top:10px; margin-bottom:0;">
            <strong>Pending Recovery:</strong> New Owner <span class="mono">${escapeHtml(pr.new_owner_pk_hash.slice(0, 16))}…</span> · Approvals: <strong>${approvals}/${v.guardian_threshold}</strong>
            ${countdownNote}
            <div class="inline-row" style="margin-top:8px;">
              ${isOwner ? `<button class="btn btn-danger btn-sm" data-click="doCancelVault('${jsArg(v.id)}', ${Number(pr.initiated_height) || 0})">✋ Owner Veto (Cancel Recovery)</button>` : ''}
              ${unlocked ? `<button class="btn btn-emerald btn-sm" data-click="doExecuteVault('${jsArg(v.id)}')">⚡ Execute Recovery (Run Contracts VM)</button>` : ''}
            </div>
          </div>
        `;
      }
      const guardApproveHtml = isGuardian ? `
        <div style="margin-top:10px;">
          <button class="btn btn-secondary btn-sm" data-click="promptGuardianApprove('${jsArg(v.id)}')">Sign Guardian Recovery Approval (ML-DSA-87)</button>
        </div>` : '';
      return `
        <div class="share-card">
          <div class="share-card-top">
            <div>
              <strong>${escapeHtml(v.label)}</strong> ${roleBadge} ${statusBadge}
              <div class="muted mono" style="font-size:11.5px; margin-top:4px;">
                Vault ID: ${escapeHtml(v.id)}<br/>
                Owner PK: ${escapeHtml(v.owner_pk_hash.slice(0, 20))}… · Policy: ${v.guardian_threshold}-of-${(v.guardians || []).length} · Timelock: ${v.delay_blocks} blocks (≈ ${formatBlocksDuration(v.delay_blocks)}) · Predicate: ${escapeHtml((v.predicate_hash || '').slice(0, 14))}…
              </div>
            </div>
          </div>
          ${prHtml}
          ${guardApproveHtml}
        </div>
      `;
    }).join('');
  } catch (e) {
    box.innerHTML = `<div class="banner banner-err">Failed to load vaults: ${escapeHtml(e.message)}</div>`;
  }
}

async function promptGuardianApprove(vaultID) {
  const newPK = prompt('Enter New Owner 64-char hex ML-DSA-87 Spend PK Hash:');
  if (!newPK) return;
  const newAddr = prompt('Enter New Owner qtpzk1... Stealth Address:');
  if (!newAddr) return;
  const banner = document.getElementById('vault-action-banner');
  try {
    const signed = wasmCall('signApproveVaultRecovery', state.wallet.seed_hex, vaultID, newPK.trim(), newAddr.trim());
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/vaults/approve`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.textContent = `Guardian ML-DSA-87 approval recorded! Vault status: ${data.vault.status}`;
    banner.classList.remove('hidden');
    refreshSocialVaults();
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  }
}

async function doCancelVault(vaultID, initiatedHeight) {
  const banner = document.getElementById('vault-action-banner');
  try {
    const signed = wasmCall('signCancelVaultRecovery', state.wallet.seed_hex, vaultID, initiatedHeight);
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/vaults/cancel`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.textContent = 'Owner ML-DSA-87 veto accepted by Contracts VM — pending recovery canceled!';
    banner.classList.remove('hidden');
    refreshSocialVaults();
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  }
}

async function doExecuteVault(vaultID) {
  const banner = document.getElementById('vault-action-banner');
  try {
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/vaults/execute`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ vault_id: vaultID }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.textContent = `Recovery executed via pkg/contracts deterministic VM (gas=${data.vm_gas})! New owner active.`;
    banner.classList.remove('hidden');
    refreshSocialVaults();
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  }
}

// ---------- Phase 6 / 6.5: Unstoppable Cross-Chain HTLC Atomic Swaps (ETH / LUSD / DAI / USDC / USDT / BTC) ----------
const OFFICIAL_EVM_TOKENS = {
  'Base:LUSD': '0x3685e100f7f3e8f819077227e85c2b2914786b8c',
  'Base:DAI': '0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb',
  'Base:ETH': '',
  'Base:USDC': '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  'Base:USDT': '0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2',
  'Base:EURC': '0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42',
  'Base Sepolia:ETH': '',
  'Base Sepolia:USDC': '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
  'Base Sepolia:EURC': '0x808456652fdb597867f38412077A9182bf77359F',
  'Arbitrum:LUSD': '0x93b346b6BC2548dA6A1E7d98E9a421B42541425b',
  'Arbitrum:DAI': '0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1',
  'Arbitrum:ETH': '',
  'Arbitrum:USDC': '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
  'Arbitrum:USDT': '0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9',
  'Polygon:LUSD': '0x230efC8f9B16C824b23C13715dfFdcF87034B36A',
  'Polygon:DAI': '0x8f3Cf7ad23Cd3CaDbD9735AFf958023239c6A063',
  'Polygon:ETH': '',
  'Polygon:USDC': '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',
  'Polygon:USDT': '0xc2132D05D31c914a87C6611C10748AEb04B58e8F',
  'Ethereum:LUSD': '0x5f98805a4e8be255a32880fdec7f6728c6568ba0',
  'Ethereum:DAI': '0x6B175474E89094C44Da98b954EedeAC495271d0F',
  'Ethereum:ETH': '',
  'Ethereum:USDC': '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  'Ethereum:USDT': '0xdAC17F958D2ee523a2206206994597C13D831ec7',
  'Ethereum:EURC': '0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c',
};

const TOKEN_DECIMALS = { LUSD: 18, DAI: 18, ETH: 18, POL: 18, USDC: 6, USDT: 6, EURC: 6, BTC: 8 };

const EVM_SEL = {
  approve: '0x095ea7b3',
  lock: '0x56764e14',
  lockETH: '0x8548afb8',
  claim: '0x84cc9dfb',
  refund: '0x7249fbb6',
  swapByHashLock: '0x3f570ca1',
  lookupSwapByTerms: '0x7579c034',
  swaps: '0xeb84e7f2',
  deployETHEscrow: '0x680d0f96',
  deployERC20Escrow: '0xa1e8c20b',
  escrowByHashLock: '0x9c38e14f',
  lookupEscrowByTerms: '0x5dddd3b7',
  escrowClaim: '0xbd66528a',
  escrowRefund: '0x590e1ae3',
  escrowDetails: '0xfbbf93a0',
};

function currentTokenDecimals() {
  const tok = document.getElementById('swap-evm-token').value;
  return TOKEN_DECIMALS[tok] || 18;
}

function isNativeAsset() {
  const tok = document.getElementById('swap-evm-token').value;
  return tok === 'ETH' || tok === 'POL';
}

function updateEvmModeLabels() {
  const mode = document.getElementById('swap-evm-mode').value;
  const native = isNativeAsset();
  const approveBtn = document.getElementById('btn-evm-approve');
  const lockBtn = document.getElementById('btn-evm-lock');
  const tok = document.getElementById('swap-evm-token').value;
  approveBtn.classList.toggle('hidden', native || tok === 'BTC');
  if (mode === 'EPHEMERAL_CREATE2') {
    document.getElementById('swap-contract-label').innerHTML = 'Deployed <span class="mono">QuantaPayEscrowFactory</span> Address';
    document.getElementById('evm-target-id-label').innerHTML = 'One-Time Ephemeral Escrow Address (<span class="mono">0x...</span>)';
    lockBtn.textContent = native ? `2. Deploy Ephemeral ${tok} Escrow (No Approve!)` : `2. Deploy Ephemeral ${tok} Escrow (CREATE2)`;
  } else {
    document.getElementById('swap-contract-label').innerHTML = 'Deployed <span class="mono">QuantaPayHTLC.sol</span> Address';
    document.getElementById('evm-target-id-label').innerHTML = 'EVM Swap ID (<span class="mono">bytes32</span>)';
    lockBtn.textContent = native ? `2. Lock Native ${tok} (lockETH)` : `2. Lock ${tok} on QuantaPayHTLC`;
  }
}

function autoFillEvmTokenContract() {
  const chain = document.getElementById('swap-evm-chain').value;
  const token = document.getElementById('swap-evm-token').value;
  const addr = OFFICIAL_EVM_TOKENS[`${chain}:${token}`] || '';
  document.getElementById('swap-evm-token-addr').value = addr;
  updateEvmModeLabels();
}

function doGenerateSwapSecret() {
  try {
    const res = wasmCall('generateSwapSecret');
    state.swapSecret = res;
    recordSwapSecret({
      kind: 'HTLC',
      preimage_hex: res.preimage_hex,
      hash_lock_hex: res.hash_lock_hex,
      created_at: Date.now(),
    });
    document.getElementById('swap-hashlock').value = res.hash_lock_hex;
    document.getElementById('evm-preimage').value = res.preimage_hex;
    const box = document.getElementById('swap-secret-box');
    box.innerHTML =
      `<strong style="color:var(--amber);">KEEP SECRET — Preimage (32 bytes):</strong> ${escapeHtml(res.preimage_hex)}<br/>` +
      `<strong style="color:var(--emerald);">SHAREABLE — SHA-256 HashLock:</strong> ${escapeHtml(res.hash_lock_hex)}`;
    box.classList.remove('hidden');
    document.getElementById('btn-copy-preimage').classList.remove('hidden');
    document.getElementById('btn-copy-hashlock').classList.remove('hidden');
    showToast('Generated NIST SHA-256 HTLC secret & HashLock!');
  } catch (e) {
    showToast(e.message);
  }
}

async function doCreateCrossChainSwap() {
  const errEl = document.getElementById('swap-create-err');
  const okEl = document.getElementById('swap-create-ok');
  errEl.classList.add('hidden');
  okEl.classList.add('hidden');
  try {
    const qtpFloat = parseFloat(document.getElementById('swap-qtp-amt').value);
    if (!(qtpFloat > 0)) throw new Error('Enter a valid QTP amount > 0');
    const tok = document.getElementById('swap-evm-token').value;
    let mode = document.getElementById('swap-evm-mode').value;
    if (tok === 'BTC') mode = 'BTC_HTLC';
    else if (tok === 'ZEC') mode = 'ZEC_P2SH';
    else if (tok === 'XMR') mode = 'XMR_ED25519';
    const params = {
      direction: document.getElementById('swap-direction').value,
      recipient_pk_hash: document.getElementById('swap-rcpt-pk').value.trim(),
      qtp_amount_atomic: Math.round(qtpFloat * ATOMIC_PER_QTP),
      hash_lock_hex: document.getElementById('swap-hashlock').value.trim(),
      xmr_refund_pub_hex: document.getElementById('swap-xmr-refund-pub').value.trim(),
      evm_chain: document.getElementById('swap-evm-chain').value,
      evm_token: tok,
      evm_amount: document.getElementById('swap-evm-amt').value.trim(),
      evm_token_contract: document.getElementById('swap-evm-token-addr').value.trim(),
      evm_htlc_contract: document.getElementById('swap-evm-htlc-addr').value.trim(),
      evm_mode: mode,
      evm_swap_id: document.getElementById('evm-swap-id').value.trim(),
      refund_blocks: parseInt(document.getElementById('swap-refund-blocks').value, 10),
      punish_blocks: parseInt(document.getElementById('swap-punish-blocks').value, 10) || 0,
      nonce: Math.floor(Date.now() / 1000),
    };
    const signed = wasmCall('signCreateSwap', state.wallet.seed_hex, JSON.stringify(params));
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/swaps/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    okEl.innerHTML = `<strong>Experimental Swap Intent Recorded (Unescrowed — No On-Chain QTP Locked)</strong> <span class="mono" style="font-size:12px;">Swap ID: ${escapeHtml(data.swap.id)} · Status: ${escapeHtml(data.swap.status || 'UNESCROWED_INTENT')} · Mode: ${escapeHtml(data.swap.evm_mode || 'EPHEMERAL_CREATE2')} · Refund ref #${data.swap.refund_height}</span>`;
    okEl.classList.remove('hidden');
    state.lastQtpSwapId = data.swap.id;
    showToast('Experimental swap intent recorded (unescrowed — no QTP locked on-chain)');
    refreshCrossChainSwaps();
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

function formatBlocksEta(blocks) {
  if (blocks <= 0) return 'Expired (ready for refund)';
  const secs = blocks * 3;
  if (secs < 60) return `~${secs}s (${blocks} blks)`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `~${mins}m (${blocks} blks)`;
  const hrs = (secs / 3600).toFixed(1).replace(/\.0$/, '');
  return `~${hrs}h (${blocks} blks)`;
}

function renderSwapStepper(status, isXMR) {
  const st = String(status || 'UNESCROWED_INTENT').toUpperCase();
  let s1 = 'done', s2 = 'done', s3 = 'active', s4 = '';
  let l3 = isXMR ? '3. Reveal Share (Unescrowed)' : '3. Reveal Preimage (Unescrowed)';
  let l4 = '4. Intent Settled';
  if (st === 'CLAIMED' || st === 'UNESCROWED_PREIMAGE_REVEALED') {
    s3 = 'done';
    s4 = 'done';
    l4 = '4. Preimage Revealed (Unescrowed)';
  } else if (st === 'REFUNDED' || st === 'PUNISHED' || st === 'UNESCROWED_REFUND_RECORDED' || st === 'UNESCROWED_PUNISH_RECORDED') {
    s3 = 'err';
    s4 = 'err';
    l3 = (st === 'PUNISHED' || st === 'UNESCROWED_PUNISH_RECORDED') ? '3. Punish Recorded' : '3. Refund Recorded';
    l4 = st === 'PUNISHED' ? '4. Seized' : '4. Returned';
  }
  return `
    <div class="swap-stepper">
      <div class="swap-step ${s1}">1. Quoted</div>
      <div class="swap-step ${s2}">2. QTP Locked</div>
      <div class="swap-step ${s3}">${escapeHtml(l3)}</div>
      <div class="swap-step ${s4}">${escapeHtml(l4)}</div>
    </div>`;
}

async function refreshCrossChainSwaps() {
  updateEvmModeLabels();
  const box = document.getElementById('swaps-list-container');
  try {
    const base = state.rpcUrl.replace(/\/+$/, '');
    const data = await rpcFetch(`/api/swaps`).then(r => r.json());
    const list = data.swaps || [];
    const curH = data.height || 0;
    const myPK = state.wallet ? state.wallet.spend_pk_hash : '';
    if (list.length === 0) {
      box.innerHTML = '<div class="muted">No cross-chain HTLC swaps active yet. Use <strong>Quick Swap</strong> above or open <strong>Orderbook &amp; Advanced Tools</strong>!</div>';
      return;
    }
    box.innerHTML = list.map(s => {
      const isInit = s.initiator_pk_hash === myPK;
      const isRcpt = s.recipient_pk_hash === myPK;
      const role = isInit ? '<span class="pill pill-cyan">You: Initiator</span>' : (isRcpt ? '<span class="pill pill-emerald">You: Recipient</span>' : '<span class="pill">Observer</span>');
      const stClass = s.status === 'CLAIMED' ? 'pill-emerald' : ((s.status === 'REFUNDED' || s.status === 'PUNISHED') ? 'pill-rose' : 'pill-amber');
      const modePill = s.evm_mode ? `<span class="pill pill-violet">${escapeHtml(s.evm_mode)}</span>` : '';
      const isXMR = (s.evm_mode || '') === 'XMR_ED25519';
      const canRefund = s.status === 'LOCKED' && isInit && curH >= s.refund_height;
      const canPunish = isXMR && s.status === 'LOCKED' && isRcpt && s.punish_height > 0 && curH >= s.punish_height;
      const savedSec = findSavedSwapSecret(s.hash_lock, s.id, s.xmr_refund_pub);
      const hasClaimSecret = Boolean(savedSec && (savedSec.preimage_hex || savedSec.xmr_private_spend_hex));
      const hasXmrRefundSecret = Boolean(isXMR && savedSec && savedSec.xmr_private_spend_hex);
      const secretPill = savedSec ? '<span class="pill pill-cyan">🔑 Secret Saved</span>' : '';
      const etaText = s.status === 'LOCKED' ? ` · ${escapeHtml(formatBlocksEta((s.refund_height || 0) - curH))}` : '';
      const revHtml = s.revealed_preimage ? `
        <div class="banner banner-ok" style="margin-top:8px; margin-bottom:0; font-size:12px;">
          <strong>${isXMR ? 'Revealed XMR Spend Share s_A (combine with s_B to sweep XMR):' : 'Revealed Preimage (use on EVM / BTC / ZEC claim):'}</strong>
          <span class="mono" style="word-break:break-all;">${escapeHtml(s.revealed_preimage)}</span>
          <button class="btn btn-secondary btn-sm" style="margin-left:8px;" data-click="copyText('${jsArg(s.revealed_preimage)}', 'Revealed secret copied!')">Copy</button>
        </div>` : (s.revealed_refund_secret ? `
        <div class="banner banner-info" style="margin-top:8px; margin-bottom:0; font-size:12px;">
          <strong>Revealed XMR Refund Share s_B (combine with s_A to recover XMR):</strong>
          <span class="mono" style="word-break:break-all;">${escapeHtml(s.revealed_refund_secret)}</span>
          <button class="btn btn-secondary btn-sm" style="margin-left:8px;" data-click="copyText('${jsArg(s.revealed_refund_secret)}', 'Revealed s_B copied!')">Copy</button>
        </div>` : '');
      const recoverXmrBtn = (isXMR && s.status === 'CLAIMED' && s.revealed_preimage && savedSec && savedSec.xmr_private_spend_hex)
        ? `<button class="btn btn-primary btn-sm" data-click="oneClickCombineXMRSwap('${jsArg(s.revealed_preimage)}', '${jsArg(s.hash_lock || '')}', '${jsArg(s.xmr_refund_pub || '')}')">💎 1-Click Recover XMR Key</button>`
        : '';
      return `
        <div class="share-card">
          <div class="share-card-top">
            <div>
              <strong>${escapeHtml(s.qtp_amount)} ⇄ ${escapeHtml(s.evm_amount || '?')} ${escapeHtml(s.evm_token)} (${escapeHtml(s.evm_chain)})</strong>
              ${role} ${modePill} <span class="pill ${stClass}">${escapeHtml(s.status)}</span> ${secretPill}
              <div class="muted mono" style="font-size:11.5px; margin-top:5px;">
                QTP Swap ID: ${escapeHtml(s.id)}<br/>
                ${isXMR ? 'XMR Claim Pub P_A' : 'SHA-256 HashLock'}: 0x${escapeHtml(s.hash_lock)}<br/>
                Timelock Refund: #${s.refund_height}${isXMR && s.punish_height ? ' · Punish: #' + s.punish_height : ''} (Current: #${curH})${etaText}${s.evm_htlc_contract ? ' · Addr: ' + escapeHtml(s.evm_htlc_contract) : ''}
              </div>
            </div>
            <div class="inline-row">
              <button class="btn btn-secondary btn-sm" data-click="loadSwapIntoEvmPanel('${jsArg(s.id)}', '0x${jsArg(s.hash_lock)}', '${jsArg(s.evm_token || '')}', '${jsArg(s.evm_token_contract || '')}', '${jsArg(s.evm_htlc_contract || '')}', '${jsArg(s.evm_mode || 'EPHEMERAL_CREATE2')}', '${jsArg(s.evm_amount || '')}', '${jsArg(s.revealed_preimage || '')}')">Open in Advanced</button>
              ${s.status === 'LOCKED' && isRcpt ? `<button class="btn btn-emerald btn-sm" data-click="promptClaimQtpSwap('${jsArg(s.id)}', '${jsArg(s.hash_lock || '')}', '${jsArg(s.xmr_refund_pub || '')}')">${hasClaimSecret ? '⚡ 1-Click Claim QTP' : 'Claim QTP'}</button>` : ''}
              ${canRefund ? `<button class="btn btn-danger btn-sm" data-click="doRefundQtpSwap('${jsArg(s.id)}', ${Number(s.refund_height) || 0}, ${isXMR}, '${jsArg(s.hash_lock || '')}', '${jsArg(s.xmr_refund_pub || '')}')">${hasXmrRefundSecret ? '↩ 1-Click Refund (Auto s_B)' : (isXMR ? 'Refund (Reveal s_B)' : 'Refund Expired QTP')}</button>` : ''}
              ${canPunish ? `<button class="btn btn-danger btn-sm" data-click="doPunishQtpSwap('${jsArg(s.id)}', ${Number(s.punish_height) || 0})">Punish &amp; Seize QTP</button>` : ''}
              ${recoverXmrBtn}
            </div>
          </div>
          ${renderSwapStepper(s.status, isXMR)}
          ${revHtml}
        </div>`;
    }).join('');
  } catch (e) {
    box.innerHTML = `<div class="banner banner-err">Failed to load swaps: ${escapeHtml(e.message)}</div>`;
  }
}

function loadSwapIntoEvmPanel(qtpSwapId, hashLockHex, tokenSym, tokenAddr, htlcAddr, mode, evmAmt, revealedPre) {
  state.lastQtpSwapId = qtpSwapId;
  document.getElementById('swap-hashlock').value = hashLockHex;
  if (tokenSym) document.getElementById('swap-evm-token').value = tokenSym;
  if (mode === 'EPHEMERAL_CREATE2' || mode === 'STANDARD_HTLC' || mode === 'XMR_ED25519' || mode === 'ZEC_P2SH' || mode === 'BTC_HTLC') {
    document.getElementById('swap-evm-mode').value = mode;
  }
  document.getElementById('swap-evm-token-addr').value = tokenAddr || '';
  if (htlcAddr) document.getElementById('swap-evm-htlc-addr').value = htlcAddr;
  if (evmAmt) document.getElementById('swap-evm-amt').value = evmAmt;
  const saved = findSavedSwapSecret(hashLockHex, qtpSwapId);
  if (revealedPre) {
    document.getElementById('evm-preimage').value = revealedPre;
  } else if (saved && saved.preimage_hex) {
    document.getElementById('evm-preimage').value = saved.preimage_hex;
  }
  updateEvmModeLabels();
  setSwapUiMode('advanced');
  showToast('Loaded swap parameters into Advanced panel!');
}

async function promptClaimQtpSwap(swapID, hashLockHex = '', xmrRefundPubHex = '') {
  const saved = findSavedSwapSecret(hashLockHex, swapID, xmrRefundPubHex);
  let pre = saved ? (saved.preimage_hex || saved.xmr_private_spend_hex || '') : '';
  if (!pre) {
    pre = prompt('Enter 32-byte Secret Preimage (0x... 64 hex chars) to claim QTP via OpSHA256 VM:') || '';
  }
  if (!pre.trim()) return;
  const banner = document.getElementById('swap-action-banner');
  try {
    const signed = wasmCall('signClaimSwap', state.wallet.seed_hex, swapID, pre.trim());
    const resp = await rpcFetch(`/api/swaps/claim`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.textContent = `QTP HTLC Claimed! OpSHA256 VM verified (gas=${data.vm_gas}). Preimage revealed: ${data.revealed_preimage}`;
    banner.classList.remove('hidden');
    showToast(saved ? '⚡ 1-Click Claim succeeded using saved vault secret!' : 'QTP HTLC Claimed!');
    refreshCrossChainSwaps();
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  }
}

async function doRefundQtpSwap(swapID, refundHeight, isXMR, hashLockHex = '', xmrRefundPubHex = '') {
  const banner = document.getElementById('swap-action-banner');
  try {
    let sec = '';
    let usedSaved = false;
    if (isXMR) {
      const saved = findSavedSwapSecret(hashLockHex, swapID, xmrRefundPubHex);
      sec = (saved && saved.xmr_private_spend_hex) ? saved.xmr_private_spend_hex : '';
      usedSaved = Boolean(sec);
      if (!sec) {
        sec = prompt('Monero XMR Refund-Reveal: Enter your 32-byte Private Spend Share s_B (64 hex chars) so counterparty can recover XMR:') || '';
      }
      if (!sec.trim()) return;
    }
    const signed = wasmCall('signRefundSwap', state.wallet.seed_hex, swapID, refundHeight, sec.trim());
    const resp = await rpcFetch(`/api/swaps/refund`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.textContent = `Expired QTP swap refunded via VM (gas=${data.vm_gas})!` + (data.revealed_refund_secret ? ` Revealed s_B: ${data.revealed_refund_secret}` : '');
    banner.classList.remove('hidden');
    showToast(usedSaved ? '↩ 1-Click XMR Refund succeeded!' : 'Expired QTP swap refunded!');
    refreshCrossChainSwaps();
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  }
}

function oneClickCombineXMRSwap(revealedSA, hashLockHex, xmrRefundPubHex) {
  try {
    const saved = findSavedSwapSecret(hashLockHex, '', xmrRefundPubHex);
    if (!saved || !saved.xmr_private_spend_hex) {
      throw new Error('Local XMR private spend share not found in this browser vault.');
    }
    const sA = String(revealedSA || '').replace(/^0x/i, '').trim();
    const sB = String(saved.xmr_private_spend_hex || '').replace(/^0x/i, '').trim();
    const vB = String(saved.xmr_private_view_hex || document.getElementById('xmr-view-b')?.value || '').trim();
    let vA = String(document.getElementById('xmr-view-a')?.value || '').trim();
    if (!vA) {
      vA = prompt('Enter Party A Private View Share v_A (64 hex chars, or leave blank if combined externally):') || '';
    }
    const w = wasmCall('combineXMRSwapKeys', sA, sB, vA.trim(), vB);
    setSwapUiMode('advanced');
    const box = document.getElementById('privacy-swap-output');
    box.innerHTML =
      `<strong style="color:var(--emerald);">RECOVERED MONERO WALLET (Restore from Keys in Cake Wallet / monero-wallet-cli):</strong><br/>` +
      `<strong>Mainnet Address:</strong> ${escapeHtml(w.mainnet_xmr_address)}<br/>` +
      `<strong style="color:var(--amber);">Private Spend Key (S = s_A+s_B mod L):</strong> ${escapeHtml(w.combined_private_spend_hex)}<br/>` +
      `<strong style="color:var(--cyan);">Private View Key (V = v_A+v_B mod L):</strong> ${escapeHtml(w.combined_private_view_hex)}`;
    box.classList.remove('hidden');
    box.scrollIntoView({ behavior: 'smooth', block: 'center' });
    showToast('Combined Monero spend keys — ready for Cake Wallet!');
  } catch (e) {
    showToast(e.message);
  }
}

async function doPunishQtpSwap(swapID, punishHeight) {
  const banner = document.getElementById('swap-action-banner');
  try {
    const signed = wasmCall('signPunishSwap', state.wallet.seed_hex, swapID, punishHeight);
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/swaps/punish`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    banner.className = 'banner banner-ok';
    banner.textContent = `XMR Punish executed via VM (gas=${data.vm_gas}) — locked QTP seized!`;
    banner.classList.remove('hidden');
    refreshCrossChainSwaps();
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = e.message;
    banner.classList.remove('hidden');
  }
}

function doGenerateXMRShare() {
  try {
    const sh = wasmCall('generateXMRKeyShare');
    recordSwapSecret({
      kind: 'XMR',
      hash_lock_hex: sh.public_spend_hex,
      xmr_private_spend_hex: sh.private_spend_hex,
      xmr_public_spend_hex: sh.public_spend_hex,
      xmr_private_view_hex: sh.private_view_hex,
      created_at: Date.now(),
    });
    const box = document.getElementById('privacy-swap-output');
    box.innerHTML =
      `<strong style="color:var(--amber);">KEEP SECRET — Private Spend Share (s):</strong> ${escapeHtml(sh.private_spend_hex)}<br/>` +
      `<strong style="color:var(--emerald);">SHAREABLE — Public Spend Share (P):</strong> ${escapeHtml(sh.public_spend_hex)}<br/>` +
      `<strong style="color:var(--cyan);">SHAREABLE — Private View Share (v):</strong> ${escapeHtml(sh.private_view_hex)}`;
    box.classList.remove('hidden');
    if (!document.getElementById('xmr-pub-b').value.trim()) {
      document.getElementById('xmr-pub-b').value = sh.public_spend_hex;
      document.getElementById('xmr-view-b').value = sh.private_view_hex;
      document.getElementById('swap-xmr-refund-pub').value = '0x' + sh.public_spend_hex;
    }
    showToast('Generated pure-Go Ed25519 Monero key share!');
  } catch (e) { showToast(e.message); }
}

function doBuildSharedXMRAddr() {
  try {
    const pA = document.getElementById('xmr-pub-a').value.trim();
    const pB = document.getElementById('xmr-pub-b').value.trim();
    const vA = document.getElementById('xmr-view-a').value.trim();
    const vB = document.getElementById('xmr-view-b').value.trim();
    const res = wasmCall('buildSharedXMRAddress', pA, pB, vA, vB);
    const box = document.getElementById('privacy-swap-output');
    box.innerHTML =
      `<strong style="color:var(--emerald);">Shared Monero Mainnet Address (4...):</strong> ${escapeHtml(res.mainnet_xmr_address)}<br/>` +
      `<strong style="color:var(--cyan);">Shared Monero Stagenet Address (5...):</strong> ${escapeHtml(res.stagenet_xmr_address)}<br/>` +
      `<strong>Combined View Key (watch deposits in Cake Wallet):</strong> ${escapeHtml(res.combined_private_view_hex)}`;
    box.classList.remove('hidden');
    document.getElementById('swap-evm-htlc-addr').value = res.mainnet_xmr_address;
    showToast('Built shared 95-char Monero deposit address!');
  } catch (e) { showToast(e.message); }
}

function doCombineXMRKeys() {
  try {
    const sA = prompt('Enter Party A Private Spend Share s_A (64 hex chars):') || '';
    const sB = prompt('Enter Party B Private Spend Share s_B (64 hex chars):') || '';
    if (!sA.trim() || !sB.trim()) return;
    const vA = document.getElementById('xmr-view-a').value.trim();
    const vB = document.getElementById('xmr-view-b').value.trim();
    const w = wasmCall('combineXMRSwapKeys', sA.trim(), sB.trim(), vA, vB);
    const box = document.getElementById('privacy-swap-output');
    box.innerHTML =
      `<strong style="color:var(--emerald);">RECOVERED MONERO WALLET (Restore from Keys in Cake Wallet / monero-wallet-cli):</strong><br/>` +
      `<strong>Mainnet Address:</strong> ${escapeHtml(w.mainnet_xmr_address)}<br/>` +
      `<strong style="color:var(--amber);">Private Spend Key (S = s_A+s_B mod L):</strong> ${escapeHtml(w.combined_private_spend_hex)}<br/>` +
      `<strong style="color:var(--cyan);">Private View Key (V = v_A+v_B mod L):</strong> ${escapeHtml(w.combined_private_view_hex)}`;
    box.classList.remove('hidden');
    showToast('Combined Monero spend keys — ready for Cake Wallet!');
  } catch (e) { showToast(e.message); }
}

function doBuildZECHTLC() {
  try {
    const hl = document.getElementById('swap-hashlock').value.trim();
    const rcpt = prompt('Zcash Recipient compressed secp256k1 pubkey (33 bytes / 66 hex starting 02 or 03):') || '';
    const ref = prompt('Zcash Refund compressed secp256k1 pubkey (33 bytes / 66 hex starting 02 or 03):') || '';
    const lt = parseInt(prompt('Zcash CLTV LockTime (block height or unix timestamp):', '2800000') || '0', 10);
    if (!rcpt || !ref || !(lt > 0)) return;
    const z = wasmCall('buildZECHTLCScript', hl, rcpt.trim(), ref.trim(), lt);
    const box = document.getElementById('privacy-swap-output');
    box.innerHTML =
      `<strong style="color:var(--emerald);">Zcash Mainnet P2SH Address (t3...):</strong> ${escapeHtml(z.mainnet_p2sh_address)}<br/>` +
      `<strong style="color:var(--cyan);">Zcash Testnet P2SH Address (t2...):</strong> ${escapeHtml(z.testnet_p2sh_address)}<br/>` +
      `<strong>Redeem Script Hex (OP_SHA256 + CLTV):</strong> ${escapeHtml(z.redeem_script_hex)}`;
    box.classList.remove('hidden');
    document.getElementById('swap-evm-htlc-addr').value = z.mainnet_p2sh_address;
    showToast('Generated Zcash t3.../t2... P2SH HTLC!');
  } catch (e) { showToast(e.message); }
}

// ---------- Zero-Dependency MetaMask (window.ethereum) ABI Calls ----------
function evmShowStatus(msg, isErr) {
  const el = document.getElementById('evm-status-banner');
  el.className = 'banner ' + (isErr ? 'banner-err' : 'banner-ok');
  el.textContent = msg;
  el.classList.remove('hidden');
}

function abiAddr(addr) {
  const clean = String(addr || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error(`Invalid EVM address: ${addr}`);
  return clean.padStart(64, '0');
}

function abiBytes32(hexStr) {
  const clean = String(hexStr || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error(`Expected 32-byte (64-hex) value: ${hexStr}`);
  return clean;
}

function abiUint(bigIntVal) {
  const v = BigInt(bigIntVal);
  if (v < 0n) throw new Error('Negative uint256 not allowed');
  return v.toString(16).padStart(64, '0');
}

function parseTokenUnits(decStr, decimals) {
  const s = String(decStr || '').trim();
  const re = new RegExp(`^\\d+(\\.\\d{1,${decimals}})?$`);
  if (!re.test(s)) throw new Error(`Enter valid amount (up to ${decimals} decimals)`);
  const [whole, frac = ''] = s.split('.');
  const scale = 10n ** BigInt(decimals);
  return BigInt(whole) * scale + BigInt(frac.padEnd(decimals, '0'));
}

function formatTokenUnits(bigIntVal, decimals) {
  const scale = 10n ** BigInt(decimals);
  const whole = bigIntVal / scale;
  const frac = (bigIntVal % scale).toString().padStart(decimals, '0').replace(/0+$/, '') || '0';
  return `${whole}.${frac.slice(0, 6)}`;
}

async function connectMetaMask() {
  try {
    if (!window.ethereum) throw new Error('No EVM wallet detected (install MetaMask, Rabby, or Coinbase Wallet)');
    const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    const chainId = await window.ethereum.request({ method: 'eth_chainId' });
    state.evmAccount = accounts[0];
    const pill = document.getElementById('evm-wallet-pill');
    pill.className = 'pill pill-emerald';
    pill.textContent = `${state.evmAccount.slice(0, 6)}…${state.evmAccount.slice(-4)} (Chain ${parseInt(chainId, 16)})`;
    if (!document.getElementById('evm-recipient').value.trim()) {
      document.getElementById('evm-recipient').value = state.evmAccount;
    }
    evmShowStatus(`Connected EVM wallet ${state.evmAccount} on chain ID ${parseInt(chainId, 16)}.`, false);
  } catch (e) {
    evmShowStatus(e.message, true);
  }
}

async function requireEvmWallet() {
  if (!state.evmAccount) await connectMetaMask();
  if (!state.evmAccount) throw new Error('Connect MetaMask first');
  return state.evmAccount;
}

async function evmApproveToken() {
  try {
    if (isNativeAsset()) throw new Error('Native ETH needs no ERC-20 approve — click Step 2 directly!');
    const from = await requireEvmWallet();
    const tokenAddr = document.getElementById('swap-evm-token-addr').value.trim();
    const targetContract = document.getElementById('swap-evm-htlc-addr').value.trim();
    const units = parseTokenUnits(document.getElementById('swap-evm-amt').value, currentTokenDecimals());
    const data = EVM_SEL.approve + abiAddr(targetContract) + abiUint(units);
    const txHash = await window.ethereum.request({
      method: 'eth_sendTransaction',
      params: [{ from, to: tokenAddr, data }],
    });
    evmShowStatus(`ERC-20 approve() broadcast! TxHash: ${txHash} — once confirmed, click Step 2 to lock.`, false);
  } catch (e) {
    evmShowStatus(e.message, true);
  }
}

async function evmLockHTLC() {
  try {
    const from = await requireEvmWallet();
    const mode = document.getElementById('swap-evm-mode').value;
    const native = isNativeAsset();
    const tokenAddr = document.getElementById('swap-evm-token-addr').value.trim();
    const contractAddr = document.getElementById('swap-evm-htlc-addr').value.trim();
    const rcpt = document.getElementById('evm-recipient').value.trim();
    const hashLock = document.getElementById('swap-hashlock').value.trim();
    const units = parseTokenUnits(document.getElementById('swap-evm-amt').value, currentTokenDecimals());
    const mins = Math.max(30, parseInt(document.getElementById('evm-refund-mins').value, 10) || 120);
    const refundTime = BigInt(Math.floor(Date.now() / 1000) + mins * 60);
    const qtpId = state.lastQtpSwapId || '0'.repeat(64);

    let data, txParams;
    if (mode === 'EPHEMERAL_CREATE2') {
      if (native) {
        data = EVM_SEL.deployETHEscrow + abiAddr(rcpt) + abiBytes32(hashLock) + abiUint(refundTime) + abiBytes32(qtpId);
        txParams = { from, to: contractAddr, value: '0x' + units.toString(16), data };
      } else {
        data = EVM_SEL.deployERC20Escrow + abiAddr(rcpt) + abiAddr(tokenAddr) + abiUint(units) + abiBytes32(hashLock) + abiUint(refundTime) + abiBytes32(qtpId);
        txParams = { from, to: contractAddr, data };
      }
    } else {
      if (native) {
        data = EVM_SEL.lockETH + abiAddr(rcpt) + abiBytes32(hashLock) + abiUint(refundTime) + abiBytes32(qtpId);
        txParams = { from, to: contractAddr, value: '0x' + units.toString(16), data };
      } else {
        data = EVM_SEL.lock + abiAddr(rcpt) + abiAddr(tokenAddr) + abiUint(units) + abiBytes32(hashLock) + abiUint(refundTime) + abiBytes32(qtpId);
        txParams = { from, to: contractAddr, data };
      }
    }
    const txHash = await window.ethereum.request({ method: 'eth_sendTransaction', params: [txParams] });
    evmShowStatus(
      `${mode === 'EPHEMERAL_CREATE2' ? 'Unique CREATE2 Ephemeral Escrow deployed & funded!' : 'QuantaPayHTLC locked!'} TxHash: ${txHash} — click "Lookup Escrow / Swap by HashLock" after confirmation.`,
      false
    );
  } catch (e) {
    evmShowStatus(e.message, true);
  }
}

function readExpectedEvmTerms(dec) {
  const ZERO_ADDR = '0x0000000000000000000000000000000000000000';
  const rcptRaw = (document.getElementById('evm-recipient').value || '').trim();
  const expectedRcpt = /^0x[0-9a-fA-F]{40}$/.test(rcptRaw) ? rcptRaw.toLowerCase() : '';
  const tokRaw = (document.getElementById('swap-evm-token-addr').value || '').trim();
  const expectedToken = isNativeAsset()
    ? ZERO_ADDR
    : (/^0x[0-9a-fA-F]{40}$/.test(tokRaw) ? tokRaw.toLowerCase() : '');
  const amtRaw = (document.getElementById('swap-evm-amt').value || '').trim();
  let expectedUnits = null;
  if (amtRaw) {
    try {
      const u = parseTokenUnits(amtRaw, dec);
      if (u > 0n) expectedUnits = u;
    } catch (_) {}
  }
  return { expectedRcpt, expectedToken, expectedUnits };
}

function checkDecodedEvmTermsMismatch(word, dec, expected) {
  const decodedRcpt = ('0x' + word(1).slice(24, 64)).toLowerCase();
  const decodedToken = ('0x' + word(2).slice(24, 64)).toLowerCase();
  const decodedAmount = BigInt('0x' + word(3));
  const mismatches = [];
  if (expected.expectedRcpt && decodedRcpt !== expected.expectedRcpt) {
    mismatches.push(`recipient=${decodedRcpt} != expected ${expected.expectedRcpt}`);
  }
  if (expected.expectedToken && decodedToken !== expected.expectedToken) {
    mismatches.push(`token=${decodedToken} != expected ${expected.expectedToken}`);
  }
  if (expected.expectedUnits !== null && decodedAmount !== expected.expectedUnits) {
    mismatches.push(`amount=${formatTokenUnits(decodedAmount, dec)} != expected ${formatTokenUnits(expected.expectedUnits, dec)}`);
  }
  return mismatches;
}

async function resolveEvmIdWithTermsFallback(contractAddr, termsSelector, fallbackSelector, hashLock, expected) {
  if (expected.expectedRcpt && expected.expectedToken && expected.expectedUnits !== null) {
    try {
      const termsCall =
        termsSelector +
        abiBytes32(hashLock) +
        abiAddr(expected.expectedRcpt) +
        abiAddr(expected.expectedToken) +
        abiUint(expected.expectedUnits);
      const res = await window.ethereum.request({
        method: 'eth_call',
        params: [{ to: contractAddr, data: termsCall }, 'latest'],
      });
      if (res && !/^0x0+$/.test(res)) return res;
    } catch (_) {
      // Older deployed contracts without lookup*ByTerms gracefully fall back below.
    }
  }
  return window.ethereum.request({
    method: 'eth_call',
    params: [{ to: contractAddr, data: fallbackSelector + abiBytes32(hashLock) }, 'latest'],
  });
}

async function evmLookupByHashLock() {
  try {
    await requireEvmWallet();
    const mode = document.getElementById('swap-evm-mode').value;
    const contractAddr = document.getElementById('swap-evm-htlc-addr').value.trim();
    const hashLock = document.getElementById('swap-hashlock').value.trim();
    const dec = currentTokenDecimals();
    const expected = readExpectedEvmTerms(dec);

    if (mode === 'EPHEMERAL_CREATE2') {
      const rawEsc = await resolveEvmIdWithTermsFallback(
        contractAddr, EVM_SEL.lookupEscrowByTerms, EVM_SEL.escrowByHashLock, hashLock, expected
      );
      if (!rawEsc || /^0x0+$/.test(rawEsc)) {
        throw new Error('No Ephemeral CREATE2 escrow found yet for this HashLock on the active MetaMask network');
      }
      const escrowAddr = '0x' + rawEsc.replace(/^0x/, '').slice(24, 64);
      document.getElementById('evm-swap-id').value = escrowAddr;
      const raw = await window.ethereum.request({
        method: 'eth_call',
        params: [{ to: escrowAddr, data: EVM_SEL.escrowDetails }, 'latest'],
      });
      const hex = raw.replace(/^0x/, '');
      const word = i => hex.slice(i * 64, (i + 1) * 64);
      const amount = BigInt('0x' + word(3));
      const refundUnix = Number(BigInt('0x' + word(5)));
      const preimage = '0x' + word(7);
      const stCode = Number(BigInt('0x' + word(8)));
      const stName = ['Empty', 'Open', 'Claimed', 'Refunded'][stCode] || String(stCode);
      const mismatches = checkDecodedEvmTermsMismatch(word, dec, expected);
      if (stCode === 2 && !/^0x0+$/.test(preimage)) document.getElementById('evm-preimage').value = preimage;
      const warnSuffix = mismatches.length
        ? ` | WARNING: ${mismatches.join('; ')} (possible decoy escrow — verify CREATE2 address before revealing preimage!)`
        : '';
      evmShowStatus(
        `One-Time CREATE2 Escrow Found! Addr=${escrowAddr} | Status=${stName} | Locked=${formatTokenUnits(amount, dec)} | Refund=${new Date(refundUnix*1000).toISOString()}` +
        (stCode === 2 ? ` | Revealed Preimage=${preimage}` : '') + warnSuffix,
        mismatches.length > 0
      );
      return;
    }

    const swapIdHex = await resolveEvmIdWithTermsFallback(
      contractAddr, EVM_SEL.lookupSwapByTerms, EVM_SEL.swapByHashLock, hashLock, expected
    );
    if (!swapIdHex || /^0x0+$/.test(swapIdHex)) {
      throw new Error('No EVM HTLC found yet for this HashLock on the active MetaMask network');
    }
    document.getElementById('evm-swap-id').value = swapIdHex;
    const raw = await window.ethereum.request({
      method: 'eth_call',
      params: [{ to: contractAddr, data: EVM_SEL.swaps + abiBytes32(swapIdHex) }, 'latest'],
    });
    const hex = raw.replace(/^0x/, '');
    const word = i => hex.slice(i * 64, (i + 1) * 64);
    const amount = BigInt('0x' + word(3));
    const refundUnix = Number(BigInt('0x' + word(5)));
    const preimage = '0x' + word(7);
    const stCode = Number(BigInt('0x' + word(8)));
    const stName = ['Empty', 'Open', 'Claimed', 'Refunded'][stCode] || String(stCode);
    const mismatches = checkDecodedEvmTermsMismatch(word, dec, expected);
    if (stCode === 2 && !/^0x0+$/.test(preimage)) {
      document.getElementById('evm-preimage').value = preimage;
    }
    const warnSuffix = mismatches.length
      ? ` | WARNING: ${mismatches.join('; ')} (possible decoy swap — verify parameters before revealing preimage!)`
      : '';
    evmShowStatus(
      `EVM Swap Found! ID=${swapIdHex.slice(0, 18)}… | Status=${stName} | Locked=${formatTokenUnits(amount, dec)} | Refund=${new Date(refundUnix*1000).toISOString()}` +
      (stCode === 2 ? ` | Revealed Preimage=${preimage}` : '') + warnSuffix,
      mismatches.length > 0
    );
  } catch (e) {
    evmShowStatus(e.message, true);
  }
}

async function evmClaimHTLC() {
  try {
    const from = await requireEvmWallet();
    const mode = document.getElementById('swap-evm-mode').value;
    const contractAddr = document.getElementById('swap-evm-htlc-addr').value.trim();
    const targetIdOrEscrow = document.getElementById('evm-swap-id').value.trim();
    const preimage = document.getElementById('evm-preimage').value.trim();

    let to, data;
    if (mode === 'EPHEMERAL_CREATE2') {
      abiAddr(targetIdOrEscrow); // validates 20-byte ephemeral escrow address
      to = targetIdOrEscrow;
      data = EVM_SEL.escrowClaim + abiBytes32(preimage);
    } else {
      to = contractAddr;
      data = EVM_SEL.claim + abiBytes32(targetIdOrEscrow) + abiBytes32(preimage);
    }
    const txHash = await window.ethereum.request({
      method: 'eth_sendTransaction',
      params: [{ from, to, data }],
    });
    evmShowStatus(`claim() broadcast directly to ${to}! Funds released & Preimage revealed on-chain. TxHash: ${txHash}`, false);
  } catch (e) {
    evmShowStatus(e.message, true);
  }
}

async function evmRefundHTLC() {
  try {
    const from = await requireEvmWallet();
    const mode = document.getElementById('swap-evm-mode').value;
    const contractAddr = document.getElementById('swap-evm-htlc-addr').value.trim();
    const targetIdOrEscrow = document.getElementById('evm-swap-id').value.trim();

    let to, data;
    if (mode === 'EPHEMERAL_CREATE2') {
      abiAddr(targetIdOrEscrow);
      to = targetIdOrEscrow;
      data = EVM_SEL.escrowRefund;
    } else {
      to = contractAddr;
      data = EVM_SEL.refund + abiBytes32(targetIdOrEscrow);
    }
    const txHash = await window.ethereum.request({
      method: 'eth_sendTransaction',
      params: [{ from, to, data }],
    });
    evmShowStatus(`refund() broadcast to ${to}! Expired funds returned to sender. TxHash: ${txHash}`, false);
  } catch (e) {
    evmShowStatus(e.message, true);
  }
}

// ---------- Encrypted Incremental Scan Cache (Zero-Plaintext on Disk, Never Used in RAM-Only Mode) ----------
async function deriveScanCacheCryptoKey(seedHex) {
  if (!window.crypto || !window.crypto.subtle) return null;
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`quantapay:scancache:v1:${seedHex}`));
  return crypto.subtle.importKey('raw', hash, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

function scanCacheStorageKey() {
  if (!state.wallet) return '';
  return SCANCACHE_PREFIX + state.wallet.spend_pk_hash.slice(0, 16);
}

async function loadEncryptedScanCache() {
  try {
    if (state.ephemeral || !state.wallet) return;
    const raw = localStorage.getItem(scanCacheStorageKey());
    if (!raw) return;
    const obj = JSON.parse(raw);
    if (!obj || obj.v !== 1 || obj.rpc !== state.rpcUrl) return;
    const key = await deriveScanCacheCryptoKey(state.wallet.seed_hex);
    if (!key) return;
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64Decode(obj.iv) },
      key,
      b64Decode(obj.ct)
    );
    let plainBytes = new Uint8Array(plainBuf);
    if (obj.gz && typeof DecompressionStream !== 'undefined') {
      const ds = new DecompressionStream('gzip');
      const outStream = new Blob([plainBytes]).stream().pipeThrough(ds);
      plainBytes = new Uint8Array(await new Response(outStream).arrayBuffer());
    }
    const data = JSON.parse(new TextDecoder().decode(plainBytes));
    if (typeof data.scannedUntil === 'number' && data.scannedUntil > 0 && data.ownedNotesByLeaf) {
      state.scannedUntil = data.scannedUntil;
      state.lastHeight = data.lastHeight || 0;
      state.ownedNotesByLeaf = data.ownedNotesByLeaf || {};
    }
  } catch (_) {}
}

async function saveEncryptedScanCache() {
  try {
    if (state.ephemeral || !state.wallet) return;
    const key = await deriveScanCacheCryptoKey(state.wallet.seed_hex);
    if (!key) return;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    let plainBytes = new TextEncoder().encode(JSON.stringify({
      scannedUntil: state.scannedUntil,
      lastHeight: state.lastHeight,
      ownedNotesByLeaf: state.ownedNotesByLeaf,
    }));
    let compressed = false;
    if (typeof CompressionStream !== 'undefined' && plainBytes.length > 65536) {
      const cs = new CompressionStream('gzip');
      const gzStream = new Blob([plainBytes]).stream().pipeThrough(cs);
      plainBytes = new Uint8Array(await new Response(gzStream).arrayBuffer());
      compressed = true;
    }
    // Stay comfortably within browser 5 MB localStorage quota (~3.3 MB raw -> ~4.4 MB base64).
    if (plainBytes.length > 3_200_000) return;
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
    localStorage.setItem(scanCacheStorageKey(), JSON.stringify({
      v: 1,
      gz: compressed,
      rpc: state.rpcUrl,
      iv: b64Encode(iv),
      ct: b64Encode(new Uint8Array(ct)),
    }));
  } catch (_) {}
}

function clearCurrentScanCache() {
  try {
    const k = scanCacheStorageKey();
    if (k) localStorage.removeItem(k);
  } catch (_) {}
}

// ---------- Encrypted Swap Secrets Vault & Quick Swap RFQ Helpers ----------
function normalizeSwapKey(hexStr) {
  return String(hexStr || '').trim().replace(/^0x/i, '').toLowerCase();
}

async function deriveSwapSecretsCryptoKey(seedHex) {
  if (!window.crypto || !window.crypto.subtle) return null;
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`quantapay:swapsecrets:v1:${seedHex}`));
  return crypto.subtle.importKey('raw', hash, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

function swapSecretsStorageKey() {
  if (!state.wallet) return '';
  return SWAP_SECRETS_PREFIX + state.wallet.spend_pk_hash.slice(0, 16);
}

function updateSwapSecretsPill() {
  const pill = document.getElementById('swap-secrets-pill');
  if (!pill) return;
  const cnt = Object.keys(state.swapSecrets || {}).length;
  if (state.ephemeral) {
    pill.className = 'pill pill-amber';
    pill.textContent = `⚡ RAM-Only Secrets: ${cnt}`;
  } else {
    pill.className = 'pill pill-cyan';
    pill.textContent = `🔒 Swap Secrets: ${cnt} encrypted`;
  }
}

async function loadEncryptedSwapSecrets() {
  try {
    if (state.ephemeral || !state.wallet) {
      updateSwapSecretsPill();
      return;
    }
    const raw = localStorage.getItem(swapSecretsStorageKey());
    if (!raw) {
      updateSwapSecretsPill();
      return;
    }
    const obj = JSON.parse(raw);
    if (!obj || obj.v !== 1) {
      updateSwapSecretsPill();
      return;
    }
    const key = await deriveSwapSecretsCryptoKey(state.wallet.seed_hex);
    if (!key) return;
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64Decode(obj.iv) },
      key,
      b64Decode(obj.ct)
    );
    const parsed = JSON.parse(new TextDecoder().decode(plainBuf));
    if (parsed && typeof parsed.entries === 'object') {
      state.swapSecrets = parsed.entries || {};
    }
  } catch (_) {}
  updateSwapSecretsPill();
}

async function saveEncryptedSwapSecrets() {
  try {
    if (state.ephemeral || !state.wallet) return;
    const keys = Object.keys(state.swapSecrets || {});
    if (keys.length > 100) {
      keys.sort((a, b) => (state.swapSecrets[a]?.created_at || 0) - (state.swapSecrets[b]?.created_at || 0));
      for (const k of keys.slice(0, keys.length - 100)) delete state.swapSecrets[k];
    }
    const key = await deriveSwapSecretsCryptoKey(state.wallet.seed_hex);
    if (!key) return;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plainBytes = new TextEncoder().encode(JSON.stringify({ entries: state.swapSecrets }));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
    localStorage.setItem(swapSecretsStorageKey(), JSON.stringify({
      v: 1,
      iv: b64Encode(iv),
      ct: b64Encode(new Uint8Array(ct)),
    }));
  } catch (_) {}
}

function recordSwapSecret(entry) {
  if (!entry) return;
  const k = normalizeSwapKey(entry.hash_lock_hex || entry.xmr_public_spend_hex || entry.swap_id);
  if (!k) return;
  state.swapSecrets[k] = Object.assign({}, state.swapSecrets[k] || {}, entry, { hash_lock_hex: k });
  updateSwapSecretsPill();
  saveEncryptedSwapSecrets();
}

function findSavedSwapSecret(hashLockHex, swapID, xmrRefundPubHex) {
  const secrets = state.swapSecrets || {};
  const hk = normalizeSwapKey(hashLockHex);
  if (hk && secrets[hk]) return secrets[hk];
  const rk = normalizeSwapKey(xmrRefundPubHex);
  if (rk && secrets[rk]) return secrets[rk];
  const sid = normalizeSwapKey(swapID);
  if (sid) {
    for (const k of Object.keys(secrets)) {
      if (normalizeSwapKey(secrets[k]?.swap_id) === sid) return secrets[k];
    }
  }
  return null;
}

function setSwapUiMode(mode) {
  state.swapUiMode = mode === 'advanced' ? 'advanced' : 'quick';
  const isAdv = state.swapUiMode === 'advanced';
  document.getElementById('swap-quick-card')?.classList.toggle('hidden', isAdv);
  document.getElementById('swap-advanced-wrap')?.classList.toggle('hidden', !isAdv);
  document.getElementById('btn-swap-mode-quick')?.classList.toggle('active', !isAdv);
  document.getElementById('btn-swap-mode-adv')?.classList.toggle('active', isAdv);
  if (!isAdv) updateQuickSwapQuote();
}

function refreshSwapTabAll() {
  return Promise.all([refreshSwapOrderbook(), refreshCrossChainSwaps()]);
}

function startSwapAutoRefresh() {
  stopSwapAutoRefresh();
  state.swapAutoRefreshTimer = setInterval(() => {
    const tab = document.getElementById('tab-swap');
    if (state.wallet && tab && !tab.classList.contains('hidden') && document.visibilityState === 'visible') {
      refreshSwapTabAll();
    }
  }, 8000);
}

function stopSwapAutoRefresh() {
  if (state.swapAutoRefreshTimer) {
    clearInterval(state.swapAutoRefreshTimer);
    state.swapAutoRefreshTimer = null;
  }
}

function flipQuickSwapDirection() {
  state.quickSwapSide = state.quickSwapSide === 'BUY_QTP' ? 'SELL_QTP' : 'BUY_QTP';
  updateQuickSwapQuote();
}

function setQuickSwapPct(pct) {
  const avail = (state.balanceAtomic || 0) / ATOMIC_PER_QTP;
  const feeMargin = (state.minTxFee || 10000) / ATOMIC_PER_QTP;
  const usable = Math.max(0, avail - (pct >= 1 ? feeMargin : 0));
  const val = Math.max(0.01, usable * pct);
  const el = document.getElementById('qs-amount-qtp');
  if (el) el.value = val.toFixed(4).replace(/\.?0+$/, '');
  updateQuickSwapQuote();
}

function swapSettlementRailLabel(asset, chain) {
  if (asset === 'XMR') return 'Monero Ed25519 Split-Key (Zero Linkability)';
  if (asset === 'BTC') return 'Bitcoin Native BIP-199 P2WSH';
  if (asset === 'ZEC') return 'Zcash OP_SHA256 P2SH + Shield';
  return `${chain || 'EVM'} Ephemeral CREATE2 Escrow`;
}

function findBestSwapOffer(userSide, asset, qtpAmt) {
  const neededMakerSide = userSide === 'SELL_QTP' ? 'BUY_QTP' : 'SELL_QTP';
  const qtpAtomic = Math.round((qtpAmt || 0) * ATOMIC_PER_QTP);
  const matchingAssetOffers = (state.swapOffersCache || []).filter(o =>
    o.status === 'OPEN' && o.counter_asset === asset && o.side === neededMakerSide
  );
  const valid = matchingAssetOffers.filter(o =>
    qtpAtomic > 0 &&
    qtpAtomic >= (Number(o.min_qtp_atomic) || 0) &&
    (Number(o.max_qtp_atomic) === 0 || qtpAtomic <= Number(o.max_qtp_atomic)) &&
    qtpAtomic <= (Number(o.available_qtp_atomic) || 0)
  );
  valid.sort((a, b) => {
    const pa = parseFloat(a.price_per_qtp) || 0;
    const pb = parseFloat(b.price_per_qtp) || 0;
    return userSide === 'BUY_QTP' ? (pa - pb) : (pb - pa);
  });
  return { best: valid[0] || null, matchingAssetOffers };
}

function selectQuickSwapAsset(asset) {
  const el = document.getElementById('qs-asset');
  if (el) el.value = asset;
  updateQuickSwapQuote();
}

function setQuickSwapAmount(qtp) {
  const el = document.getElementById('qs-amount-qtp');
  if (el) el.value = String(qtp);
  updateQuickSwapQuote();
}

function initExternalAddressesUI() {
  const map = state.externalAddrs || { evm: '', btc: '', xmr: '', zec: '' };
  const evmEl = document.getElementById('ext-addr-evm');
  const btcEl = document.getElementById('ext-addr-btc');
  const xmrEl = document.getElementById('ext-addr-xmr');
  const zecEl = document.getElementById('ext-addr-zec');
  if (evmEl) evmEl.value = map.evm || '';
  if (btcEl) btcEl.value = map.btc || '';
  if (xmrEl) xmrEl.value = map.xmr || '';
  if (zecEl) zecEl.value = map.zec || '';

  const count = ['evm', 'btc', 'xmr', 'zec'].filter(k => Boolean((map[k] || '').trim())).length;
  const pill = document.getElementById('ext-addr-summary');
  if (pill) {
    pill.className = count > 0 ? 'pill pill-emerald' : 'pill';
    pill.textContent = `${count} saved locally`;
  }
  const evmRcptEl = document.getElementById('evm-recipient');
  if (evmRcptEl && !evmRcptEl.value.trim() && map.evm) {
    evmRcptEl.value = map.evm;
  }
}

function getExternalReceivingAddr(asset) {
  const a = String(asset || '').trim().toUpperCase();
  const map = state.externalAddrs || {};
  if (a === 'BTC') return (map.btc || '').trim();
  if (a === 'XMR') return (map.xmr || '').trim();
  if (a === 'ZEC') return (map.zec || '').trim();
  if (['ETH', 'USDC', 'EURC', 'USDT', 'LUSD', 'DAI'].includes(a)) return (map.evm || '').trim();
  return '';
}

function saveExternalAddresses() {
  state.externalAddrs = {
    evm: (document.getElementById('ext-addr-evm')?.value || '').trim(),
    btc: (document.getElementById('ext-addr-btc')?.value || '').trim(),
    xmr: (document.getElementById('ext-addr-xmr')?.value || '').trim(),
    zec: (document.getElementById('ext-addr-zec')?.value || '').trim(),
  };
  try { localStorage.setItem(EXT_ADDRS_STORAGE_KEY, JSON.stringify(state.externalAddrs)); } catch (_) {}
  initExternalAddressesUI();
  const postAsset = (document.getElementById('ob-post-asset')?.value || '').trim();
  const postAddrEl = document.getElementById('ob-post-counter-addr');
  if (postAddrEl && !postAddrEl.value.trim()) {
    const fill = getExternalReceivingAddr(postAsset);
    if (fill) postAddrEl.value = fill;
  }
  showToast('External receiving addresses saved locally!');
}

function clearExternalAddresses() {
  state.externalAddrs = { evm: '', btc: '', xmr: '', zec: '' };
  try { localStorage.removeItem(EXT_ADDRS_STORAGE_KEY); } catch (_) {}
  initExternalAddressesUI();
  showToast('Cleared saved external receiving addresses.');
}

async function fillExternalEvmFromMetaMask() {
  try {
    if (!window.ethereum) throw new Error('MetaMask / Rabby provider not found in this browser');
    const accts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    if (!accts || !accts[0]) throw new Error('No EVM account selected');
    const evmEl = document.getElementById('ext-addr-evm');
    if (evmEl) evmEl.value = accts[0];
    saveExternalAddresses();
  } catch (e) {
    showToast('MetaMask error: ' + e.message);
  }
}

function openMakerPostForCurrentPair() {
  const asset = (document.getElementById('qs-asset')?.value || 'USDC').trim();
  const neededMakerSide = state.quickSwapSide === 'SELL_QTP' ? 'BUY_QTP' : 'SELL_QTP';
  setSwapUiMode('advanced');
  const sideEl = document.getElementById('ob-post-side');
  const assetEl = document.getElementById('ob-post-asset');
  const addrEl = document.getElementById('ob-post-counter-addr');
  if (sideEl) sideEl.value = neededMakerSide;
  if (assetEl) assetEl.value = asset;
  if (addrEl && !addrEl.value.trim()) {
    const ext = getExternalReceivingAddr(asset);
    if (ext) addrEl.value = ext;
  }
  sideEl?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  showToast(`Ready to post a ${neededMakerSide} quote for ${asset}!`);
}

function copyMakerBotCommand(asset, side) {
  const samplePrices = { USDC: '1.00', EURC: '0.92', USDT: '1.00', LUSD: '1.00', DAI: '1.00', XMR: '0.0025', ETH: '0.0003', BTC: '0.00001', ZEC: '0.02' };
  const p = samplePrices[asset] || '1.00';
  const cmd = `pqpay swap maker --file=maker.json --side=${side || 'BOTH'} --asset=${asset} --price=${p} --spread-bps=50 --min=10 --max=500 --available=2000 --rpc=https://explorer.quantapay.org`;
  copyText(cmd, '24/7 Auto-Maker CLI command copied!');
}

function updateQuickSwapQuote() {
  const assetEl = document.getElementById('qs-asset');
  const amtEl = document.getElementById('qs-amount-qtp');
  const payLabelEl = document.getElementById('qs-pay-label');
  const recvLabelEl = document.getElementById('qs-receive-label');
  const estEl = document.getElementById('qs-receive-est');
  const quoteBox = document.getElementById('qs-quote-box');
  const btn = document.getElementById('btn-quick-swap');
  const pctWrap = document.getElementById('qs-quick-pcts');
  const balHint = document.getElementById('qs-bal-hint');
  const liqSummaryEl = document.getElementById('qs-liquidity-summary');
  if (!assetEl || !amtEl || !quoteBox || !btn) return;

  const asset = assetEl.value;
  const qtpAmt = parseFloat(amtEl.value) || 0;
  const isSell = state.quickSwapSide === 'SELL_QTP';
  const neededMakerSide = isSell ? 'BUY_QTP' : 'SELL_QTP';

  if (liqSummaryEl) {
    const allOpen = (state.swapOffersCache || []).filter(o => o.status === 'OPEN');
    const pairOffers = allOpen.filter(o => o.counter_asset === asset && o.side === neededMakerSide);
    const pairAvailAtomic = pairOffers.reduce((acc, o) => acc + (Number(o.available_qtp_atomic) || 0), 0);
    liqSummaryEl.textContent = pairOffers.length > 0
      ? `Live ${asset} depth (${neededMakerSide}): ${pairOffers.length} maker(s) · ${formatQTP(pairAvailAtomic)} available · Total open network offers: ${allOpen.length}`
      : `Live ${asset} depth (${neededMakerSide}): 0 matching makers (${allOpen.length} total open offers across network)`;
  }

  if (payLabelEl) {
    payLabelEl.textContent = isSell
      ? `Sell QTP (Send QTP → Receive ${asset})`
      : `Buy QTP (Pay ${asset} → Receive QTP)`;
  }
  if (recvLabelEl) {
    recvLabelEl.textContent = isSell
      ? `Estimated ${asset} You Receive`
      : `Estimated ${asset} You Pay`;
  }
  if (pctWrap) pctWrap.classList.toggle('hidden', !isSell);
  if (balHint) balHint.textContent = `Bal: ${formatQTP(state.balanceAtomic || 0)}`;

  const { best, matchingAssetOffers } = findBestSwapOffer(state.quickSwapSide, asset, qtpAmt);
  if (!best) {
    if (estEl) estEl.textContent = `— ${asset}`;
    btn.disabled = true;
    const safeAsset = escapeHtml(asset);
    if (matchingAssetOffers.length > 0) {
      const sample = matchingAssetOffers[0];
      quoteBox.innerHTML = `<div style="color:var(--amber);"><strong>${matchingAssetOffers.length}</strong> ${safeAsset} Maker(s) online, but ${qtpAmt || 0} QTP is outside their fill range (${escapeHtml(sample.min_qtp)} – ${escapeHtml(sample.max_qtp)}, avail ${escapeHtml(sample.available_qtp)}). Adjust amount or inspect the Orderbook.</div>`;
    } else {
      quoteBox.innerHTML = `
        <div class="muted" style="margin-bottom:8px;">No live Makers currently quoting <strong>${neededMakerSide}</strong> for <strong>${safeAsset}</strong>. Switch asset, flip direction, or become a Maker to earn spread:</div>
        <div class="inline-row" style="gap:8px; flex-wrap:wrap;">
          <button type="button" class="btn btn-primary btn-sm" data-click="openMakerPostForCurrentPair()">Become First ${safeAsset} Maker (Earn Spread)</button>
          <button type="button" class="btn btn-secondary btn-sm" data-click="copyMakerBotCommand('${safeAsset}', 'BOTH')">Copy 24/7 Maker Bot CLI</button>
        </div>`;
    }
    btn.textContent = `No Live ${asset} Quote Available`;
    return;
  }

  const price = parseFloat(best.price_per_qtp) || 0;
  const counterTotal = (qtpAmt * price);
  const decimals = (asset === 'BTC' || asset === 'XMR' || asset === 'ETH' || asset === 'ZEC') ? 6 : 2;
  const counterFormatted = counterTotal.toFixed(decimals).replace(/\.?0+$/, '') || '0';
  if (estEl) estEl.textContent = `${counterFormatted} ${asset}`;

  const makerName = best.maker_label || (best.maker_pk_hash ? best.maker_pk_hash.slice(0, 12) + '…' : 'Maker');
  const rail = swapSettlementRailLabel(best.counter_asset, best.counter_chain);
  quoteBox.innerHTML = `
    <div class="qs-quote-row"><span class="muted">Best Rate</span><span class="mono">1 QTP = ${escapeHtml(best.price_per_qtp)} ${escapeHtml(asset)}</span></div>
    <div class="qs-quote-row"><span class="muted">Selected P2P Maker</span><span><strong>${escapeHtml(makerName)}</strong> <span class="muted mono">(${escapeHtml(best.min_qtp)} – ${escapeHtml(best.max_qtp)})</span></span></div>
    <div class="qs-quote-row"><span class="muted">Settlement Rail</span><span class="mono" style="color:var(--cyan);">${escapeHtml(rail)}</span></div>
    <div class="qs-quote-row"><span class="muted">Custody Model</span><span style="color:var(--emerald);">100% Zero-Bridge Atomic HTLC · Local Encrypted Secret</span></div>`;
  btn.disabled = false;
  btn.textContent = isSell
    ? `⚡ Reserve Quote: Sell ${qtpAmt} QTP → ~${counterFormatted} ${asset}`
    : `⚡ Reserve Quote: Buy ${qtpAmt} QTP for ~${counterFormatted} ${asset}`;
}

async function doQuickSwapExecute() {
  const errEl = document.getElementById('qs-error');
  const okEl = document.getElementById('qs-result');
  errEl?.classList.add('hidden');
  okEl?.classList.add('hidden');
  try {
    if (!state.wallet) throw new Error('Unlock your wallet first');
    const asset = document.getElementById('qs-asset').value;
    const qtpAmt = parseFloat(document.getElementById('qs-amount-qtp').value);
    if (!(qtpAmt > 0)) throw new Error('Enter a valid QTP amount > 0');
    const { best } = findBestSwapOffer(state.quickSwapSide, asset, qtpAmt);
    if (!best) throw new Error(`No matching ${asset} Maker quote available for ${qtpAmt} QTP`);
    await doTakeSwapOffer(best.id, best.counter_asset, best.counter_chain, best.maker_pk_hash, best.price_per_qtp, best.side, qtpAmt);
    document.getElementById('swap-active-card')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (e) {
    if (errEl) {
      errEl.textContent = e.message;
      errEl.classList.remove('hidden');
    }
  }
}

function yieldToUI() {
  return new Promise(resolve => setTimeout(resolve, 12));
}

function setSyncProgress(visible, text, pct) {
  const wrap = document.getElementById('sync-progress-wrap');
  if (!wrap) return;
  wrap.classList.toggle('hidden', !visible);
  if (visible) {
    const clamped = Math.max(0, Math.min(100, Math.round(pct)));
    document.getElementById('sync-progress-text').textContent = text;
    document.getElementById('sync-progress-pct').textContent = `${clamped}%`;
    document.getElementById('sync-progress-bar').style.width = `${clamped}%`;
  }
}

async function fetchOneOutputPage(base, since, preferCompact) {
  if (preferCompact) {
    const resp = await rpcFetch(`/api/outputs/compact?since=${since}&limit=1000`);
    if (resp.status === 404) {
      return fetchOneOutputPage(base, since, false);
    }
    if (!resp.ok) throw new Error(`RPC /api/outputs/compact returned HTTP ${resp.status}`);
    const page = await resp.json();
    if (page.chain_id) state.chainId = page.chain_id;
    return {
      items: Array.isArray(page.compact_outputs) ? page.compact_outputs : [],
      nextSince: page.next_since || since,
      hasMore: Boolean(page.has_more),
      height: page.height || 0,
      root: page.state_root || '',
      minFee: page.min_tx_fee > 0 ? page.min_tx_fee : (state.minTxFee || 10000),
      usedCompact: true,
    };
  }
  const resp = await rpcFetch(`/api/outputs?since=${since}&limit=500`);
  if (!resp.ok) throw new Error(`RPC /api/outputs returned HTTP ${resp.status}`);
  const page = await resp.json();
  if (page.chain_id) state.chainId = page.chain_id;
  return {
    items: Array.isArray(page.outputs) ? page.outputs : [],
    nextSince: page.next_since || since,
    hasMore: Boolean(page.has_more),
    height: page.height || 0,
    root: page.state_root || '',
    minFee: page.min_tx_fee > 0 ? page.min_tx_fee : (state.minTxFee || 10000),
    usedCompact: false,
  };
}

// Fast birthday-height jump for brand-new wallets (cannot own any outputs mined before creation!)
async function jumpToTipCursorForNewWallet(base) {
  const stResp = await rpcFetch(`/api/status`);
  if (!stResp.ok) return null;
  const st = await stResp.json();
  if (st.chain_id) state.chainId = st.chain_id;
  const tipH = st.height || 0;
  const minFee = st.min_tx_fee > 0 ? st.min_tx_fee : 10000;
  if (tipH === 0) {
    return { nextSince: 0, height: 0, root: st.state_root || '', minFee, usedCompact: true };
  }
  const totalOutputs = Number(st.output_count || (st.disk_kv && st.disk_kv.outputs_on_disk) || 0);
  // Prefer exact output_count from /api/status (works in 1 call on epoch-batched Mainnet).
  let probeSince = totalOutputs > 0 ? Math.max(0, totalOutputs - 20) : Math.max(0, tipH * 2 - 20);
  let page = await fetchOneOutputPage(base, probeSince, true);
  if (page.items.length === 0 && probeSince > 0 && totalOutputs === 0) {
    // Fallback probe for 1 output/block chains, then reset to 0 if still empty so we never skip future outputs.
    probeSince = Math.max(0, tipH - 20);
    page = await fetchOneOutputPage(base, probeSince, true);
    if (page.items.length === 0 && probeSince > 0) {
      probeSince = 0;
      page = await fetchOneOutputPage(base, 0, true);
    }
  }
  let cursor = page.nextSince;
  let guard = 0;
  while (page.hasMore && page.items.length > 0 && guard < 20) {
    page = await fetchOneOutputPage(base, cursor, page.usedCompact);
    cursor = page.nextSince;
    guard++;
  }
  if (page.items.length === 0 && totalOutputs === 0 && probeSince > 0) {
    cursor = 0;
  }
  return {
    nextSince: cursor,
    height: page.height || tipH,
    root: page.root || st.state_root || '',
    minFee: page.minFee || minFee,
    usedCompact: page.usedCompact,
  };
}

function forceFullRescan() {
  if (!state.wallet) return;
  state.syncCancelToken++;
  state.syncInFlight = false;
  state.scannedUntil = 0;
  state.ownedNotesByLeaf = {};
  state.lastHeight = 0;
  clearCurrentScanCache();
  showToast('Starting zero-trust full rescan directly from full node…');
  syncChainState({ birthdaySkip: false, forceDirectLocal: true });
}

async function syncChainState(opts = {}) {
  if (!state.wallet) return;
  if (state.syncInFlight) return;
  const myToken = ++state.syncCancelToken;
  state.syncInFlight = true;

  const btn = document.getElementById('btn-sync');
  const errEl = document.getElementById('sync-error');
  errEl.classList.add('hidden');
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner"></span> Syncing…';

  try {
    checkFaucetAvailability();
    const base = state.rpcUrl.replace(/\/+$/, '');
    let height = state.lastHeight || 0;
    let root = state.lastRoot || '';
    let minFee = state.minTxFee || 10000;
    let usedCompact = state.compactMode;

    // Instant Wallet Birthday Height for newly generated wallets (0.05s instead of scanning 57k old blocks!)
    if (opts.birthdaySkip && state.scannedUntil === 0) {
      const tip = await jumpToTipCursorForNewWallet(base);
      if (myToken !== state.syncCancelToken || !state.wallet) return;
      if (tip) {
        state.scannedUntil = tip.nextSince;
        height = tip.height;
        root = tip.root;
        minFee = tip.minFee;
        usedCompact = tip.usedCompact;
        await saveEncryptedScanCache();
      }
    }

    // Incremental page-by-page + 200-output micro-sliced WASM scanning (NEVER freezes browser UI!)
    const newlyDiscoveredInSync = [];
    let since = state.scannedUntil || 0;
    let preferCompact = true;
    let scannedInRun = 0;
    let pagesSinceSave = 0;

    // Optional Phase 10.4 Turbo Light Scan Server fast path (< 50ms): shares ONLY read-only qtpvk1...,
    // fetches ONLY matched raw compact_outputs, and re-verifies every note locally inside WASM!
    let usedTurboScan = false;
    if (state.scanServerUrl && state.wallet.viewing_key && !opts.forceDirectLocal) {
      try {
        const turbo = await trySyncViaScanServer(myToken, newlyDiscoveredInSync);
        if (myToken !== state.syncCancelToken || !state.wallet) return;
        if (turbo) {
          height = turbo.height || height;
          root = turbo.root || root;
          minFee = turbo.minFee || minFee;
          since = turbo.scannedUntil;
          state.scannedUntil = Math.max(state.scannedUntil, turbo.scannedUntil);
          state.lastHeight = height;
          usedTurboScan = true;
        }
      } catch (turboErr) {
        console.warn('Turbo Scan Server fallback to direct compact sync:', turboErr);
        showToast(`Scan Server unavailable (${turboErr.message}) — falling back to direct compact sync`);
      }
    }
    state.scanServerUsedLastSync = usedTurboScan;
    updateScanServerBadge();

    while (!usedTurboScan) {
      if (myToken !== state.syncCancelToken || !state.wallet) return;
      const page = await fetchOneOutputPage(base, since, preferCompact);
      if (myToken !== state.syncCancelToken || !state.wallet) return;

      preferCompact = page.usedCompact;
      usedCompact = page.usedCompact;
      if (page.height < state.lastHeight && since > 0) {
        // Chain reset / RPC switch detected: restart cleanly from 0.
        since = 0;
        state.scannedUntil = 0;
        state.ownedNotesByLeaf = {};
        state.lastHeight = 0;
        clearCurrentScanCache();
        continue;
      }
      height = page.height || height;
      root = page.root || root;
      minFee = page.minFee || minFee;

      const items = page.items;
      if (items.length === 0) {
        if (page.nextSince > since) since = page.nextSince;
        break;
      }

      const showProgress = page.hasMore || scannedInRun > 0 || items.length >= WASM_SCAN_SLICE_SIZE;
      for (let off = 0; off < items.length; off += WASM_SCAN_SLICE_SIZE) {
        if (myToken !== state.syncCancelToken || !state.wallet) return;
        const slice = items.slice(off, off + WASM_SCAN_SLICE_SIZE);
        const scan = await wasmCallAsync('scanOutputs', state.wallet.seed_hex, JSON.stringify(slice));
        for (const n of (scan.notes || [])) {
          if (!state.ownedNotesByLeaf[n.leaf_index]) newlyDiscoveredInSync.push(n);
          state.ownedNotesByLeaf[n.leaf_index] = n;
        }
        scannedInRun += slice.length;
        const lastItem = slice[slice.length - 1];
        const curLeaf = (lastItem.i !== undefined ? lastItem.i : lastItem.LeafIndex) + 1;
        const curBlk = lastItem.h !== undefined ? lastItem.h : (lastItem.BlockHeight || 0);
        state.scannedUntil = Math.max(state.scannedUntil, curLeaf);

        if (showProgress) {
          const pct = height > 0 ? Math.min(99, (curBlk / height) * 100) : 50;
          const liveOwnedCount = Object.keys(state.ownedNotesByLeaf).length;
          setSyncProgress(
            true,
            `Scanning Block #${curBlk.toLocaleString()} / #${height.toLocaleString()} · ${state.scannedUntil.toLocaleString()} outputs (${liveOwnedCount} owned notes)…`,
            pct
          );
          document.getElementById('stat-scanned').textContent =
            `${state.scannedUntil.toLocaleString()} outputs scanning…`;
          await yieldToUI();
        }
      }

      since = page.nextSince > since ? page.nextSince : since + items.length;
      state.scannedUntil = Math.max(state.scannedUntil, since);
      state.lastHeight = height;

      if (!page.hasMore) break;
    }

    if (myToken !== state.syncCancelToken || !state.wallet) return;
    state.compactMode = usedCompact;

    const allOwnedNotes = Object.values(state.ownedNotesByLeaf).sort((a, b) => a.leaf_index - b.leaf_index);
    const candidateNullifiers = allOwnedNotes.map(n => n.nullifier_hex);

    const spentMap = {};
    if (candidateNullifiers.length > 0) {
      setSyncProgress(scannedInRun > WASM_SCAN_SLICE_SIZE, `Checking ${candidateNullifiers.length.toLocaleString()} nullifiers…`, 99);
      const CHUNK = 500;
      for (let i = 0; i < candidateNullifiers.length; i += CHUNK) {
        if (myToken !== state.syncCancelToken || !state.wallet) return;
        const batch = candidateNullifiers.slice(i, i + CHUNK);
        const nfResp = await rpcFetch(`/api/nullifiers/check`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ nullifiers: batch }),
        });
        if (!nfResp.ok) {
          const errBody = await nfResp.text().catch(() => '');
          throw new Error(`RPC /api/nullifiers/check returned HTTP ${nfResp.status}${errBody ? ': ' + errBody : ''}`);
        }
        const nfData = await nfResp.json();
        Object.assign(spentMap, nfData.spent || {});
      }
    }

    const unspent = allOwnedNotes.filter(n => !spentMap[n.nullifier_hex]);
    const spentNFs = candidateNullifiers.filter(nf => spentMap[nf]);
    const balAtomic = unspent.reduce((acc, n) => acc + n.value_atomic, 0);

    state.lastHeight = height;
    state.lastRoot = root;
    state.minTxFee = minFee;
    state.spentNullifiers = spentNFs;
    state.unspentNotes = unspent;
    state.balanceAtomic = balAtomic;

    // Persist AES-256-GCM encrypted scan cursor so next reload/unlock is instant (0.05s)!
    await saveEncryptedScanCache();
    renderWalletStateUI();
    if (newlyDiscoveredInSync.length > 0 && state.posActive && state.posActive.status !== 'confirmed') {
      posHandleIncomingNotes(newlyDiscoveredInSync, { confirmed: true, height });
    }
  } catch (e) {
    errEl.textContent = `Sync failed (${state.rpcUrl}): ${e.message}. If using offline mode with no internet, key generation & Shamir recovery still work 100% offline.`;
    errEl.classList.remove('hidden');
  } finally {
    if (myToken === state.syncCancelToken) {
      state.syncInFlight = false;
      setSyncProgress(false, '', 0);
      btn.disabled = false;
      btn.textContent = '↻ Sync Shielded Notes';
    }
  }
}

function renderWalletStateUI() {
  if (!state.wallet) return;
  const base = state.rpcUrl.replace(/\/+$/, '');
  const unspent = state.unspentNotes || [];
  const balAtomic = state.balanceAtomic || 0;
  const height = state.lastHeight || 0;
  const root = state.lastRoot || '';
  const minFee = state.minTxFee || 10000;

  document.getElementById('stat-balance').textContent = formatQTP(balAtomic);
  document.getElementById('stat-atomic').textContent = `${balAtomic.toLocaleString()} atomic units`;
  document.getElementById('stat-notes').textContent = unspent.length.toLocaleString();
  document.getElementById('stat-scanned').textContent =
    `${state.scannedUntil.toLocaleString()} outputs (${state.compactMode ? 'compact gzip' : 'legacy'})`;
  document.getElementById('stat-height').textContent = `#${height.toLocaleString()}`;
  document.getElementById('stat-root').textContent = `Root: ${root ? root.slice(0, 14) + '…' : '—'}`;
  document.getElementById('stat-fee').textContent = formatQTP(minFee);
  const oracleSuffix = state.oracleInfo && state.oracleInfo.twap_price_micro_usd > 0
    ? ` · ${state.oracleInfo.implied_fee_usd} (TWAP ${state.oracleInfo.twap_price_usd})`
    : '';
  document.getElementById('stat-rpc-short').textContent = base.replace(/^https?:\/\//, '') + oracleSuffix;
  document.getElementById('send-avail-label').textContent = formatQTP(balAtomic);
  document.getElementById('send-fee-label').textContent = formatQTP(minFee);
  document.getElementById('notes-count-pill').textContent = `${unspent.length.toLocaleString()} unspent`;
  document.getElementById('btn-toggle-consolidate')?.classList.toggle('hidden', unspent.length < 2);
  const autoBtn = document.getElementById('btn-auto-consolidate-toggle');
  if (autoBtn) {
    autoBtn.classList.toggle('hidden', unspent.length < 2);
    autoBtn.textContent = `Auto-Merge: ${state.autoConsolidateEnabled ? 'ON' : 'OFF'}`;
  }
  updateSendSplitPreview();
  updateConsolidatePreview();
  scheduleAutoConsolidate();

  const tbody = document.getElementById('notes-tbody');
  if (unspent.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No unspent shielded notes yet. Copy your <span class="mono">qtpzk1...</span> address above to receive private QTP.</td></tr>`;
  } else {
    const MAX_SHOW = 100;
    const displayNotes = unspent.slice().reverse().slice(0, MAX_SHOW);
    const extraRow = unspent.length > MAX_SHOW
      ? `<tr><td colspan="4" class="muted" style="text-align:center;">Showing newest ${MAX_SHOW} of ${unspent.length.toLocaleString()} unspent shielded notes (full balance included above).</td></tr>`
      : '';
    tbody.innerHTML = displayNotes.map(n => {
      const refInfo = extractRefundPointerJS(n.memo || '');
      const memoHtml = refInfo.hasRefund
        ? `${escapeHtml(refInfo.cleanMemo || 'Payment')} <button class="btn btn-secondary btn-sm" style="margin-left:6px;padding:2px 8px;font-size:11px;" data-click="startOneClickRefund('${jsArg(refInfo.pointer)}', ${Number(n.value_atomic || 0)}, '${jsArg(refInfo.cleanMemo || '')}')">↩ 1-Click Refund</button>`
        : escapeHtml(n.memo || '—');
      return `
      <tr>
        <td class="mono">#${n.leaf_index}</td>
        <td class="mono" style="color:var(--emerald);font-weight:600;">${n.value_qtp}</td>
        <td>${memoHtml}</td>
        <td class="mono muted">${n.nullifier_hex.slice(0, 16)}…</td>
      </tr>
    `;
    }).join('') + extraRow;
  }
}

// ---------- Phase 9.3: Zero-Leak Real-Time SSE Push & Merchant POS Terminal ----------
function updateSSEStatusPills(connected, label) {
  const p1 = document.getElementById('live-sse-pill');
  const p2 = document.getElementById('pos-sse-pill');
  [p1, p2].forEach(el => {
    if (!el) return;
    if (!state.wallet || state.offlineEmbedded) {
      el.classList.add('hidden');
      return;
    }
    el.classList.remove('hidden');
    el.className = connected ? 'pill pill-emerald' : 'pill pill-amber';
    el.innerHTML = `<span class="dot"></span> ${escapeHtml(label)}`;
  });
}

function disconnectLiveSSE() {
  if (state.sseSource) {
    try { state.sseSource.close(); } catch {}
    state.sseSource = null;
  }
  state.sseConnected = false;
  document.getElementById('live-sse-pill')?.classList.add('hidden');
}

function connectLiveSSE() {
  disconnectLiveSSE();
  if (!state.wallet || state.offlineEmbedded || typeof EventSource === 'undefined') return;
  const base = state.rpcUrl.replace(/\/+$/, '');
  updateSSEStatusPills(false, 'Connecting Live SSE…');
  try {
    const es = new EventSource(`${base}/api/events`);
    state.sseSource = es;

    es.addEventListener('connected', (ev) => {
      if (state.sseSource !== es || !state.wallet) return;
      state.sseConnected = true;
      state.sseErrorCount = 0;
      try {
        const d = JSON.parse(ev.data || '{}');
        const h = d.height || state.lastHeight || 0;
        updateSSEStatusPills(true, h > 0 ? `Live SSE · #${h.toLocaleString()}` : 'Live SSE');
      } catch {
        updateSSEStatusPills(true, 'Live SSE');
      }
    });

    es.addEventListener('mempool_tx', (ev) => {
      if (state.sseSource !== es || !state.wallet) return;
      let payload;
      try { payload = JSON.parse(ev.data || '{}'); } catch { return; }
      state.sseQueue = state.sseQueue.then(() => handleSSEMempoolEvent(payload)).catch(() => {});
    });

    es.addEventListener('block', (ev) => {
      if (state.sseSource !== es || !state.wallet) return;
      state.sseConnected = true;
      state.sseErrorCount = 0;
      let payload;
      try { payload = JSON.parse(ev.data || '{}'); } catch { return; }
      state.sseQueue = state.sseQueue.then(() => handleSSEBlockEvent(payload)).catch(() => {});
    });

    es.onerror = () => {
      if (state.sseSource !== es || !state.wallet) return;
      state.sseConnected = false;
      state.sseErrorCount = (state.sseErrorCount || 0) + 1;
      if (state.sseErrorCount >= 2 && state.rpcEndpoints.length > 1) {
        state.sseErrorCount = 0;
        const curIdx = state.rpcEndpoints.indexOf(state.rpcUrl);
        const nextEp = state.rpcEndpoints[(curIdx + 1) % state.rpcEndpoints.length];
        state.rpcUrl = nextEp;
        localStorage.setItem(RPC_STORAGE_KEY, nextEp);
        updateRPCStatusBadge();
        updateSSEStatusPills(false, `Failover SSE -> ${nextEp.replace(/^https?:\/\//i, '')}`);
        setTimeout(() => { if (state.wallet) connectLiveSSE(); }, 600);
        return;
      }
      updateSSEStatusPills(false, 'Reconnecting SSE…');
    };
  } catch {
    updateSSEStatusPills(false, 'SSE Unavailable');
  }
}

async function handleSSEMempoolEvent(ev) {
  if (!state.wallet || !ev || !Array.isArray(ev.outputs) || ev.outputs.length === 0) return;
  const scan = await wasmCallAsync('scanOutputs', state.wallet.seed_hex, JSON.stringify(ev.outputs));
  const matched = (scan.notes || []).filter(n => n && n.value_atomic > 0);
  if (matched.length === 0) return;
  const sum = matched.reduce((acc, n) => acc + n.value_atomic, 0);
  if (state.posActive && state.posActive.status !== 'confirmed') {
    posHandleIncomingNotes(matched, { confirmed: false, sighash: ev.sighash || '' });
  } else {
    showToast(`⚡ Incoming ${formatQTP(sum)} detected in mempool (finalizing in ~1.5s)…`);
  }
}

async function handleSSEBlockEvent(ev) {
  if (!state.wallet || !ev || !ev.height) return;
  updateSSEStatusPills(true, `Live SSE · #${Number(ev.height).toLocaleString()}`);
  if (state.syncInFlight) return;

  const outs = Array.isArray(ev.outputs) ? ev.outputs : [];
  if (state.scannedUntil > 0 && (
    (outs.length > 0 && outs[0].i > state.scannedUntil) ||
    (outs.length === 0 && ev.next_leaf_index && ev.next_leaf_index > state.scannedUntil) ||
    (ev.next_leaf_index && ev.next_leaf_index > state.scannedUntil + outs.length)
  )) {
    // Missed one or more blocks (e.g. tab slept or empty block after SSE gap) — catch up via incremental sync.
    await syncChainState();
    return;
  }

  const freshOuts = outs.filter(o => o && o.i >= state.scannedUntil);
  let newlyDecrypted = [];
  if (freshOuts.length > 0) {
    const scan = await wasmCallAsync('scanOutputs', state.wallet.seed_hex, JSON.stringify(freshOuts));
    newlyDecrypted = (scan.notes || []).filter(n => n && !state.ownedNotesByLeaf[n.leaf_index]);
    for (const n of (scan.notes || [])) {
      state.ownedNotesByLeaf[n.leaf_index] = n;
    }
  }
  if (ev.next_leaf_index && ev.next_leaf_index > state.scannedUntil) {
    state.scannedUntil = ev.next_leaf_index;
  } else if (outs.length > 0) {
    const lastIdx = outs[outs.length - 1].i + 1;
    if (lastIdx > state.scannedUntil) state.scannedUntil = lastIdx;
  }

  const spentSet = new Set(state.spentNullifiers || []);
  let spentChanged = false;
  for (const nf of (ev.spent_nullifiers || [])) {
    if (nf && !spentSet.has(nf)) {
      spentSet.add(nf);
      spentChanged = true;
    }
  }

  state.lastHeight = Math.max(state.lastHeight || 0, ev.height);
  if (ev.state_root) state.lastRoot = ev.state_root;
  if (ev.min_tx_fee) state.minTxFee = ev.min_tx_fee;

  if (newlyDecrypted.length > 0 || spentChanged) {
    const allOwned = Object.values(state.ownedNotesByLeaf).sort((a, b) => a.leaf_index - b.leaf_index);
    for (const n of allOwned) {
      if (spentSet.has(n.nullifier_hex)) state.pendingSpentLeaves.delete(n.leaf_index);
    }
    state.spentNullifiers = Array.from(spentSet);
    state.unspentNotes = allOwned.filter(n => !spentSet.has(n.nullifier_hex));
    state.balanceAtomic = state.unspentNotes.reduce((acc, n) => acc + n.value_atomic, 0);
    renderWalletStateUI();
    saveEncryptedScanCache();

    if (newlyDecrypted.length > 0) {
      const addedAtomic = newlyDecrypted.reduce((acc, n) => acc + n.value_atomic, 0);
      const isOnlySystem = newlyDecrypted.every(n => n.memo === 'zk-founders-stream' || n.memo === 'zk-validator-reward' || (n.memo || '').startsWith('Consolidate '));
      if (!isOnlySystem) {
        showToast(`✓ +${formatQTP(addedAtomic)} received & finalized (Block #${ev.height.toLocaleString()})!`);
      }
      posHandleIncomingNotes(newlyDecrypted, { confirmed: true, height: ev.height });
    }
  } else {
    document.getElementById('stat-height').textContent = `#${state.lastHeight.toLocaleString()}`;
    if (state.lastRoot) document.getElementById('stat-root').textContent = `Root: ${state.lastRoot.slice(0, 14)}…`;
    document.getElementById('stat-scanned').textContent =
      `${state.scannedUntil.toLocaleString()} outputs (${state.compactMode ? 'compact gzip' : 'legacy'})`;
  }
}

function playPOSChime() {
  if (!state.posSoundEnabled) return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const now = ctx.currentTime;
    const notes = [523.25, 659.25, 783.99, 1046.5]; // C5-E5-G5-C6 crisp retail confirmation triad
    notes.forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, now + idx * 0.065);
      gain.gain.setValueAtTime(0.001, now + idx * 0.065);
      gain.gain.exponentialRampToValueAtTime(0.14, now + idx * 0.065 + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0008, now + idx * 0.065 + 0.24);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + idx * 0.065);
      osc.stop(now + idx * 0.065 + 0.26);
    });
    setTimeout(() => { try { ctx.close(); } catch {} }, 800);
  } catch {}
}

function updatePOSSoundButton() {
  const btn = document.getElementById('btn-pos-sound');
  if (btn) btn.textContent = `🔔 Chime: ${state.posSoundEnabled ? 'ON' : 'OFF'}`;
}

function togglePOSSound() {
  state.posSoundEnabled = !state.posSoundEnabled;
  localStorage.setItem('quantapay_pos_sound_v1', state.posSoundEnabled ? 'on' : 'off');
  updatePOSSoundButton();
  if (state.posSoundEnabled) playPOSChime();
}

function setPOSPresetAmount(qtp) {
  document.getElementById('pos-amount').value = String(qtp);
  updatePOSHedgePreview();
}

function initPOSHedgeUI() {
  const chk = document.getElementById('pos-auto-hedge-toggle');
  if (chk) chk.checked = Boolean(state.posAutoHedge);
  updatePOSHedgePreview();
  updatePOSSlippageLabel();
}

function updatePOSSlippageLabel() {
  const el = document.getElementById('pos-slippage-summary');
  if (!el) return;
  const pct = ((Number(state.posMaxSlippageBps || 150)) / 100).toFixed(2);
  el.textContent = `Max Auto-Hedge Slippage Guard: ${pct}% (blocks rogue bids)`;
}

function configurePOSMaxSlippage() {
  const curPct = ((Number(state.posMaxSlippageBps || 150)) / 100).toFixed(2);
  const next = prompt('Maximum allowed slippage (%) below reference/oracle rate for Auto-Hedge reservation (0.10 to 10.00):', curPct);
  if (next === null) return;
  const pct = parseFloat(next.trim());
  if (!Number.isFinite(pct) || pct < 0.1 || pct > 10.0) {
    showToast('Enter a percentage between 0.10 and 10.00.');
    return;
  }
  state.posMaxSlippageBps = Math.round(pct * 100);
  try { localStorage.setItem('quantapay_pos_max_slippage_bps_v1', String(state.posMaxSlippageBps)); } catch (_) {}
  updatePOSSlippageLabel();
  showToast(`POS Auto-Hedge slippage guard set to ${pct.toFixed(2)}%`);
}

function setPOSHedgePct(pct) {
  const n = Math.max(0, Math.min(100, parseInt(pct, 10) || 0));
  state.posHedgePct = n;
  try { localStorage.setItem('quantapay_pos_hedge_pct_v1', String(n)); } catch (_) {}
  updatePOSHedgePreview();
  showToast(`POS Auto-Hedge split set to ${n}% stablecoin / ${100 - n}% keep QTP`);
}

function togglePOSAutoHedge() {
  const chk = document.getElementById('pos-auto-hedge-toggle');
  state.posAutoHedge = Boolean(chk && chk.checked);
  try { localStorage.setItem('quantapay_pos_auto_hedge_v1', state.posAutoHedge ? 'on' : 'off'); } catch (_) {}
  showToast(state.posAutoHedge ? 'Auto-reserve P2P HTLC hedge on POS finality: ON' : 'Auto-reserve P2P HTLC hedge: OFF (manual 1-click button)');
}

function updatePOSHedgePreview() {
  const sumEl = document.getElementById('pos-hedge-summary');
  const prevEl = document.getElementById('pos-hedge-split-preview');
  const hedgePct = Math.max(0, Math.min(100, Number(state.posHedgePct || 0)));
  const keepPct = 100 - hedgePct;
  const asset = (document.getElementById('pos-stable-asset')?.value || 'USDC').trim();
  if (sumEl) sumEl.textContent = `${hedgePct}% ${asset} Hedge / ${keepPct}% Keep QTP`;
  if (!prevEl) return;
  const amtFloat = parseFloat(document.getElementById('pos-amount')?.value || '0');
  if (!(amtFloat > 0)) {
    prevEl.textContent = `Enter a charge amount to preview the ${hedgePct}% ${asset} hedge vs. ${keepPct}% QTP split.`;
    return;
  }
  const totalAtomic = Math.round(amtFloat * ATOMIC_PER_QTP);
  const hedgeAtomic = Math.round(totalAtomic * hedgePct / 100);
  const keepAtomic = totalAtomic - hedgeAtomic;
  prevEl.textContent = `Split Preview: Hedge ${formatQTP(hedgeAtomic)} -> ${asset} | Keep ${formatQTP(keepAtomic)} in Shielded Vault`;
}

async function autoReservePOSHedge(pos, hedgeAtomic, hedgeAsset, saleRecord) {
  const detailsEl = document.getElementById('pos-confirmed-details');
  try {
    await refreshSwapOrderbook();
    const hedgeQtp = hedgeAtomic / ATOMIC_PER_QTP;
    const { best } = findBestSwapOffer('SELL_QTP', hedgeAsset, hedgeQtp);
    if (!best) {
      if (saleRecord) saleRecord.hedgeStatus = 'NO_LIVE_MAKER';
      if (detailsEl) {
        detailsEl.innerHTML += `<br/><span class="mono" style="font-size:12px; color:var(--amber);">Auto-Hedge note: No live BUY_QTP ${escapeHtml(hedgeAsset)} maker covers ${escapeHtml(formatQTP(hedgeAtomic))} right now — use Settle button below or run a maker bot.</span>`;
      }
      renderPOSSalesHistory();
      return;
    }

    // Slippage ceiling guard: refuse blind auto-reservation if maker bid deviates beyond max slippage vs reference quote/oracle TWAP.
    let refRate = 0;
    if (
      state.lastStableQuote &&
      (state.lastStableQuote._asset === hedgeAsset || state.lastStableQuote.asset === hedgeAsset || state.lastStableQuote.refund_asset === hedgeAsset) &&
      Number(state.lastStableQuote.effective_rate) > 0
    ) {
      refRate = Number(state.lastStableQuote.effective_rate);
    } else if (hedgeAsset !== 'EURC' && state.oracleInfo && Number(state.oracleInfo.twap_price_micro_usd) > 0) {
      refRate = Number(state.oracleInfo.twap_price_micro_usd) / 1e6;
    }
    const makerRate = parseFloat(best.price_per_qtp) || 0;
    const maxBps = Number(state.posMaxSlippageBps || 150);
    if (!(refRate > 0)) {
      if (saleRecord) saleRecord.hedgeStatus = 'NO_REF_RATE';
      if (detailsEl) {
        detailsEl.innerHTML += `<br/><span class="mono" style="font-size:12px; color:var(--amber);">Auto-Hedge paused: Fetch an Exact-Out quote first before auto-reserving ${escapeHtml(hedgeAsset)} (protects against rogue thin-book bids).</span>`;
      }
      renderPOSSalesHistory();
      return;
    }
    const slippageBps = Math.round(((refRate - makerRate) / refRate) * 10000);
    if (!(makerRate > 0) || slippageBps > maxBps) {
      if (saleRecord) saleRecord.hedgeStatus = 'SLIPPAGE_BLOCKED';
      if (detailsEl) {
        detailsEl.innerHTML += `<br/><span class="mono" style="font-size:12px; color:var(--rose);">⚠ Auto-Hedge Blocked (Slippage Guard): Maker bid ${escapeHtml(best.price_per_qtp)} ${escapeHtml(hedgeAsset)}/QTP is ${(slippageBps / 100).toFixed(2)}% below ref ${refRate.toFixed(4)} (limit ${(maxBps / 100).toFixed(2)}%).</span>`;
      }
      renderPOSSalesHistory();
      return;
    }

    await doTakeSwapOffer(best.id, best.counter_asset, best.counter_chain, best.maker_pk_hash, best.price_per_qtp, best.side, hedgeQtp);
    if (saleRecord) saleRecord.hedgeStatus = 'AUTO_RESERVED';
    if (detailsEl) {
      detailsEl.innerHTML += `<br/><span class="mono" style="font-size:12px; color:var(--emerald);">✓ Auto-Hedge Reserved: ${escapeHtml(formatQTP(hedgeAtomic))} -> ${escapeHtml(hedgeAsset)} via Maker ${escapeHtml(best.maker_label || best.id.slice(0, 10))}</span>`;
    }
    renderPOSSalesHistory();
  } catch (e) {
    if (saleRecord) saleRecord.hedgeStatus = 'MANUAL_REQUIRED';
    if (detailsEl) {
      detailsEl.innerHTML += `<br/><span class="mono" style="font-size:12px; color:var(--amber);">Auto-Hedge paused (${escapeHtml(e.message)}) — click Settle below.</span>`;
    }
    renderPOSSalesHistory();
  }
}

function generatePOSOrderRef() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const rnd = new Uint8Array(4);
  crypto.getRandomValues(rnd);
  let code = '';
  for (let i = 0; i < 4; i++) code += alphabet[rnd[i] % alphabet.length];
  return `POS-${code}`;
}

function startPOSCheckout() {
  const errEl = document.getElementById('pos-error');
  errEl.classList.add('hidden');
  try {
    if (!state.wallet) throw new Error('Unlock wallet first');
    const amtFloat = parseFloat(document.getElementById('pos-amount').value);
    if (!(amtFloat > 0)) throw new Error('Enter a valid charge amount in QTP');
    const amountAtomic = Math.round(amtFloat * ATOMIC_PER_QTP);
    const itemLabel = (document.getElementById('pos-item').value || '').trim();
    const orderRef = generatePOSOrderRef();
    const fullMemo = itemLabel ? `${itemLabel} [${orderRef}]` : orderRef;

    const shortTarget = state.myDirHandle ? `@${state.myDirHandle}` : (state.wallet.short_pointer || state.wallet.address);
    const qrUriRes = wasmCall('formatPaymentURI', shortTarget, String(amountAtomic), fullMemo);
    const uriRes = wasmCall('formatPaymentURI', state.wallet.address, String(amountAtomic), fullMemo);
    const baseOrigin = window.location.protocol.startsWith('http')
      ? `${window.location.origin}${window.location.pathname}`
      : 'https://wallet.quantapay.org/';
    const payLink = `${baseOrigin}#pay=${encodeURIComponent(qrUriRes.uri)}`;

    clearInterval(state.posTimer);
    state.posActive = {
      orderRef,
      itemLabel,
      fullMemo,
      expectedAtomic: amountAtomic,
      mempoolAtomic: 0,
      confirmedAtomic: 0,
      confirmedLeaves: new Set(),
      mempoolSigHashes: new Set(),
      uri: qrUriRes.uri,
      fullUri: uriRes.uri,
      payLink,
      startedAt: Date.now(),
      detectedAt: 0,
      status: 'waiting',
    };

    document.getElementById('pos-builder').classList.add('hidden');
    document.getElementById('pos-terminal').classList.remove('hidden');
    document.getElementById('pos-pay-controls').classList.remove('hidden');
    document.getElementById('pos-confirmed-box').classList.add('hidden');
    document.getElementById('pos-progress-wrap').classList.add('hidden');
    document.getElementById('pos-state-badge').className = 'pill pill-cyan';
    document.getElementById('pos-state-badge').innerHTML = '<span class="dot"></span> Waiting for Payment…';
    document.getElementById('pos-order-ref').textContent = orderRef;
    document.getElementById('pos-big-icon').textContent = '💳';
    document.getElementById('pos-big-amount').textContent = formatQTP(amountAtomic);
    document.getElementById('pos-big-sub').textContent =
      itemLabel ? `${itemLabel} · Ready for private 128-bit zk-STARK payment` : 'Scan the PayPay-style QR or share the link below — confirmation lights up automatically!';
    document.getElementById('pos-uri-box').textContent = qrUriRes.uri;
    document.getElementById('pos-timer').textContent = '0.0s';
    const posQrEl = document.getElementById('pos-qr-box');
    if (posQrEl && window.QuantaPayQR) {
      try {
        window.QuantaPayQR.renderInto(posQrEl, qrUriRes.uri, 212);
      } catch (qe) {
        posQrEl.textContent = qe.message;
      }
    }
    const regWarn = document.getElementById('pos-qr-reg-warn');
    if (regWarn) regWarn.classList.toggle('hidden', Boolean(state.myDirRegistered));

    if (!state.sseConnected) connectLiveSSE();
    state.posTimer = setInterval(() => {
      if (!state.posActive || state.posActive.status === 'confirmed') return;
      const sec = ((Date.now() - state.posActive.startedAt) / 1000).toFixed(1);
      document.getElementById('pos-timer').textContent = `${sec}s`;
    }, 100);
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

function noteMatchesPOS(note, pos) {
  if (!note || !pos || !(note.value_atomic > 0)) return false;
  const memo = (note.memo || '').trim();
  if (memo === 'zk-founders-stream' || memo === 'zk-validator-reward' || memo.startsWith('Consolidate ')) {
    return false;
  }
  if (memo.includes(pos.orderRef)) return true;
  // Also accept blank-memo direct transfers sent while checkout is actively listening.
  if (memo === '') return true;
  return false;
}

function posHandleIncomingNotes(notes, meta) {
  const pos = state.posActive;
  if (!pos || pos.status === 'confirmed') return;
  const matching = (notes || []).filter(n => noteMatchesPOS(n, pos));
  if (matching.length === 0) return;

  if (!meta.confirmed) {
    const key = meta.sighash || JSON.stringify(matching.map(m => m.commitment));
    if (pos.mempoolSigHashes.has(key)) return;
    pos.mempoolSigHashes.add(key);
    const add = matching.reduce((acc, n) => acc + n.value_atomic, 0);
    pos.mempoolAtomic += add;
    if (!pos.detectedAt) pos.detectedAt = Date.now();
    pos.status = 'mempool';

    document.getElementById('pos-state-badge').className = 'pill pill-amber';
    document.getElementById('pos-state-badge').innerHTML = '<span class="dot"></span> ⚡ Payment Detected (128-bit zk-STARK Verified — Finalizing…)';
    document.getElementById('pos-big-icon').textContent = '⚡';
    document.getElementById('pos-big-sub').textContent =
      `Verified ${formatQTP(pos.mempoolAtomic)} in mempool — locking ML-DSA-65 BFT finality (~1.5s)…`;
    const pct = Math.min(99, Math.round((pos.mempoolAtomic / pos.expectedAtomic) * 100));
    document.getElementById('pos-progress-wrap').classList.remove('hidden');
    document.getElementById('pos-progress-text').textContent =
      `Mempool verified: ${formatQTP(pos.mempoolAtomic)} / ${formatQTP(pos.expectedAtomic)}`;
    document.getElementById('pos-progress-pct').textContent = `${pct}%`;
    document.getElementById('pos-progress-bar').style.width = `${pct}%`;
    return;
  }

  // Confirmed finalized on-chain block!
  let addedNow = 0;
  for (const n of matching) {
    if (pos.confirmedLeaves.has(n.leaf_index)) continue;
    pos.confirmedLeaves.add(n.leaf_index);
    pos.confirmedAtomic += n.value_atomic;
    addedNow += n.value_atomic;
  }
  if (addedNow <= 0) return;

  const pct = Math.min(100, Math.round((pos.confirmedAtomic / pos.expectedAtomic) * 100));
  document.getElementById('pos-progress-wrap').classList.remove('hidden');
  document.getElementById('pos-progress-text').textContent =
    `Confirmed on-chain: ${formatQTP(pos.confirmedAtomic)} / ${formatQTP(pos.expectedAtomic)} (${pos.confirmedLeaves.size} note${pos.confirmedLeaves.size > 1 ? 's' : ''})`;
  document.getElementById('pos-progress-pct').textContent = `${pct}%`;
  document.getElementById('pos-progress-bar').style.width = `${pct}%`;

  if (pos.confirmedAtomic >= pos.expectedAtomic) {
    pos.status = 'confirmed';
    clearInterval(state.posTimer);
    const totalSec = ((Date.now() - pos.startedAt) / 1000).toFixed(1);
    const finalitySec = pos.detectedAt ? `${((Date.now() - pos.detectedAt) / 1000).toFixed(1)}s BFT` : `${totalSec}s`;
    const hedgePct = Math.max(0, Math.min(100, Number(state.posHedgePct || 0)));
    const hedgeAsset = (document.getElementById('pos-stable-asset')?.value || 'USDC').trim();
    const hedgeAtomic = Math.round(pos.confirmedAtomic * hedgePct / 100);
    const keepAtomic = pos.confirmedAtomic - hedgeAtomic;
    pos.hedgePct = hedgePct;
    pos.hedgeAtomic = hedgeAtomic;
    pos.keepAtomic = keepAtomic;
    pos.hedgeAsset = hedgeAsset;

    document.getElementById('pos-state-badge').className = 'pill pill-emerald';
    document.getElementById('pos-state-badge').innerHTML = '<span class="dot"></span> ✓ PAID &amp; FINALIZED ON-CHAIN';
    document.getElementById('pos-big-icon').textContent = '✅';
    document.getElementById('pos-big-amount').textContent = formatQTP(pos.confirmedAtomic);
    document.getElementById('pos-big-sub').textContent =
      `Payment cryptographically finalized in Block #${Number(meta.height || state.lastHeight).toLocaleString()} (${finalitySec})!`;
    document.getElementById('pos-pay-controls').classList.add('hidden');
    document.getElementById('pos-confirmed-details').innerHTML = `
      <strong>✓ Payment Confirmed — Zero Chargeback Risk (BFT Finalized)</strong><br/>
      <span class="mono" style="font-size:12px;">
        Order: ${escapeHtml(pos.fullMemo)}<br/>
        Received: <strong style="color:var(--emerald);">${formatQTP(pos.confirmedAtomic)}</strong> (Expected: ${formatQTP(pos.expectedAtomic)})<br/>
        Treasury Split Policy (${hedgePct}/${100 - hedgePct}): Hedge <strong>${formatQTP(hedgeAtomic)} → ${escapeHtml(hedgeAsset)}</strong> · Keep <strong>${formatQTP(keepAtomic)}</strong><br/>
        Block: #${Number(meta.height || state.lastHeight).toLocaleString()} · Notes: ${Array.from(pos.confirmedLeaves).map(l => '#' + l).join(', ')} · Finality: ${escapeHtml(finalitySec)}
      </span>
    `;
    const settleBtn = document.getElementById('btn-pos-settle-stable');
    if (settleBtn) {
      settleBtn.textContent = hedgeAtomic > 0
        ? `💵 Settle ${formatQTP(hedgeAtomic)} (${hedgePct}%) to ${hedgeAsset} →`
        : `💵 Settle to ${hedgeAsset} (Zero-Custody HTLC) →`;
    }
    document.getElementById('pos-confirmed-box').classList.remove('hidden');

    const saleRecord = {
      time: new Date().toLocaleTimeString(),
      orderRef: pos.fullMemo,
      amountAtomic: pos.confirmedAtomic,
      hedgePct,
      hedgeAtomic,
      keepAtomic,
      hedgeAsset,
      hedgeStatus: hedgeAtomic > 0 ? (state.posAutoHedge ? 'RESERVING' : 'MANUAL') : 'KEEP_QTP',
      height: meta.height || state.lastHeight,
      finality: finalitySec,
    };
    state.posSales.unshift(saleRecord);
    renderPOSSalesHistory();
    playPOSChime();
    if (state.posAutoHedge && hedgeAtomic > 0) {
      autoReservePOSHedge(pos, hedgeAtomic, hedgeAsset, saleRecord);
    }
  }
}

function renderPOSSalesHistory() {
  const tbody = document.getElementById('pos-history-tbody');
  const pill = document.getElementById('pos-shift-total');
  const sumLine = document.getElementById('pos-shift-hedge-summary');
  if (!tbody || !pill) return;
  const sales = state.posSales || [];
  const sumAtomic = sales.reduce((acc, s) => acc + s.amountAtomic, 0);
  const sumHedge = sales.reduce((acc, s) => acc + (s.hedgeAtomic || 0), 0);
  const sumKeep = sumAtomic - sumHedge;
  pill.textContent = `${sales.length} sale${sales.length === 1 ? '' : 's'} · ${formatQTP(sumAtomic)}`;
  if (sumLine) {
    sumLine.textContent = `Shift totals: ${formatQTP(sumAtomic)} · Auto-Hedge allocation: ${formatQTP(sumHedge)} · Retained QTP: ${formatQTP(sumKeep)}`;
  }
  if (sales.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">No completed POS sales yet in this session.</td></tr>';
    return;
  }
  tbody.innerHTML = sales.map(s => `
    <tr>
      <td class="mono muted">${escapeHtml(s.time)}</td>
      <td>${escapeHtml(s.orderRef)}</td>
      <td class="mono" style="color:var(--emerald);font-weight:600;">${formatQTP(s.amountAtomic)} <span class="muted" style="font-size:11px;">(${s.hedgePct || 0}% ${escapeHtml(s.hedgeAsset || 'USDC')} · ${escapeHtml(s.hedgeStatus || 'MANUAL')})</span></td>
      <td class="mono">#${Number(s.height).toLocaleString()}</td>
      <td class="mono">${escapeHtml(s.finality)}</td>
    </tr>
  `).join('');
}

function csvEscapeCell(val) {
  let s = String(val == null ? '' : val);
  const trimmed = s.trimStart();
  if (/^[=+\-@\t\r]/.test(s) || /^[=+\-@\t\r]/.test(trimmed)) {
    s = "'" + s;
  }
  if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function exportPOSShiftCSV() {
  const sales = state.posSales || [];
  if (sales.length === 0) {
    showToast('No completed POS sales in this shift to export yet.');
    return;
  }
  const header = ['time', 'order_ref', 'received_qtp', 'hedge_pct', 'hedge_qtp', 'keep_qtp', 'hedge_asset', 'hedge_status', 'block_height', 'finality'];
  const lines = [header.join(',')];
  for (const s of sales) {
    lines.push([
      s.time,
      s.orderRef,
      (s.amountAtomic / ATOMIC_PER_QTP).toFixed(8),
      String(s.hedgePct || 0),
      ((s.hedgeAtomic || 0) / ATOMIC_PER_QTP).toFixed(8),
      (((s.keepAtomic != null ? s.keepAtomic : s.amountAtomic) || 0) / ATOMIC_PER_QTP).toFixed(8),
      s.hedgeAsset || 'USDC',
      s.hedgeStatus || 'MANUAL',
      String(s.height || 0),
      s.finality || '',
    ].map(csvEscapeCell).join(','));
  }
  const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `quantapay-pos-shift-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(`Exported ${sales.length} POS sale(s) to CSV!`);
}

function cancelPOSCheckout(silent = false) {
  clearInterval(state.posTimer);
  state.posTimer = null;
  state.posActive = null;
  document.getElementById('pos-terminal')?.classList.add('hidden');
  document.getElementById('pos-builder')?.classList.remove('hidden');
  if (!silent) showToast('POS checkout canceled.');
}

function resetPOSCheckout() {
  cancelPOSCheckout(true);
  document.getElementById('pos-amount').value = '';
  document.getElementById('pos-item').value = '';
}

function copyPOSURI() {
  if (state.posActive) copyText(state.posActive.uri, 'POS quantapay: Payment URI copied!');
}

function copyPOSPayLink() {
  if (state.posActive) copyText(state.posActive.payLink, 'Customer Web Pay Link copied!');
}

function openPOSPayLink() {
  if (state.posActive) window.open(state.posActive.payLink, '_blank', 'noopener');
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Safely escape untrusted strings placed inside single-quoted data-click="..." JS arguments
// so HTML entity decoding (&#39; -> ') can never break out into arbitrary argument expressions.
function jsArg(v) {
  return escapeHtml(
    String(v ?? '')
      .replace(/\\/g, '\\\\')
      .replace(/'/g, "\\'")
      .replace(/\r/g, '')
      .replace(/\n/g, '\\n')
  );
}

// ---------- Phase 10.5B: BFT 2/3 TWAP Oracle Fee Telemetry & Stage-1 Non-Custodial Stablecoin Auto-Settle ----------
async function refreshOracleTelemetry() {
  if (!state.wallet || state.offlineEmbedded) return;
  try {
    const resp = await rpcFetch('/api/oracle/status');
    if (!resp.ok) return;
    const data = await resp.json();
    if (!data || !data.oracle) return;
    state.oracleInfo = data.oracle;
    if (data.effective_min_fee_atomic > 0) {
      state.minTxFee = data.effective_min_fee_atomic;
    }
    const pill = document.getElementById('pos-oracle-pill');
    if (pill) {
      if (data.oracle.twap_price_micro_usd > 0) {
        pill.className = data.oracle.stale_frozen ? 'pill pill-amber' : 'pill pill-emerald';
        pill.textContent = `BFT TWAP ${data.oracle.twap_price_usd}/QTP · Fee ${data.oracle.implied_fee_usd}${data.oracle.stale_frozen ? ' (Frozen)' : ''}`;
      } else {
        pill.className = 'pill';
        pill.textContent = `Auto-Fee Floor: ${data.oracle.auto_base_fee_qtp} (Target ${data.oracle.target_fee_usd})`;
      }
    }
    renderWalletStateUI();
  } catch (_) {}
}

async function fetchPOSStableQuote() {
  const msgEl = document.getElementById('pos-stable-quote-msg');
  const asset = (document.getElementById('pos-stable-asset')?.value || 'USDC').trim();
  const usdVal = parseFloat(document.getElementById('pos-usd-amount')?.value || '');
  const qtpVal = parseFloat(document.getElementById('pos-amount')?.value || '');
  if (msgEl) msgEl.textContent = `Fetching Exact-Out ${asset} zero-custody intent quote…`;
  try {
    const qs = new URLSearchParams({ asset });
    if (usdVal > 0) {
      qs.set('exact_out', usdVal.toFixed(4));
      if (asset !== 'EURC') qs.set('amount_usd', usdVal.toFixed(4));
    } else if (qtpVal > 0) {
      qs.set('amount_qtp', qtpVal.toFixed(8));
    }
    const resp = await rpcFetch('/api/commerce/stable-quote?' + qs.toString());
    const q = await resp.json();
    if (!resp.ok) throw new Error(q.error || `HTTP ${resp.status}`);
    q._asset = asset;
    state.lastStableQuote = q;
    if (usdVal > 0 && q.qtp_amount_atomic > 0) {
      document.getElementById('pos-amount').value = (q.qtp_amount_atomic / ATOMIC_PER_QTP).toFixed(8).replace(/\.?0+$/, '');
      updatePOSHedgePreview();
    }
    if (msgEl) {
      const rateNum = q.effective_rate || q.effective_rate_usd;
      const ccySym = asset === 'EURC' ? '€' : '$';
      const srcLabel = q.rate_source === 'LIVE_P2P_HTLC_ORDERBOOK'
        ? `Exact-Out Solver (${escapeHtml(q.best_p2p_offer?.maker_label || 'Maker')}) @ ${ccySym}${escapeHtml(rateNum)}/QTP`
        : (q.oracle_twap_micro_usd > 0 && asset !== 'EURC'
          ? `BFT 2/3 TWAP ${escapeHtml(q.oracle_twap_usd)}/QTP (${q.open_p2p_offers_count} open ${escapeHtml(asset)} solvers)`
          : `No open ${escapeHtml(asset)} BUY_QTP solver yet (${q.open_p2p_offers_count} offers) — post a ${escapeHtml(asset)} solver quote or enter QTP directly.`);
      const estLine = Number(q.estimated_stable_amount || 0) > 0
        ? ` → ${escapeHtml(q.qtp_amount_qtp)} ⇄ <strong>Exact ${escapeHtml(q.estimated_stable_amount)} ${escapeHtml(asset)}</strong>`
        : '';
      const spreadWarn = q.spread_warning
        ? ` <span style="color:var(--amber);font-weight:700;">⚠ High spread ${(Number(q.spread_bps || 0) / 100).toFixed(2)}% (&gt;1.5%)</span>`
        : (q.spread_bps > 0 ? ` · Spread ${(Number(q.spread_bps) / 100).toFixed(2)}%` : '');
      const expiryTag = q.quote_expires_height ? ` · Expires #${Number(q.quote_expires_height).toLocaleString()} (60s)` : '';
      const policyTag = ` · Refunds fixed in ${escapeHtml(q.refund_asset || asset)} · Zero Custody`;
      msgEl.innerHTML = `<span style="color:var(--emerald);">✓ ${srcLabel}${estLine}${spreadWarn}${expiryTag}${policyTag}</span>`;
    }
  } catch (e) {
    if (msgEl) msgEl.innerHTML = `<span style="color:var(--rose);">✗ ${escapeHtml(e.message)}</span>`;
  }
}

function launchStablecoinSettlementFromPOS() {
  const asset = (state.posActive && state.posActive.hedgeAsset) || (document.getElementById('pos-stable-asset')?.value || 'USDC').trim();
  const confirmedAtomic = (state.posActive && state.posActive.confirmedAtomic) ? state.posActive.confirmedAtomic : 0;
  const hedgeAtomic = (state.posActive && state.posActive.hedgeAtomic > 0) ? state.posActive.hedgeAtomic : confirmedAtomic;
  state.quickSwapSide = 'SELL_QTP';
  const qsAsset = document.getElementById('qs-asset');
  if (qsAsset) qsAsset.value = asset;
  if (hedgeAtomic > 0) {
    const qsAmt = document.getElementById('qs-amount-qtp');
    if (qsAmt) qsAmt.value = (hedgeAtomic / ATOMIC_PER_QTP).toFixed(4).replace(/\.?0+$/, '');
  }
  switchTab('swap');
  setSwapUiMode('quick');
  const assetFilter = document.getElementById('ob-filter-asset');
  if (assetFilter) assetFilter.value = asset;
  updateQuickSwapQuote();
  refreshSwapTabAll();
  const qtpStr = hedgeAtomic > 0 ? formatQTP(hedgeAtomic) : 'your POS balance';
  showToast(`💵 Ready to settle ${qtpStr} to zero-custody ${asset} via P2P HTLC!`);
}

// ---------- Phase 10.5A: Short PQ Pointers (qtp1s...), @handles, Invoices, Refund Pointers, Contacts & Camera QR ----------
function extractRefundPointerJS(memo) {
  const m = String(memo || '');
  const idx = m.lastIndexOf('|r:');
  if (idx < 0) return { hasRefund: false, pointer: '', cleanMemo: m };
  const cand = m.slice(idx + 3).trim().slice(0, 69).toLowerCase();
  if (!/^qtp1s[0-9a-f]{64}$/.test(cand)) return { hasRefund: false, pointer: '', cleanMemo: m };
  return { hasRefund: true, pointer: cand, cleanMemo: m.slice(0, idx).trim() };
}

function startOneClickRefund(refundPtr, amountAtomic, cleanMemo) {
  if (!state.wallet) return;
  document.getElementById('send-to').value = refundPtr;
  if (amountAtomic > 0) {
    document.getElementById('send-amount').value = (amountAtomic / ATOMIC_PER_QTP).toFixed(8).replace(/\.?0+$/, '');
  }
  document.getElementById('send-memo').value = (`Refund: ${cleanMemo || 'Order'}`).slice(0, 120);
  const refChk = document.getElementById('send-include-refund');
  if (refChk) refChk.checked = false;
  switchTab('send');
  liveValidateRecipient();
  updateSendSplitPreview();
  showToast('↩ Buyer refund pointer loaded (SHA3-256 verifying via directory)…');
}

async function refreshMyDirectoryStatus() {
  if (!state.wallet || !state.wallet.short_pointer || state.offlineEmbedded) return;
  const pill = document.getElementById('dir-reg-pill');
  const msg = document.getElementById('dir-reg-msg');
  try {
    const resp = await rpcFetch(`/api/directory/resolve?q=${encodeURIComponent(state.wallet.short_pointer)}`);
    if (resp.ok) {
      const rec = await resp.json();
      const chk = wasmCall('verifyShortPointer', state.wallet.short_pointer, rec.address || '');
      if (chk.valid) {
        state.myDirRegistered = true;
        state.myDirHandle = rec.handle || '';
        state.myDirLabel = rec.label || '';
        if (pill) {
          pill.className = 'pill pill-emerald';
          pill.textContent = rec.handle ? `✓ @${rec.handle} Active` : '✓ Short QR Active';
        }
        const hInp = document.getElementById('dir-handle-input');
        const lInp = document.getElementById('dir-label-input');
        if (hInp && rec.handle && !hInp.value) hInp.value = `@${rec.handle}`;
        if (lInp && rec.label && !lInp.value) lInp.value = rec.label;
        if (msg) msg.innerHTML = `<span style="color:var(--emerald);">✓ Confirmed on BFT consensus${rec.handle ? ` as <strong>@${escapeHtml(rec.handle)}</strong>` : ''} (Block #${Number(rec.updated_height || rec.registered_height || 0).toLocaleString()}).</span>`;
        document.getElementById('pos-qr-reg-warn')?.classList.add('hidden');
        updatePaymentURI();
        return;
      }
    }
    state.myDirRegistered = false;
    if (pill) {
      pill.className = 'pill pill-amber';
      pill.textContent = 'Not Registered Yet';
    }
    if (msg) msg.textContent = 'Click "Register Short QR / @handle On-Chain" once (free ML-DSA-87 signature) so PayPay-style QR scans resolve your 3,210-char PQ address automatically.';
  } catch (_) {}
}

async function doRegisterDirectoryHandle() {
  const btn = document.getElementById('btn-dir-register');
  const msg = document.getElementById('dir-reg-msg');
  if (!state.wallet) return;
  try {
    const handle = (document.getElementById('dir-handle-input')?.value || '').trim();
    const label = (document.getElementById('dir-label-input')?.value || '').trim();
    if (btn) { btn.disabled = true; btn.textContent = 'Signing ML-DSA-87…'; }
    const signed = wasmCall('signDirectoryRegister', state.wallet.seed_hex, handle, label);
    const resp = await rpcFetch('/api/directory/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    state.myDirRegistered = true;
    if (data.handle) state.myDirHandle = data.handle;
    if (label) state.myDirLabel = label;
    const pill = document.getElementById('dir-reg-pill');
    if (pill) {
      pill.className = 'pill pill-emerald';
      pill.textContent = state.myDirHandle ? `✓ @${state.myDirHandle} Active` : '✓ Short QR Active';
    }
    if (msg) msg.innerHTML = `<span style="color:var(--emerald);">✓ Registered${state.myDirHandle ? ` <strong>@${escapeHtml(state.myDirHandle)}</strong>` : ''} &amp; broadcast via BFT consensus (${escapeHtml(data.pointer || signed.pointer)}).</span>`;
    document.getElementById('pos-qr-reg-warn')?.classList.add('hidden');
    updatePaymentURI();
    showToast(state.myDirHandle ? `@${state.myDirHandle} & Short QR registered on-chain!` : '69-char Short QR pointer registered on-chain!');
    setTimeout(() => refreshMyDirectoryStatus(), 5500);
  } catch (e) {
    if (msg) msg.innerHTML = `<span style="color:var(--rose);">✗ ${escapeHtml(e.message)}</span>`;
    showToast('Directory registration failed: ' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '⚡ Register Short QR / @handle On-Chain'; }
  }
}

function isDomainAddressJS(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s.startsWith('@') || s.startsWith('qtp1s') || s.startsWith('qtpzk1') || s.startsWith('qtpinv1')) return false;
  const parts = s.split('@');
  if (parts.length !== 2) return false;
  const [user, dom] = parts;
  if (!/^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/.test(user) || user.includes('..')) return false;
  if (!dom || dom.length > 253 || dom === 'localhost' || /\.(localhost|local|internal|arpa)$/.test(dom)) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(dom)) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z][a-z0-9-]{1,62}$/.test(dom);
}

async function resolveDirectoryTargetZeroTrust(rawTarget) {
  const q = String(rawTarget || '').trim();
  if (!q) throw new Error('Recipient is required');
  if (q.startsWith('qtpzk1')) {
    const v = wasmCall('validateAddress', q);
    if (!v.valid) throw new Error(v.reason || 'Invalid qtpzk1 address');
    return { query: q, address: q, pointer: wasmCall('computeShortPointer', q).pointer, handle: '', label: '' };
  }
  if (isDomainAddressJS(q)) {
    const norm = q.toLowerCase();
    const at = norm.indexOf('@');
    const user = norm.slice(0, at);
    const domain = norm.slice(at + 1);
    const resp = await fetch(`https://${domain}/.well-known/quantapay.json`, {
      headers: { 'Accept': 'application/json' },
      referrerPolicy: 'no-referrer',
    });
    if (!resp.ok) {
      throw new Error(`Failed to fetch https://${domain}/.well-known/quantapay.json (HTTP ${resp.status})`);
    }
    const doc = await resp.json().catch(() => null);
    if (!doc || typeof doc.names !== 'object' || !doc.names) {
      throw new Error(`Invalid /.well-known/quantapay.json format from ${domain}`);
    }
    if (doc.domain && String(doc.domain).trim().toLowerCase() !== domain) {
      throw new Error(`SECURITY ALERT — domain mismatch (${doc.domain} != ${domain})`);
    }
    let rec = doc.names[user];
    let verifyId = norm;
    if (!rec && doc.names._default) {
      rec = doc.names._default;
      verifyId = `_default@${domain}`;
    }
    if (!rec) {
      throw new Error(`Address "${norm}" not listed in ${domain}/.well-known/quantapay.json`);
    }
    const ver = wasmCall('verifyDomainRecord', JSON.stringify(rec), verifyId);
    if (!ver.valid) {
      throw new Error(`SECURITY ALERT — ML-DSA-87 verification failed for ${norm}: ${ver.reason || 'invalid signature'}`);
    }
    return {
      query: norm,
      address: ver.address,
      pointer: ver.pointer || '',
      handle: norm,
      label: ver.label || '',
    };
  }
  const isPtr = /^qtp1s[0-9a-f]{64}$/i.test(q);
  const isHandle = /^@[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/i.test(q);
  if (!isPtr && !isHandle) {
    throw new Error('Recipient must be a pay@shop.tld domain address, qtpzk1... address, 69-char qtp1s... pointer, or @handle');
  }
  const resp = await rpcFetch(`/api/directory/resolve?q=${encodeURIComponent(q)}`);
  const rec = await resp.json().catch(() => ({}));
  if (!resp.ok || !rec.address) {
    throw new Error(rec.error || `Directory entry "${q}" not found on-chain`);
  }
  if (isPtr) {
    const chk = wasmCall('verifyShortPointer', q.toLowerCase(), rec.address);
    if (!chk.valid) {
      throw new Error(`SECURITY ALERT — RPC returned mismatched address for ${q}: ${chk.reason}`);
    }
  } else {
    const wantHandle = q.slice(1).toLowerCase();
    if ((rec.handle || '').toLowerCase() !== wantHandle) {
      throw new Error(`SECURITY ALERT — RPC returned handle @${rec.handle || '?'} instead of @${wantHandle}`);
    }
    const chk = wasmCall('verifyShortPointer', rec.pointer || '', rec.address);
    if (!chk.valid) {
      throw new Error(`SECURITY ALERT — invalid short pointer checksum for @${wantHandle}`);
    }
  }
  return {
    query: q,
    address: rec.address,
    pointer: rec.pointer || '',
    handle: rec.handle || '',
    label: rec.label || '',
  };
}

function doBuildStatelessInvoice() {
  const errEl = document.getElementById('inv-error');
  const outEl = document.getElementById('inv-output');
  errEl.classList.add('hidden');
  try {
    if (!state.wallet) throw new Error('Unlock wallet first');
    const to = state.myDirHandle ? `@${state.myDirHandle}` : (state.wallet.short_pointer || state.wallet.address);
    const title = (document.getElementById('inv-title')?.value || '').trim();
    const merchant = (document.getElementById('inv-merchant')?.value || state.myDirLabel || '').trim();
    const amtFloat = parseFloat(document.getElementById('inv-amount')?.value || '0');
    const amountAtomic = amtFloat > 0 ? Math.round(amtFloat * ATOMIC_PER_QTP) : 0;
    const splitWays = Math.max(1, Math.min(100, parseInt(document.getElementById('inv-split')?.value || '1', 10) || 1));
    const fiatCcy = (document.getElementById('inv-fiat-ccy')?.value || '').trim();
    const fiatAmt = (document.getElementById('inv-fiat-amt')?.value || '').trim();
    const expSec = parseInt(document.getElementById('inv-expires')?.value || '0', 10) || 0;
    const expiresUnix = expSec > 0 ? Math.floor(Date.now() / 1000) + expSec : 0;

    const payload = {
      v: 1,
      to,
      title,
      merchant,
      amount: amountAtomic,
      split_ways: splitWays > 1 ? splitWays : 0,
      fiat_ccy: fiatCcy,
      fiat_amt: fiatAmt,
      expires_unix: expiresUnix,
    };
    const res = wasmCall('encodeInvoice', JSON.stringify(payload));
    const baseOrigin = window.location.protocol.startsWith('http')
      ? `${window.location.origin}${window.location.pathname}`
      : 'https://wallet.quantapay.org/';
    const invUrl = `${baseOrigin}#invoice=${encodeURIComponent(res.invoice_code)}`;
    state.lastInvoiceCode = res.invoice_code;
    state.lastInvoiceUrl = invUrl;

    document.getElementById('inv-summary').innerHTML =
      `<strong>${escapeHtml(title || 'Payment Request')}</strong> (${escapeHtml(res.id)})<br/>` +
      `To: <span class="mono">${escapeHtml(to.length > 26 ? to.slice(0, 22) + '…' : to)}</span>` +
      (amountAtomic > 0 ? ` · Total: <strong style="color:var(--emerald);">${formatQTP(amountAtomic)}</strong>` : '') +
      (splitWays > 1 ? ` · <strong>Split ${splitWays} ways → ${escapeHtml(res.per_person_qtp)} / person</strong>` : '') +
      (fiatCcy && fiatAmt ? ` · Ref: ${escapeHtml(fiatAmt)} ${escapeHtml(fiatCcy)}` : '');
    document.getElementById('inv-url-box').textContent = invUrl;
    const qrBox = document.getElementById('inv-qr-box');
    if (qrBox && window.QuantaPayQR) {
      window.QuantaPayQR.renderInto(qrBox, invUrl, 176);
    }
    outEl.classList.remove('hidden');
    showToast('Stateless qtpinv1... invoice & QR generated!');
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  }
}

function loadContacts() {
  try { return JSON.parse(localStorage.getItem(CONTACTS_STORAGE_KEY) || '[]') || []; } catch { return []; }
}

function renderContactsSelect() {
  const sel = document.getElementById('send-contacts-select');
  if (!sel) return;
  const list = loadContacts();
  sel.innerHTML = '<option value="">📒 Contacts (' + list.length + ')</option>' +
    list.map((c, i) => `<option value="${i}">${escapeHtml(c.name)} (${escapeHtml(c.target.slice(0, 14))}${c.target.length > 14 ? '…' : ''})</option>`).join('');
}

function pickSavedContact(idxStr) {
  if (idxStr === '') return;
  const list = loadContacts();
  const c = list[parseInt(idxStr, 10)];
  if (!c) return;
  document.getElementById('send-to').value = c.target;
  liveValidateRecipient();
  showToast(`Selected contact: ${c.name}`);
}

function saveCurrentRecipientAsContact() {
  const target = (document.getElementById('send-to')?.value || '').trim();
  if (!target) { showToast('Enter a recipient (@handle, qtp1s..., or qtpzk1...) first.'); return; }
  const defaultName = (state.resolvedRecipient && (state.resolvedRecipient.label || (state.resolvedRecipient.handle ? '@' + state.resolvedRecipient.handle : ''))) || '';
  const name = prompt('Contact nickname (stored locally in this browser only):', defaultName);
  if (!name || !name.trim()) return;
  const list = loadContacts().filter(c => c.target !== target);
  list.unshift({ name: name.trim().slice(0, 40), target });
  localStorage.setItem(CONTACTS_STORAGE_KEY, JSON.stringify(list.slice(0, 50)));
  renderContactsSelect();
  showToast(`Saved "${name.trim()}" to local contacts!`);
}

async function openQRScanner() {
  const modal = document.getElementById('qr-scanner-modal');
  const video = document.getElementById('qr-scanner-video');
  const status = document.getElementById('qr-scanner-status');
  if (!modal || !video) return;
  modal.classList.remove('hidden');
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    status.textContent = 'Live camera unavailable here. Upload a QR screenshot or paste the URI below.';
    return;
  }
  if (typeof window.BarcodeDetector === 'undefined') {
    status.textContent = 'Live camera QR decoding requires Chrome/Edge/Android BarcodeDetector. Paste the QR link below or open the QuantaPay Pay Link with your phone camera.';
    return;
  }
  try {
    status.textContent = 'Requesting camera permission…';
    const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
    state.qrStream = stream;
    video.srcObject = stream;
    await video.play();
    const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
    status.textContent = 'Scanning… point camera at a QuantaPay QR code.';
    const scanFrame = async () => {
      if (!state.qrStream) return;
      try {
        const codes = await detector.detect(video);
        if (codes && codes.length > 0 && codes[0].rawValue) {
          const raw = String(codes[0].rawValue).trim();
          closeQRScanner();
          handleScannedOrLinkedPaymentPayload(raw);
          showToast('✓ QR Code scanned!');
          return;
        }
      } catch (_) {}
      state.qrScanRaf = requestAnimationFrame(scanFrame);
    };
    state.qrScanRaf = requestAnimationFrame(scanFrame);
  } catch (e) {
    status.textContent = 'Camera error: ' + e.message;
  }
}

function closeQRScanner() {
  if (state.qrScanRaf) { cancelAnimationFrame(state.qrScanRaf); state.qrScanRaf = null; }
  if (state.qrStream) {
    state.qrStream.getTracks().forEach(t => { try { t.stop(); } catch (_) {} });
    state.qrStream = null;
  }
  const video = document.getElementById('qr-scanner-video');
  if (video) video.srcObject = null;
  document.getElementById('qr-scanner-modal')?.classList.add('hidden');
}

function triggerQRImagePicker() {
  document.getElementById('qr-file-input')?.click();
}

async function decodeQRImageFile(input) {
  const file = input && input.files && input.files[0];
  if (!file) return;
  const status = document.getElementById('qr-scanner-status');
  try {
    if (typeof window.BarcodeDetector === 'undefined' || typeof createImageBitmap !== 'function') {
      if (status) status.textContent = 'Image QR decoding requires Chrome/Edge/Android BarcodeDetector. Paste the payment URI below instead.';
      document.getElementById('qr-manual-input')?.focus();
      return;
    }
    const bitmap = await createImageBitmap(file);
    try {
      const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      const codes = await detector.detect(bitmap);
      if (codes && codes.length > 0 && codes[0].rawValue) {
        const raw = String(codes[0].rawValue).trim();
        closeQRScanner();
        handleScannedOrLinkedPaymentPayload(raw);
        showToast('✓ QR code decoded from image!');
        return;
      }
      if (status) status.textContent = 'No QR code detected in that image. Try cropping closer or paste the payment URI below.';
    } finally {
      if (typeof bitmap.close === 'function') bitmap.close();
    }
  } catch (e) {
    if (status) status.textContent = 'Could not decode QR image: ' + e.message;
  } finally {
    input.value = '';
  }
}

function applyManualQRPayload() {
  const inp = document.getElementById('qr-manual-input');
  const val = (inp ? inp.value : '').trim();
  if (!val) {
    showToast('Paste a quantapay: URI, pay@domain.com, @handle, or qtpinv1... code first.');
    return;
  }
  if (inp) inp.value = '';
  closeQRScanner();
  handleScannedOrLinkedPaymentPayload(val);
  showToast('✓ Payment payload applied!');
}

function applyInvoiceObjectToSend(inv, perPersonAtomic, expired, isCheckout, checkoutOrigin) {
  const banner = document.getElementById('send-invoice-banner');
  state.activeCheckout = isCheckout ? {
    id: inv.id || '',
    to: inv.to || '',
    title: inv.title || '',
    merchant: inv.merchant || '',
    amount: perPersonAtomic || inv.amount || 0,
    origin: checkoutOrigin || '',
  } : null;

  document.getElementById('send-to').value = inv.to || '';
  const amtToPay = perPersonAtomic || inv.amount || 0;
  if (amtToPay > 0) {
    document.getElementById('send-amount').value = (amtToPay / ATOMIC_PER_QTP).toFixed(8).replace(/\.?0+$/, '');
  }
  const memoParts = [];
  if (inv.title) memoParts.push(inv.title);
  if (inv.id) memoParts.push(`[${inv.id}]`);
  if (memoParts.length > 0) {
    document.getElementById('send-memo').value = memoParts.join(' ').slice(0, 120);
  }
  if (banner) {
    const fiatTxt = (inv.fiat_ccy && inv.fiat_amt) ? ` (≈ ${escapeHtml(inv.fiat_amt)} ${escapeHtml(inv.fiat_ccy)})` : '';
    const splitTxt = inv.split_ways > 1 ? ` · <strong>Split ${inv.split_ways} ways → ${formatQTP(amtToPay)} / person</strong>` : '';
    const expWarn = expired ? ' <strong style="color:var(--rose);">[EXPIRED INVOICE]</strong>' : '';
    banner.innerHTML =
      `<strong>${isCheckout ? '🛒 Web Checkout Request' : '🧾 Stateless QuantaPay Invoice'}:</strong> ` +
      `${escapeHtml(inv.merchant ? inv.merchant + ' — ' : '')}${escapeHtml(inv.title || inv.id || 'Payment')}` +
      `${amtToPay > 0 ? ` · <strong>${formatQTP(amtToPay)}</strong>${fiatTxt}` : ''}${splitTxt}${expWarn}`;
    banner.classList.remove('hidden');
  }
  switchTab('send');
  liveValidateRecipient();
  updateSendSplitPreview();
}

function handleScannedOrLinkedPaymentPayload(raw) {
  let s = String(raw || '').trim();
  if (!s) return;
  if (s.toLowerCase().startsWith('mailto:')) {
    s = s.slice(7).split('?')[0].trim();
  }
  if (s.includes('#invoice=') || s.startsWith('qtpinv1')) {
    try {
      const parsed = wasmCall('parseInvoice', s);
      applyInvoiceObjectToSend(parsed.invoice, parsed.per_person_atomic, parsed.expired, false, '');
      return;
    } catch (e) {
      showToast('Invoice parse error: ' + e.message);
    }
  }
  if (s.includes('#pay=')) {
    const idx = s.indexOf('#pay=');
    const uri = decodeURIComponent(s.slice(idx + 5));
    document.getElementById('send-to').value = uri;
    switchTab('send');
    liveValidateRecipient();
    return;
  }
  document.getElementById('send-to').value = s;
  switchTab('send');
  liveValidateRecipient();
}

// ---------- Payment Request URI & Deep-Link Helpers ----------
function updatePaymentURI() {
  if (!state.wallet) return;
  const box = document.getElementById('wallet-uri-box');
  const qrBox = document.getElementById('overview-qr-box');
  const qrCap = document.getElementById('overview-qr-caption');
  try {
    const amtRaw = (document.getElementById('req-amount')?.value || '').trim();
    const memo = document.getElementById('req-memo')?.value || '';
    let amountAtomicStr = '';
    if (amtRaw !== '') {
      const amtFloat = parseFloat(amtRaw);
      if (amtFloat > 0) amountAtomicStr = String(Math.round(amtFloat * ATOMIC_PER_QTP));
    }
    const shortTarget = state.myDirHandle ? `@${state.myDirHandle}` : (state.wallet.short_pointer || state.wallet.address);
    const shortRes = wasmCall('formatPaymentURI', shortTarget, amountAtomicStr, memo);
    state.lastPaymentURI = shortRes.uri;
    if (box) box.textContent = shortRes.uri;
    if (qrBox && window.QuantaPayQR && (shortTarget.startsWith('qtp1s') || shortTarget.startsWith('@'))) {
      window.QuantaPayQR.renderInto(qrBox, shortRes.uri, 184);
      if (qrCap) {
        qrCap.textContent = state.myDirHandle
          ? `Pay @${state.myDirHandle}${amtRaw ? ' · ' + amtRaw + ' QTP' : ''}`
          : `Fast PQ QR (${shortTarget.slice(0, 12)}…)`;
      }
    }
  } catch (e) {
    state.lastPaymentURI = `quantapay:${state.wallet.address}`;
    if (box) box.textContent = `URI error: ${e.message}`;
  }
}

function copyPaymentURI() {
  updatePaymentURI();
  copyText(state.lastPaymentURI, 'quantapay: Payment Request URI copied!');
}

function copyPaymentShareURL() {
  updatePaymentURI();
  const baseOrigin = window.location.protocol.startsWith('http')
    ? `${window.location.origin}${window.location.pathname}`
    : 'https://wallet.quantapay.org/';
  const shareUrl = `${baseOrigin}#pay=${encodeURIComponent(state.lastPaymentURI)}`;
  copyText(shareUrl, 'Shareable Web Pay Link copied!');
}

function applyPendingDeepLinkPayment() {
  try {
    const hash = window.location.hash || '';
    if (hash.startsWith('#checkout=')) {
      const rawB64 = decodeURIComponent(hash.slice('#checkout='.length)).replace(/-/g, '+').replace(/_/g, '/');
      const padded = rawB64 + '='.repeat((4 - (rawB64.length % 4)) % 4);
      const bin = atob(padded);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const obj = JSON.parse(new TextDecoder().decode(bytes));
      if (obj && obj.to) {
        applyInvoiceObjectToSend(obj, Number(obj.amount || 0), false, true, obj.origin || '');
        return;
      }
    }
    if (hash.startsWith('#invoice=')) {
      const code = decodeURIComponent(hash.slice('#invoice='.length));
      const parsed = wasmCall('parseInvoice', code);
      applyInvoiceObjectToSend(parsed.invoice, parsed.per_person_atomic, parsed.expired, false, '');
      return;
    }
    let rawUri = '';
    if (hash.startsWith('#pay=')) {
      rawUri = decodeURIComponent(hash.slice(5));
    } else {
      const params = new URLSearchParams(window.location.search);
      if (params.get('pay')) rawUri = params.get('pay');
    }
    if (rawUri && rawUri.toLowerCase().startsWith('quantapay:')) {
      document.getElementById('send-to').value = rawUri;
      switchTab('send');
      liveValidateRecipient();
      return;
    }
    if (hash === '#tab=send' || hash === '#tab=pos' || hash === '#tab=vault' || hash === '#tab=swap' || hash === '#tab=recovery' || hash === '#tab=audit' || hash === '#tab=security') {
      switchTab(hash.slice('#tab='.length));
    }
  } catch (_) {}
}

// ---------- Read-Only Viewing Key Audit & Payment Proof Verification ----------
function toggleViewingKeyReveal() {
  const box = document.getElementById('wallet-vk-box');
  const warn = document.getElementById('wallet-vk-hidden');
  const btn = document.getElementById('btn-toggle-vk');
  const hiddenNow = box.classList.contains('hidden');
  box.classList.toggle('hidden', !hiddenNow);
  warn.classList.toggle('hidden', hiddenNow);
  btn.textContent = hiddenNow ? 'Hide Viewing Key' : 'Reveal Viewing Key';
}

function fillOwnViewingKeyForAudit() {
  if (!state.wallet || !state.wallet.viewing_key) return;
  document.getElementById('audit-vk-input').value = state.wallet.viewing_key;
}

async function doAuditViewingKey() {
  const errEl = document.getElementById('audit-vk-error');
  const sumEl = document.getElementById('audit-vk-summary');
  const wrap = document.getElementById('audit-vk-table-wrap');
  const tbody = document.getElementById('audit-vk-tbody');
  const btn = document.getElementById('btn-audit-vk');
  errEl.classList.add('hidden');
  sumEl.classList.add('hidden');
  wrap.classList.add('hidden');

  try {
    const vk = document.getElementById('audit-vk-input').value.trim();
    if (!vk) throw new Error('Paste a qtpvk1... read-only Viewing Key first');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Auditing chain outputs…';

    const base = state.rpcUrl.replace(/\/+$/, '');
    let since = 0;
    let preferCompact = true;
    let totalScanned = 0;
    let totalAtomic = 0;
    let ownerPK = '';
    const notes = [];

    while (true) {
      const page = await fetchOneOutputPage(base, since, preferCompact);
      preferCompact = page.usedCompact;
      const items = page.items;
      if (items.length === 0) break;

      for (let off = 0; off < items.length; off += WASM_SCAN_SLICE_SIZE) {
        const slice = items.slice(off, off + WASM_SCAN_SLICE_SIZE);
        const res = await wasmCallAsync('auditWithViewingKey', vk, JSON.stringify(slice));
        if (!ownerPK && res.owner_pk) ownerPK = res.owner_pk;
        totalScanned += slice.length;
        totalAtomic += (res.total_atomic || 0);
        if (Array.isArray(res.notes)) notes.push(...res.notes);
        btn.innerHTML = `<span class="spinner"></span> Auditing ${totalScanned.toLocaleString()} outputs (${notes.length} found)…`;
        await yieldToUI();
      }
      since = page.nextSince > since ? page.nextSince : since + items.length;
      if (!page.hasMore) break;
    }

    sumEl.innerHTML = `
      <strong>Read-Only Audit Complete (Zero SpendKey Used)</strong><br/>
      <span class="mono" style="font-size:12.5px;">
        Owner PK: ${escapeHtml((ownerPK || '').slice(0, 20))}… · Scanned: ${totalScanned.toLocaleString()} outputs ·
        Found: <strong>${notes.length.toLocaleString()}</strong> incoming notes ·
        Total Received: <strong style="color:var(--emerald);">${escapeHtml(formatQTP(totalAtomic))}</strong>
      </span>
    `;
    sumEl.classList.remove('hidden');

    if (notes.length > 0) {
      tbody.innerHTML = notes.slice().reverse().slice(0, 200).map(n => `
        <tr>
          <td class="mono">#${n.block_height}</td>
          <td class="mono">#${n.leaf_index}</td>
          <td class="mono" style="color:var(--emerald);font-weight:600;">${escapeHtml(n.value_qtp)}</td>
          <td>${escapeHtml(n.memo || '—')}</td>
          <td class="mono muted">${escapeHtml(String(n.commitment).slice(0, 16))}…</td>
        </tr>
      `).join('');
      wrap.classList.remove('hidden');
    }
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan Chain with Viewing Key';
  }
}

async function doVerifyPaymentProof() {
  const errEl = document.getElementById('verify-pp-error');
  const resEl = document.getElementById('verify-pp-result');
  const btn = document.getElementById('btn-verify-pp');
  errEl.classList.add('hidden');
  resEl.classList.add('hidden');

  try {
    const proofStr = document.getElementById('verify-pp-input').value.trim();
    const expectedAddr = document.getElementById('verify-pp-addr').value.trim();
    if (!proofStr) throw new Error('Paste a qtppayproof1... receipt string');

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Verifying Poseidon Commitment & On-Chain Status…';

    // 1. Offline local cryptographic verification inside WASM (trustless Poseidon commitment opening)
    const localRes = wasmCall('verifyPaymentProof', proofStr, expectedAddr);

    // 2. Live on-chain confirmation check via RPC POST /api/proof/verify
    let chainStatus = 'Offline WASM Verified (RPC check skipped)';
    let recipientVerified = Boolean(expectedAddr);
    let recipientWarning = '';
    try {
      const resp = await rpcFetch(`/api/proof/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payment_proof: proofStr, expected_address: expectedAddr }),
      });
      if (resp.ok) {
        const chainData = await resp.json();
        if (!chainData.valid) {
          throw new Error(chainData.error || 'On-chain proof verification rejected');
        }
        recipientVerified = Boolean(chainData.recipient_verified);
        if (chainData.warning) recipientWarning = chainData.warning;
        if (chainData.confirmed_on_chain) {
          chainStatus = `✓ CONFIRMED ON-CHAIN (Block #${chainData.block_height}, Leaf #${chainData.leaf_index})`;
        } else {
          chainStatus = '⏳ Valid Cryptographic Proof (Pending confirmation / not yet in block)';
        }
      }
    } catch (rpcErr) {
      if (rpcErr.message && rpcErr.message.includes('rejected')) throw rpcErr;
      chainStatus = `✓ Local WASM Poseidon Opening Verified (RPC unreachable: ${rpcErr.message})`;
    }
    if (!recipientVerified && !recipientWarning) {
      recipientWarning = 'No Expected Recipient Address supplied — verify the OwnerPK matches your wallet address to prevent recipient-substitution spoofing.';
    }

    const warnHtml = recipientWarning
      ? `<div style="margin-top:8px; padding:7px 10px; border-radius:8px; background:rgba(245,158,11,0.14); border:1px solid rgba(245,158,11,0.45); color:var(--amber); font-size:12px;">⚠ ${escapeHtml(recipientWarning)}</div>`
      : '';
    resEl.innerHTML = `
      <strong>Payment Proof Cryptographically Verified!</strong><br/>
      <span class="mono" style="font-size:12.5px;">
        Status: <strong>${escapeHtml(chainStatus)}</strong><br/>
        Recipient Binding: <strong style="color:${recipientVerified ? 'var(--emerald)' : 'var(--amber)'};">${recipientVerified ? '✓ VERIFIED AGAINST EXPECTED ADDRESS' : 'NOT VERIFIED'}</strong><br/>
        Proven Amount: <strong style="color:var(--emerald);">${escapeHtml(localRes.value_qtp)}</strong><br/>
        Memo: ${escapeHtml(localRes.memo || '—')}<br/>
        Recipient OwnerPK: ${escapeHtml(localRes.recipient_owner_pk.slice(0, 24))}…<br/>
        Poseidon Commitment: ${escapeHtml(localRes.commitment.slice(0, 24))}…
      </span>
      ${warnHtml}
    `;
    resEl.classList.remove('hidden');
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Verify Payment Proof (WASM + On-Chain)';
  }
}

// ---------- Send Private Transaction (Light-Client Merkle Path + 128-bit zk-STARK) ----------
let recipientResolveSeq = 0;
function liveValidateRecipient() {
  const box = document.getElementById('send-to');
  const val = box.value.trim();
  const status = document.getElementById('send-to-status');
  state.resolvedRecipient = null;
  if (!val) {
    status.textContent = '';
    return;
  }
  try {
    if (val.startsWith('qtpinv1') || val.includes('#invoice=')) {
      const parsed = wasmCall('parseInvoice', val);
      applyInvoiceObjectToSend(parsed.invoice, parsed.per_person_atomic, parsed.expired, false, '');
      showToast('Stateless invoice auto-filled!');
      return;
    }
    if (val.toLowerCase().startsWith('quantapay:')) {
      const parsed = wasmCall('parsePaymentURI', val);
      box.value = parsed.address;
      if (parsed.amount_qtp) document.getElementById('send-amount').value = parsed.amount_qtp;
      if (parsed.memo) document.getElementById('send-memo').value = parsed.memo;
      updateSendSplitPreview();
      status.innerHTML = `<span style="color:var(--emerald);">✓ Parsed <span class="mono">quantapay:</span> Payment Request URI${parsed.amount_qtp ? ` (${escapeHtml(parsed.amount_qtp)} QTP)` : ''}${parsed.memo ? ` · Memo: "${escapeHtml(parsed.memo)}"` : ''}</span>`;
      showToast('Payment Request URI auto-filled!');
      if (parsed.address.startsWith('qtp1s') || parsed.address.startsWith('@') || isDomainAddressJS(parsed.address)) {
        setTimeout(() => liveValidateRecipient(), 0);
      }
      return;
    }
    if (/^qtp1s[0-9a-f]{64}$/i.test(val) || /^@[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/i.test(val) || isDomainAddressJS(val)) {
      const seq = ++recipientResolveSeq;
      const isDom = isDomainAddressJS(val);
      status.innerHTML = `<span style="color:var(--cyan);">Resolving <span class="mono">${escapeHtml(val)}</span> &amp; verifying ${isDom ? 'ML-DSA-87 + SHA3-256' : 'SHA3-256'} locally…</span>`;
      resolveDirectoryTargetZeroTrust(val).then((resolved) => {
        if (seq !== recipientResolveSeq) return;
        state.resolvedRecipient = resolved;
        const handleTxt = resolved.handle ? `<strong>${escapeHtml(resolved.handle.includes('@') ? resolved.handle : '@' + resolved.handle)}</strong> · ` : '';
        const labelTxt = resolved.label ? `${escapeHtml(resolved.label)} · ` : '';
        status.innerHTML = `<span style="color:var(--emerald);">✓ ${handleTxt}${labelTxt}${isDom ? 'ML-DSA-87 + ' : ''}SHA3-256 Verified PQ Stealth Address (<span class="mono">${escapeHtml(resolved.address.slice(0, 22))}…</span>)</span>`;
      }).catch((err) => {
        if (seq !== recipientResolveSeq) return;
        status.innerHTML = `<span style="color:var(--rose);">✗ ${escapeHtml(err.message)}</span>`;
      });
      return;
    }
    const res = wasmCall('validateAddress', val);
    if (res.valid) {
      status.innerHTML = '<span style="color:var(--emerald);">✓ Valid QuantaPay ML-KEM-1024 + ML-DSA-87 stealth address (SHA-3 checksum verified)</span>';
    } else {
      status.innerHTML = `<span style="color:var(--rose);">✗ ${escapeHtml(res.reason || 'Invalid address')}</span>`;
    }
  } catch (e) {
    status.innerHTML = `<span style="color:var(--rose);">✗ ${escapeHtml(e.message)}</span>`;
  }
}

// 6 inputs/tx fills the 8,192-row STARK bucket (6*1184 + 192 = 7,296 <= 8,192) for fast ~3s Worker proofs!
const MAX_NOTES_PER_CHUNK = 6;
const MAX_AUTO_SPLIT_CHUNKS = 50; // Up to 300 notes per single-click Auto-Split batch
const AUTO_CONSOLIDATE_MIN_NOTES = 12;
const AUTO_CONSOLIDATE_MAX_SESSION_TXS = 20; // Cap quiet background fee at <= 0.002 QTP/session

function getSpendableNotesJS() {
  const now = Date.now();
  for (const [leaf, exp] of state.pendingSpentLeaves.entries()) {
    if (exp <= now) state.pendingSpentLeaves.delete(leaf);
  }
  return (state.unspentNotes || []).filter(n => !state.pendingSpentLeaves.has(n.leaf_index));
}

function markNotesPendingSpentJS(notes, ttlMs = 45000) {
  const exp = Date.now() + ttlMs;
  for (const n of (notes || [])) {
    if (n && typeof n.leaf_index === 'number') state.pendingSpentLeaves.set(n.leaf_index, exp);
  }
}

function sameBucketMaxInputsJS(used, maxInputsPerTx) {
  if (used <= 1) return 1; // Keep everyday 1-note POS payments in the fast 2,048-row ~1.1s bucket
  const cap = used <= 3 ? 3 : 6;
  return Math.min(cap, maxInputsPerTx);
}

function planSplitPaymentJS(unspent, amountAtomic, feePerTx, maxInputsPerTx = MAX_NOTES_PER_CHUNK) {
  if (!(amountAtomic > 0)) return { error: 'Amount must be greater than 0' };
  const sorted = (unspent || [])
    .filter(n => n && n.value_atomic > 0)
    .slice()
    .sort((a, b) => (b.value_atomic - a.value_atomic) || (a.leaf_index - b.leaf_index));
  if (sorted.length === 0) return { error: 'No unspent shielded notes available' };

  const chunks = [];
  let remaining = amountAtomic;
  let totalFee = 0;
  let totalInputNotes = 0;
  let piggybackedNotes = 0;
  let cursor = 0;
  let tail = sorted.length - 1;

  while (remaining > 0) {
    if (cursor > tail) {
      return { error: `Insufficient shielded balance (short by ${formatQTP(remaining + feePerTx)} including split fees)` };
    }
    const notes = [];
    let inputSum = 0;
    while (cursor <= tail && notes.length < maxInputsPerTx) {
      const n = sorted[cursor++];
      notes.push(n);
      inputSum += n.value_atomic;
      if (inputSum >= remaining + feePerTx) break;
    }
    if (inputSum <= feePerTx) {
      return { error: `Remaining note sum (${formatQTP(inputSum)}) does not cover network fee (${formatQTP(feePerTx)})` };
    }
    // Zero-extra-fee Piggyback Dust-Sweeping: pack extra small tail notes into unused
    // slots of the SAME power-of-2 STARK trace bucket (0 extra fee, 0 extra proving rows)!
    if (inputSum >= remaining + feePerTx && notes.length >= 2) {
      const bucketCap = sameBucketMaxInputsJS(notes.length, maxInputsPerTx);
      while (notes.length < bucketCap && tail >= cursor) {
        const extra = sorted[tail--];
        notes.push(extra);
        inputSum += extra.value_atomic;
        piggybackedNotes++;
      }
    }
    let sendAmount, changeAmount;
    if (inputSum >= remaining + feePerTx) {
      sendAmount = remaining;
      changeAmount = inputSum - remaining - feePerTx;
      remaining = 0;
    } else {
      sendAmount = inputSum - feePerTx;
      changeAmount = 0;
      remaining -= sendAmount;
    }
    chunks.push({ notes, inputSum, sendAmount, changeAmount, fee: feePerTx });
    totalFee += feePerTx;
    totalInputNotes += notes.length;
  }
  return { chunks, totalSend: amountAtomic, totalFee, totalInputNotes, piggybackedNotes };
}

function planConsolidationJS(unspent, feePerTx, maxInputsPerTx = MAX_NOTES_PER_CHUNK, maxTxs = 10) {
  const sorted = (unspent || [])
    .filter(n => n && n.value_atomic > 0)
    .slice()
    .sort((a, b) => (b.value_atomic - a.value_atomic) || (a.leaf_index - b.leaf_index));
  if (sorted.length < 2) return { error: 'At least 2 unspent shielded notes are required to consolidate' };

  const chunks = [];
  let totalSend = 0;
  let totalFee = 0;
  let totalInputNotes = 0;
  let cursor = 0;

  while (chunks.length < maxTxs && cursor + 1 < sorted.length) {
    const notes = sorted.slice(cursor, cursor + maxInputsPerTx);
    cursor += notes.length;
    if (notes.length < 2) break;
    const inputSum = notes.reduce((acc, n) => acc + n.value_atomic, 0);
    if (inputSum <= feePerTx) continue;
    const sendAmount = inputSum - feePerTx;
    chunks.push({ notes, inputSum, sendAmount, changeAmount: 0, fee: feePerTx });
    totalSend += sendAmount;
    totalFee += feePerTx;
    totalInputNotes += notes.length;
  }
  if (chunks.length === 0) return { error: 'No consolidatable note groups exceeding transaction fee' };
  return { chunks, totalSend, totalFee, totalInputNotes };
}

function updateSendSplitPreview() {
  const box = document.getElementById('send-split-preview');
  if (!box) return;
  const amtFloat = parseFloat(document.getElementById('send-amount')?.value || '');
  const spendable = getSpendableNotesJS();
  if (!(amtFloat > 0) || !spendable || spendable.length === 0) {
    box.classList.add('hidden');
    return;
  }
  const amountAtomic = Math.round(amtFloat * ATOMIC_PER_QTP);
  const plan = planSplitPaymentJS(spendable, amountAtomic, state.minTxFee, MAX_NOTES_PER_CHUNK);
  if (plan.error) {
    box.classList.add('hidden');
    return;
  }
  const piggyTxt = plan.piggybackedNotes > 0
    ? ` · <span style="color:var(--emerald);">+${plan.piggybackedNotes} small note${plan.piggybackedNotes > 1 ? 's' : ''} auto-merged for free</span>`
    : '';
  if (plan.chunks.length === 1) {
    const n = plan.chunks[0].notes.length;
    box.innerHTML = `<strong>Single 128-bit zk-STARK Tx:</strong> uses <strong>${n}</strong> shielded note${n > 1 ? 's' : ''} · Fee: <span class="mono">${formatQTP(plan.totalFee)}</span>${piggyTxt}`;
    box.classList.remove('hidden');
  } else {
    const workers = Math.min(WASM_POOL_MAX, plan.chunks.length);
    box.innerHTML = `<strong>⚡ Auto-Split Multi-Tx Active (${workers}× Parallel Workers):</strong> ${formatQTP(amountAtomic)} spans <strong>${plan.totalInputNotes}</strong> notes → proves &amp; broadcasts <strong>${plan.chunks.length} disjoint 128-bit zk-STARK txs</strong> in parallel (${MAX_NOTES_PER_CHUNK} notes/tx · total fee: <span class="mono">${formatQTP(plan.totalFee)}</span>)${piggyTxt}.`;
    box.classList.remove('hidden');
  }
}

function fillMaxSend() {
  const sorted = getSpendableNotesJS().slice().sort((a, b) => b.value_atomic - a.value_atomic);
  const capNotes = MAX_AUTO_SPLIT_CHUNKS * MAX_NOTES_PER_CHUNK;
  const capped = sorted.slice(0, capNotes);
  const numChunks = Math.max(1, Math.ceil(capped.length / MAX_NOTES_PER_CHUNK));
  const sumAtomic = capped.reduce((acc, n) => acc + n.value_atomic, 0);
  const maxAtomic = Math.max(0, sumAtomic - numChunks * state.minTxFee);
  document.getElementById('send-amount').value = (maxAtomic / ATOMIC_PER_QTP).toFixed(8).replace(/\.?0+$/, '');
  updateSendSplitPreview();
  if (sorted.length > capNotes) {
    showToast(`Filled max Auto-Split batch (${capNotes} notes / ${numChunks} txs = ${formatQTP(maxAtomic)}). Use Consolidate to merge more!`);
  }
}

function setSendProgress(visible, text, pct) {
  const wrap = document.getElementById('send-progress-wrap');
  if (!wrap) return;
  wrap.classList.toggle('hidden', !visible);
  if (visible) {
    const c = Math.max(0, Math.min(100, Math.round(pct)));
    document.getElementById('send-progress-text').textContent = text;
    document.getElementById('send-progress-pct').textContent = `${c}%`;
    document.getElementById('send-progress-bar').style.width = `${c}%`;
  }
}

function cancelSendBatch() {
  state.sendCancelRequested = true;
  showToast('Stopping after the current proof finishes…');
}

function copyAllPaymentProofs() {
  const all = (state.lastPaymentProofs && state.lastPaymentProofs.length > 0)
    ? state.lastPaymentProofs.join('\n')
    : state.lastPaymentProof;
  copyText(all, `Copied ${state.lastPaymentProofs?.length || 1} Payment Proof receipt(s)!`);
}

async function fetchConsistentMerklePaths(base, notes) {
  const realLeaves = notes.map(n => Number(n.leaf_index));
  const maxReal = realLeaves.reduce((m, v) => Math.max(m, v), 0);
  const upperBound = Math.max(Number(state.scannedUntil || 0), maxReal + 1);
  const targetBatch = IS_MOBILE_OR_CONSTRAINED ? 8 : 16;
  const batchSet = new Set(realLeaves);
  if (upperBound > batchSet.size) {
    const randBuf = new Uint32Array(targetBatch * 4);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(randBuf);
    } else {
      for (let i = 0; i < randBuf.length; i++) randBuf[i] = Math.floor(Math.random() * 0xffffffff);
    }
    let ri = 0;
    while (batchSet.size < Math.min(targetBatch, upperBound) && ri < randBuf.length) {
      batchSet.add(randBuf[ri++] % upperBound);
    }
  }
  const leavesParam = Array.from(batchSet).sort((a, b) => a - b).join(',');

  // Preferred atomic decoy-batched endpoint (/api/merkle/paths): single state_root & hides real spent leaf.
  try {
    const batchResp = await rpcFetch(`/api/merkle/paths?leaves=${encodeURIComponent(leavesParam)}`);
    if (batchResp.ok) {
      const batchData = await batchResp.json();
      const anchorRoot = batchData?.state_root || '';
      const pathsMap = batchData?.paths || {};
      if (anchorRoot && notes.every(n => Boolean(pathsMap[String(n.leaf_index)]))) {
        return {
          anchorRoot,
          lightInputs: notes.map(n => ({
            leaf_index: n.leaf_index,
            commitment: n.commitment,
            value_atomic: n.value_atomic,
            blinding_hex: n.blinding_hex,
            path: pathsMap[String(n.leaf_index)],
          })),
        };
      }
    } else if (batchResp.status !== 404) {
      throw new Error(`RPC /api/merkle/paths returned HTTP ${batchResp.status}`);
    }
  } catch (e) {
    if (e && e.message && e.message.startsWith('RPC /api/merkle/paths')) throw e;
    // Fall back to legacy single-leaf endpoint if node doesn't support /api/merkle/paths yet.
  }

  for (let attempt = 0; attempt < 3; attempt++) {
    const results = await Promise.all(notes.map(async (n) => {
      const resp = await rpcFetch(`/api/merkle/path?leaf=${n.leaf_index}`);
      if (resp.status === 404) return { legacy: true };
      if (!resp.ok) throw new Error(`RPC /api/merkle/path?leaf=${n.leaf_index} returned HTTP ${resp.status}`);
      const data = await resp.json();
      return { note: n, data };
    }));
    if (results.some(r => r.legacy)) return null; // Legacy v0.9.x node fallback
    const anchorRoot = results[0]?.data?.state_root || '';
    const consistent = anchorRoot && results.every(r => r.data.state_root === anchorRoot);
    if (consistent) {
      return {
        anchorRoot,
        lightInputs: results.map(({ note: n, data }) => ({
          leaf_index: n.leaf_index,
          commitment: n.commitment,
          value_atomic: n.value_atomic,
          blinding_hex: n.blinding_hex,
          path: data.path,
        })),
      };
    }
  }
  throw new Error('Chain tip advanced while fetching Merkle paths; please retry send');
}

function updateHighValueGuardLabel() {
  const el = document.getElementById('hv-guard-summary');
  if (!el) return;
  if (state.highValueThresholdQTP > 0) {
    el.textContent = `High-Value Cooldown Guard: ≥ ${state.highValueThresholdQTP} QTP (5s review before signing)`;
  } else {
    el.textContent = 'High-Value Cooldown Guard: OFF';
  }
}

function configureHighValueGuard() {
  const cur = String(state.highValueThresholdQTP);
  const next = prompt('Require a 5-second safety review modal for sends at or above how many QTP? (Enter 0 to disable):', cur);
  if (next === null) return;
  const val = parseFloat(next.trim());
  if (!Number.isFinite(val) || val < 0) {
    showToast('Enter a non-negative QTP threshold (or 0 to disable).');
    return;
  }
  state.highValueThresholdQTP = val;
  try { localStorage.setItem('quantapay_hv_guard_qtp_v1', String(val)); } catch (_) {}
  updateHighValueGuardLabel();
  showToast(val > 0 ? `High-Value Cooldown Guard set to ≥ ${val} QTP` : 'High-Value Cooldown Guard disabled');
}

function cancelHighValueSend() {
  if (state.hvConfirmTimer) {
    clearInterval(state.hvConfirmTimer);
    state.hvConfirmTimer = null;
  }
  document.getElementById('high-value-confirm-modal')?.classList.add('hidden');
}

function confirmHighValueSend() {
  cancelHighValueSend();
  doSendPrivateTx(true);
}

function openHighValueConfirmModal(toLabel, amtFloat, memo) {
  cancelHighValueSend();
  const modal = document.getElementById('high-value-confirm-modal');
  const toEl = document.getElementById('hv-confirm-to');
  const amtEl = document.getElementById('hv-confirm-amt');
  const memoEl = document.getElementById('hv-confirm-memo');
  const cdEl = document.getElementById('hv-confirm-countdown');
  const btn = document.getElementById('btn-hv-confirm');
  if (!modal || !btn || !cdEl) {
    doSendPrivateTx(true);
    return;
  }
  if (toEl) toEl.textContent = toLabel;
  if (amtEl) amtEl.textContent = `${amtFloat} QTP`;
  if (memoEl) memoEl.textContent = memo ? memo : '(none)';

  let left = 5;
  btn.disabled = true;
  btn.textContent = `Confirm in ${left}s…`;
  cdEl.textContent = `Reviewing transfer details (${left}s)…`;
  modal.classList.remove('hidden');

  state.hvConfirmTimer = setInterval(() => {
    left--;
    if (left > 0) {
      btn.textContent = `Confirm in ${left}s…`;
      cdEl.textContent = `Reviewing transfer details (${left}s)…`;
    } else {
      clearInterval(state.hvConfirmTimer);
      state.hvConfirmTimer = null;
      btn.disabled = false;
      btn.textContent = 'Confirm & Sign zk-STARK';
      cdEl.textContent = 'Cooldown complete — verify recipient and amount above, then confirm.';
    }
  }, 1000);
}

function onSendAmountInput() {
  updateSendSplitPreview();
  const paySource = (document.getElementById('send-pay-source')?.value || 'QTP').trim();
  const asset = (document.getElementById('send-delivery-asset')?.value || 'QTP').trim();
  if (paySource !== 'QTP' || asset !== 'QTP') refreshSendCrossChainBanner();
}

function refreshSendCrossChainBanner() {
  const panel = document.getElementById('send-crosschain-panel');
  const paySource = (document.getElementById('send-pay-source')?.value || 'QTP').trim();
  const asset = (document.getElementById('send-delivery-asset')?.value || 'QTP').trim();
  if (!panel) return;
  if (paySource === 'QTP' && asset === 'QTP') {
    panel.classList.add('hidden');
    return;
  }
  const amtFloat = parseFloat(document.getElementById('send-amount')?.value || '0');
  if (paySource !== 'QTP' && asset !== 'QTP') {
    const inQ = findBestSwapOffer('BUY_QTP', paySource, amtFloat > 0 ? amtFloat : 1);
    const outQ = findBestSwapOffer('SELL_QTP', asset, amtFloat > 0 ? amtFloat : 1);
    const leg1Txt = inQ.best ? `1 QTP = ${escapeHtml(inQ.best.price_per_qtp)} ${escapeHtml(paySource)}` : `no live ${escapeHtml(paySource)} SELL_QTP maker`;
    const leg2Txt = outQ.best ? `1 QTP = ${escapeHtml(outQ.best.price_per_qtp)} ${escapeHtml(asset)}` : `no live ${escapeHtml(asset)} BUY_QTP maker`;
    panel.innerHTML =
      `<strong>Borderless FX Route (${escapeHtml(paySource)} → ⚡ QTP ~3s Private Rail → ${escapeHtml(asset)}):</strong> ` +
      `Pay with <strong>${escapeHtml(paySource)}</strong> (${leg1Txt}), settle privately over QuantaPay (~3s · ~$0.005 L1 fee), ` +
      `and deliver <strong>${escapeHtml(asset)}</strong> (${leg2Txt}) via zero-custody P2P HTLC — zero CEX or 3–5% card FX markups.`;
  } else if (paySource !== 'QTP') {
    const inQ = findBestSwapOffer('BUY_QTP', paySource, amtFloat > 0 ? amtFloat : 1);
    const rateTxt = inQ.best
      ? `Best Maker Rate: <strong>1 QTP = ${escapeHtml(inQ.best.price_per_qtp)} ${escapeHtml(paySource)}</strong> (${escapeHtml(inQ.best.maker_label || inQ.best.id.slice(0, 10))})`
      : `no live SELL_QTP ${escapeHtml(paySource)} maker right now`;
    panel.innerHTML =
      `<strong>Cross-Chain On-Ramp Pay (${escapeHtml(paySource)} → Private QTP):</strong> ${rateTxt}. ` +
      `Step 1 acquires QTP atomically via Quick Swap; Step 2 sends privately (~3s BFT).`;
  } else {
    const { best, matchingAssetOffers } = findBestSwapOffer('SELL_QTP', asset, amtFloat > 0 ? amtFloat : 1);
    if (best) {
      const rate = parseFloat(best.price_per_qtp) || 0;
      const dec = (asset === 'BTC' || asset === 'XMR' || asset === 'ETH' || asset === 'ZEC') ? 6 : 2;
      const est = amtFloat > 0 ? (amtFloat * rate).toFixed(dec).replace(/\.?0+$/, '') : '—';
      panel.innerHTML =
        `<strong>Cross-Chain Atomic Delivery (QTP → ${escapeHtml(asset)}):</strong> ` +
        (amtFloat > 0
          ? `Send <strong>${escapeHtml(amtFloat)} QTP</strong> → Counterparty receives <strong>~${escapeHtml(est)} ${escapeHtml(asset)}</strong> `
          : `Best Maker Rate: <strong>1 QTP = ${escapeHtml(best.price_per_qtp)} ${escapeHtml(asset)}</strong> `) +
        `(Maker: <strong>${escapeHtml(best.maker_label || best.id.slice(0, 10))}</strong> · Zero Bridges / Zero Custody).`;
    } else {
      const note = matchingAssetOffers.length > 0
        ? `${matchingAssetOffers.length} BUY_QTP ${escapeHtml(asset)} maker(s) online (adjust amount to match fill limits)`
        : `no live BUY_QTP ${escapeHtml(asset)} maker quoting right now`;
      panel.innerHTML =
        `<strong>Cross-Chain Atomic Delivery (QTP → ${escapeHtml(asset)}):</strong> ${note}. ` +
        `Click below to open Quick Swap / Orderbook where you can execute an atomic HTLC swap or post a maker quote.`;
    }
  }
  panel.classList.remove('hidden');
}

function onSendAssetChange() {
  const paySource = (document.getElementById('send-pay-source')?.value || 'QTP').trim();
  const asset = (document.getElementById('send-delivery-asset')?.value || 'QTP').trim();
  const btn = document.getElementById('btn-send');
  if (paySource === 'QTP' && asset === 'QTP') {
    document.getElementById('send-crosschain-panel')?.classList.add('hidden');
    if (btn && !state.sendRunning) btn.textContent = 'Prove 128-bit zk-STARK & Broadcast Privately';
    return;
  }
  if (btn && !state.sendRunning) {
    if (paySource !== 'QTP' && asset !== 'QTP') {
      btn.textContent = `⚡ Start Borderless Flow: Step 1 Buy QTP with ${paySource} →`;
    } else if (paySource !== 'QTP') {
      btn.textContent = `⚡ Step 1: Buy QTP with ${paySource} (Zero-Custody Swap) →`;
    } else {
      btn.textContent = `⚡ Pay via Zero-Custody Atomic Swap (QTP → ${asset}) →`;
    }
  }
  refreshSendCrossChainBanner();
  if (!state.swapOffersCache || state.swapOffersCache.length === 0) {
    refreshSwapOrderbook().then(() => refreshSendCrossChainBanner()).catch(() => {});
  }
}

async function convertSendFiatToQTP() {
  const fiatAmt = parseFloat(document.getElementById('send-fiat-amt')?.value || '0');
  const asset = (document.getElementById('send-fiat-ccy')?.value || 'USDC').trim();
  if (!(fiatAmt > 0)) {
    showToast('Enter a positive USD or EUR amount first.');
    return;
  }
  try {
    const qs = new URLSearchParams({ asset, exact_out: fiatAmt.toFixed(4) });
    if (asset !== 'EURC') qs.set('amount_usd', fiatAmt.toFixed(4));
    const resp = await rpcFetch('/api/commerce/stable-quote?' + qs.toString());
    const q = await resp.json();
    if (!resp.ok) throw new Error(q.error || `HTTP ${resp.status}`);
    if (!(q.qtp_amount_atomic > 0)) {
      throw new Error(`No live ${asset} solver quote or BFT oracle price seeded on this network yet — enter QTP manually.`);
    }
    document.getElementById('send-amount').value = (q.qtp_amount_atomic / ATOMIC_PER_QTP).toFixed(8).replace(/\.?0+$/, '');
    onSendAmountInput();
    const sym = asset === 'EURC' ? '€' : '$';
    showToast(`Converted ${sym}${fiatAmt.toFixed(2)} → ${q.qtp_amount_qtp} (${q.rate_source})`);
  } catch (e) {
    showToast('Fiat conversion unavailable: ' + e.message);
  }
}

async function doSendPrivateTx(bypassHighValueGuard) {
  const paySource = (document.getElementById('send-pay-source')?.value || 'QTP').trim();
  const deliveryAsset = (document.getElementById('send-delivery-asset')?.value || 'QTP').trim();
  if (paySource !== 'QTP' || deliveryAsset !== 'QTP') {
    const amtFloat = parseFloat(document.getElementById('send-amount')?.value || '0');
    const isBuyStep = paySource !== 'QTP';
    const swapAsset = isBuyStep ? paySource : deliveryAsset;
    state.quickSwapSide = isBuyStep ? 'BUY_QTP' : 'SELL_QTP';
    const qsAsset = document.getElementById('qs-asset');
    if (qsAsset) qsAsset.value = swapAsset;
    const qsAmt = document.getElementById('qs-amount-qtp');
    if (qsAmt) qsAmt.value = amtFloat > 0 ? String(amtFloat) : '25';
    switchTab('swap');
    setSwapUiMode('quick');
    const assetFilter = document.getElementById('ob-filter-asset');
    if (assetFilter) assetFilter.value = swapAsset;
    updateQuickSwapQuote();
    refreshSwapTabAll();
    showToast(isBuyStep
      ? `Step 1: Acquire QTP with ${paySource} via Zero-Custody Atomic Swap!`
      : `Switched to Zero-Custody Atomic Swap (QTP → ${deliveryAsset})!`);
    return;
  }
  const skipHvGuard = bypassHighValueGuard === true;
  const errEl = document.getElementById('send-error');
  const resEl = document.getElementById('send-result');
  const btn = document.getElementById('btn-send');
  const cancelBtn = document.getElementById('btn-send-cancel');
  errEl.classList.add('hidden');
  resEl.classList.add('hidden');
  state.sendCancelRequested = false;

  try {
    if (state.sendRunning) return;
    if (state.syncInFlight) {
      throw new Error('Wallet sync is still finishing — please wait a few seconds for the progress bar to reach 100%, then click Send again.');
    }
    state.sendRunning = true;
    btn.disabled = true;
    let to = document.getElementById('send-to').value.trim();
    if (to.toLowerCase().startsWith('quantapay:') || to.startsWith('qtpinv1') || to.includes('#invoice=')) {
      liveValidateRecipient();
      to = document.getElementById('send-to').value.trim();
    }
    if (!to) throw new Error('Recipient (@handle, qtp1s..., or qtpzk1...) is required');
    const displayRecipient = to;
    if (!to.startsWith('qtpzk1')) {
      if (state.resolvedRecipient && state.resolvedRecipient.query.toLowerCase() === to.toLowerCase() && state.resolvedRecipient.address) {
        to = state.resolvedRecipient.address;
      } else {
        const resolved = await resolveDirectoryTargetZeroTrust(to);
        state.resolvedRecipient = resolved;
        to = resolved.address;
      }
    }
    const amtFloat = parseFloat(document.getElementById('send-amount').value);
    let memo = document.getElementById('send-memo').value;
    const includeRefund = Boolean(document.getElementById('send-include-refund')?.checked);
    if (includeRefund && state.wallet && state.wallet.short_pointer) {
      const rf = wasmCall('formatRefundMemo', memo, state.wallet.short_pointer);
      memo = rf.memo;
    }
    if (!(amtFloat > 0)) throw new Error('Amount must be greater than 0');

    if (!skipHvGuard && state.highValueThresholdQTP > 0 && amtFloat >= state.highValueThresholdQTP) {
      openHighValueConfirmModal(
        displayRecipient === to ? to : `${displayRecipient} (${to.slice(0, 22)}…)`,
        amtFloat,
        memo
      );
      return;
    }

    const amountAtomic = Math.round(amtFloat * ATOMIC_PER_QTP);
    clearTimeout(state.autoConsolidateTimer);
    state.autoConsolidateTimer = null;

    // Instant Send Preemption: never fail with an error if background/manual consolidation is
    // running — cleanly pause it, let any active chunk finish, then prioritize this send!
    if (state.consolidateRunning) {
      state.consolidateCancel = true;
      btn.innerHTML = '<span class="spinner"></span> Pausing background note optimization to prioritize your send…';
      showToast('Pausing background note optimization to prioritize your send…');
      if (state.consolidatePromise) {
        try { await state.consolidatePromise; } catch {}
      }
    }

    btn.innerHTML = '<span class="spinner"></span> Step 1/3: Syncing latest shielded notes…';
    await syncChainState();
    if (!state.wallet) throw new Error('Wallet locked');

    const plan = planSplitPaymentJS(getSpendableNotesJS(), amountAtomic, state.minTxFee, MAX_NOTES_PER_CHUNK);
    if (plan.error) throw new Error(plan.error);
    if (plan.chunks.length > MAX_AUTO_SPLIT_CHUNKS) {
      throw new Error(`This send requires ${plan.chunks.length} split transactions (max ${MAX_AUTO_SPLIT_CHUNKS} per click). Please run "Consolidate Notes" on the Overview tab first to merge small notes into large ones!`);
    }

    const totalChunks = plan.chunks.length;
    const base = state.rpcUrl.replace(/\/+$/, '');
    if (totalChunks > 1) cancelBtn.classList.remove('hidden');

    // Lazily warm up parallel Web Worker pool (up to 6 OS threads) for 4-6x faster multi-chunk proving!
    const concurrency = totalChunks > 1 ? await ensureWorkerPool(Math.min(WASM_POOL_MAX, totalChunks)) : 1;
    if (!state.wallet) throw new Error('Wallet locked');

    const chunkResults = new Array(totalChunks);
    let nextIdx = 0;
    let doneChunks = 0;
    let totalProveMs = 0;
    let totalSentAtomic = 0;
    let totalProofBytes = 0;
    let lastVerifiedRoot = '';
    let usedLightPath = true;
    let batchErr = null;
    const wallStart = performance.now();

    const updateParallelProgress = () => {
      const sec = ((performance.now() - wallStart) / 1000).toFixed(1);
      if (totalChunks === 1) {
        btn.innerHTML = `<span class="spinner"></span> Proving 128-bit zk-STARK in Worker… ${sec}s`;
      } else {
        const txt = `Proving & broadcasting ${doneChunks}/${totalChunks} txs (${concurrency}× parallel workers · ${sec}s)…`;
        btn.innerHTML = `<span class="spinner"></span> ${txt}`;
        const pct = Math.min(99, ((doneChunks + 0.35) / totalChunks) * 100);
        setSendProgress(true, txt, doneChunks >= totalChunks ? 100 : pct);
      }
    };
    updateParallelProgress();
    const uiTimer = setInterval(updateParallelProgress, 180);

    try {
      const runWorkerLane = async () => {
        while (true) {
          if (!state.wallet || state.sendCancelRequested || batchErr) return;
          const ci = nextIdx++;
          if (ci >= totalChunks) return;
          const ch = plan.chunks[ci];

          const lightBundle = await fetchConsistentMerklePaths(base, ch.notes);
          if (!state.wallet || state.sendCancelRequested || batchErr) return;
          if (!lightBundle) usedLightPath = false;

          let proveReq;
          if (lightBundle) {
            proveReq = {
              chain_id: state.chainId || '',
              seed_hex: state.wallet.seed_hex,
              height: state.lastHeight,
              state_root: lightBundle.anchorRoot,
              light_inputs: lightBundle.lightInputs,
              to_address: to,
              amount_atomic: ch.sendAmount,
              fee_atomic: ch.fee,
              memo: memo,
            };
          } else {
            if (totalChunks > 1) {
              throw new Error('Auto-Split requires a v0.10+ RPC node supporting /api/merkle/path');
            }
            let fullOutputs = [];
            let s = 0, h = state.lastHeight, r = state.lastRoot;
            while (true) {
              const resp = await rpcFetch(`/api/outputs?since=${s}&limit=1000`);
              const page = await resp.json();
              if (page.chain_id) state.chainId = page.chain_id;
              if (Array.isArray(page.outputs)) fullOutputs.push(...page.outputs);
              h = page.height || h;
              r = page.state_root || r;
              if (!page.has_more || !page.outputs || page.outputs.length === 0) break;
              s = page.next_since;
            }
            if (!state.wallet) return;
            proveReq = {
              chain_id: state.chainId || '',
              seed_hex: state.wallet.seed_hex,
              height: h,
              state_root: r,
              outputs: fullOutputs,
              spent_nullifiers: state.spentNullifiers || [],
              to_address: to,
              amount_atomic: ch.sendAmount,
              fee_atomic: ch.fee,
              memo: memo,
            };
          }

          const proved = await wasmCallAsync('buildAndProvePayment', JSON.stringify(proveReq));
          if (!state.wallet || batchErr) return;

          const subResp = await rpcFetch(`/api/tx/submit`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: proved.tx_json,
          });
          const subText = await subResp.text();
          if (!subResp.ok) throw new Error(`Broadcast ${ci + 1}/${totalChunks} rejected (${subResp.status}): ${subText}`);

          markNotesPendingSpentJS(ch.notes);
          chunkResults[ci] = {
            sighash: proved.sighash,
            amount: ch.sendAmount,
            proveMs: proved.prove_ms || 0,
            proofBytes: proved.proof_bytes || 0,
            paymentProof: proved.payment_proof || '',
            verifiedRoot: proved.verified_root || '',
          };
          doneChunks++;
          totalProveMs += (proved.prove_ms || 0);
          totalSentAtomic += ch.sendAmount;
          totalProofBytes += (proved.proof_bytes || 0);
          if (proved.verified_root) lastVerifiedRoot = proved.verified_root;
        }
      };

      const laneResults = await Promise.allSettled(
        Array.from({ length: concurrency }, () => runWorkerLane())
      );
      for (const lr of laneResults) {
        if (lr.status === 'rejected' && !batchErr) {
          batchErr = lr.reason;
        }
      }
    } finally {
      clearInterval(uiTimer);
    }

    const wallMs = Math.round(performance.now() - wallStart);
    const broadcasted = chunkResults.filter(Boolean);
    const proofs = broadcasted.map(r => r.paymentProof).filter(Boolean);

    if (broadcasted.length === 0) {
      throw batchErr || new Error('Send canceled before any transaction was broadcast.');
    }

    state.lastPaymentProofs = proofs;
    state.lastPaymentProof = proofs[0] || '';
    if (state.activeCheckout && proofs.length > 0 && window.opener && !window.opener.closed) {
      try {
        const rawOrigin = String(state.activeCheckout.origin || '').trim();
        if (/^https?:\/\/[^/\s]+$/i.test(rawOrigin)) {
          window.opener.postMessage({
            type: 'QUANTAPAY_PAYMENT_PROOF',
            orderId: state.activeCheckout.id,
            paymentProof: proofs[0],
            sigHash: broadcasted[0]?.sighash || '',
            amountAtomic: totalSentAtomic,
          }, rawOrigin);
          state.activeCheckout = null;
          document.getElementById('send-invoice-banner')?.classList.add('hidden');
          showToast('✓ Verified Payment Proof handed back to merchant storefront!');
        }
      } catch (_) {}
    }
    const stoppedEarly = state.sendCancelRequested && broadcasted.length < totalChunks;
    if (batchErr) {
      errEl.textContent = `Stopped after ${broadcasted.length}/${totalChunks} chunks (${formatQTP(totalSentAtomic)} already broadcast): ${batchErr.message}`;
      errEl.classList.remove('hidden');
    }

    resEl.innerHTML = `
      <strong>${totalChunks > 1 ? `Auto-Split Broadcast Complete (${broadcasted.length}/${totalChunks} Disjoint 128-bit zk-STARK Txs${stoppedEarly ? ' — stopped early' : ''})!` : 'Private Transaction Broadcast via Dandelion++!'}</strong><br/>
      <span class="mono" style="font-size:12px;">
        Total Sent: <strong style="color:var(--emerald);">${formatQTP(totalSentAtomic)}</strong> · Total Fee: ${formatQTP(broadcasted.length * state.minTxFee)}${plan.piggybackedNotes > 0 ? ` · +${plan.piggybackedNotes} small notes auto-merged free` : ''}<br/>
        ${totalChunks === 1 ? `SigHash: ${escapeHtml(broadcasted[0].sighash)}<br/>` : `First SigHash: ${escapeHtml(broadcasted[0].sighash)} (+${broadcasted.length - 1} more)<br/>`}
        Wall Time: ${wallMs.toLocaleString()} ms (${concurrency}× worker${concurrency > 1 ? 's' : ''}, CPU sum ${totalProveMs.toLocaleString()} ms) · Proof Size: ${(totalProofBytes / 1024).toFixed(1)} KB · Soundness: 128-bit PQ<br/>
        Verified Poseidon Root: ${escapeHtml(lastVerifiedRoot.slice(0, 20))}… (${usedLightPath ? 'Light Merkle Path' : 'Full Tree'})
      </span>
      ${proofs.length > 0 ? `
        <div style="margin-top:10px; padding-top:10px; border-top:1px solid rgba(52,211,153,0.28);">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:6px;">
            <strong style="font-size:12.5px;">Selective Zero-Leak Payment Proof Receipt${proofs.length > 1 ? `s (${proofs.length})` : ''} (<span class="mono">qtppayproof1...</span>)</strong>
            <button class="btn btn-secondary btn-sm" data-click="copyAllPaymentProofs()">Copy Payment Proof${proofs.length > 1 ? 's' : ''}</button>
          </div>
          <div class="code-box" style="max-height:86px; overflow:auto; font-size:11px;">${escapeHtml(proofs.join('\n'))}</div>
        </div>
      ` : ''}
    `;
    resEl.classList.remove('hidden');
    document.getElementById('send-amount').value = '';
    document.getElementById('send-memo').value = '';
    updateSendSplitPreview();
    showToast(totalChunks > 1 ? `${broadcasted.length} parallel zk-STARK txs submitted in ${(wallMs/1000).toFixed(1)}s!` : '128-bit zero-knowledge transaction submitted!');
    setTimeout(() => syncChainState(), 4000);
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('hidden');
  } finally {
    state.sendRunning = false;
    cancelBtn.classList.add('hidden');
    setSendProgress(false, '', 0);
    btn.disabled = false;
    btn.textContent = 'Prove 128-bit zk-STARK & Broadcast Privately';
  }
}

// ---------- Parallel Multi-Core Note Consolidation + Invisible Auto-Merge ----------
function toggleAutoConsolidate() {
  state.autoConsolidateEnabled = !state.autoConsolidateEnabled;
  localStorage.setItem('quantapay_auto_consolidate_v1', state.autoConsolidateEnabled ? 'on' : 'off');
  const btn = document.getElementById('btn-auto-consolidate-toggle');
  if (btn) btn.textContent = `Auto-Merge: ${state.autoConsolidateEnabled ? 'ON' : 'OFF'}`;
  if (!state.autoConsolidateEnabled) {
    clearTimeout(state.autoConsolidateTimer);
    state.autoConsolidateTimer = null;
    if (state.consolidateRunning) state.consolidateCancel = true;
    showToast('Background Auto-Merge paused (Piggyback free merge on sends stays active).');
  } else {
    showToast('Background Auto-Merge enabled — fragmented notes will quietly optimize while idle.');
    scheduleAutoConsolidate();
  }
}

function scheduleAutoConsolidate() {
  clearTimeout(state.autoConsolidateTimer);
  state.autoConsolidateTimer = null;
  if (!state.wallet || !state.autoConsolidateEnabled || state.offlineEmbedded) return;
  if (state.syncInFlight || state.sendRunning || state.consolidateRunning) return;
  if ((state.unspentNotes || []).length < AUTO_CONSOLIDATE_MIN_NOTES) return;
  if (state.autoConsolidateDoneTxs >= AUTO_CONSOLIDATE_MAX_SESSION_TXS) return;
  state.autoConsolidateTimer = setTimeout(() => {
    state.autoConsolidateTimer = null;
    if (!state.wallet || !state.autoConsolidateEnabled || state.syncInFlight || state.sendRunning || state.consolidateRunning) return;
    const remainingBudget = AUTO_CONSOLIDATE_MAX_SESSION_TXS - state.autoConsolidateDoneTxs;
    if (remainingBudget <= 0 || (state.unspentNotes || []).length < AUTO_CONSOLIDATE_MIN_NOTES) return;
    const batchTxs = Math.min(remainingBudget, Math.max(2, Math.min(WASM_POOL_MAX, 4)));
    doConsolidateNotes({ auto: true, maxTxs: batchTxs });
  }, 8000);
}

function toggleConsolidatePanel() {
  const p = document.getElementById('consolidate-panel');
  if (!p) return;
  p.classList.toggle('hidden');
  if (!p.classList.contains('hidden')) updateConsolidatePreview();
}

function updateConsolidatePreview() {
  const el = document.getElementById('consolidate-preview');
  if (!el || !state.unspentNotes) return;
  const maxTxs = Math.max(1, Math.min(50, parseInt(document.getElementById('consolidate-max-txs')?.value || '10', 10) || 10));
  const plan = planConsolidationJS(getSpendableNotesJS(), state.minTxFee, MAX_NOTES_PER_CHUNK, maxTxs);
  if (plan.error) {
    el.textContent = plan.error;
    return;
  }
  const workers = Math.min(WASM_POOL_MAX, plan.chunks.length);
  el.textContent = `Plan (${workers}× parallel workers): merge ${plan.totalInputNotes} small notes → ${plan.chunks.length} large consolidated note${plan.chunks.length > 1 ? 's' : ''} (${formatQTP(plan.totalSend)} · total fee ${formatQTP(plan.totalFee)})`;
}

function cancelConsolidation() {
  state.consolidateCancel = true;
  showToast('Stopping consolidation after active proofs finish…');
}

function doConsolidateNotes(opts = {}) {
  if (state.consolidateRunning) return state.consolidatePromise;
  const isAuto = Boolean(opts && opts.auto);
  const run = (async () => {
    const errEl = document.getElementById('consolidate-error');
    const resEl = document.getElementById('consolidate-result');
    const runBtn = document.getElementById('btn-run-consolidate');
    const stopBtn = document.getElementById('btn-stop-consolidate');
    const progWrap = document.getElementById('consolidate-progress-wrap');
    const autoPill = document.getElementById('auto-consolidate-status');
    if (!isAuto) {
      errEl.classList.add('hidden');
      resEl.classList.add('hidden');
    }

    try {
      if (!state.wallet) { if (!isAuto) throw new Error('Unlock wallet first'); return; }
      if (state.syncInFlight || state.sendRunning) {
        if (!isAuto) throw new Error('Wait for active sync or send to finish first');
        return;
      }

      clearTimeout(state.autoConsolidateTimer);
      state.autoConsolidateTimer = null;
      const maxTxs = isAuto
        ? Math.max(1, Math.min(6, opts.maxTxs || 4))
        : Math.max(1, Math.min(50, parseInt(document.getElementById('consolidate-max-txs').value || '10', 10) || 10));

      state.consolidateRunning = true;
      state.consolidateCancel = false;
      if (!isAuto) {
        runBtn.disabled = true;
        stopBtn.classList.remove('hidden');
        progWrap.classList.remove('hidden');
        await syncChainState();
      } else if (autoPill) {
        autoPill.textContent = '⚡ Auto-merging notes…';
        autoPill.classList.remove('hidden');
      }

      if (!state.wallet || state.consolidateCancel) return;
      const plan = planConsolidationJS(getSpendableNotesJS(), state.minTxFee, MAX_NOTES_PER_CHUNK, maxTxs);
      if (plan.error) { if (!isAuto) throw new Error(plan.error); return; }

      const totalChunks = plan.chunks.length;
      const concurrency = await ensureWorkerPool(Math.min(WASM_POOL_MAX, totalChunks));
      if (!state.wallet || state.consolidateCancel) return;

      const base = state.rpcUrl.replace(/\/+$/, '');
      let nextIdx = 0;
      let doneCount = 0;
      let mergedNotes = 0;
      let mergedAtomic = 0;
      let firstErr = null;
      const wallStart = performance.now();

      const updateUI = () => {
        const sec = ((performance.now() - wallStart) / 1000).toFixed(1);
        const pct = Math.round((doneCount / totalChunks) * 100);
        if (isAuto) {
          if (autoPill) autoPill.textContent = `⚡ Auto-merging ${doneCount}/${totalChunks} (${concurrency}× workers)…`;
        } else {
          document.getElementById('consolidate-progress-text').textContent =
            `Parallel merging ${doneCount}/${totalChunks} batches (${concurrency}× workers · ${sec}s)…`;
          document.getElementById('consolidate-progress-pct').textContent = `${pct}%`;
          document.getElementById('consolidate-progress-bar').style.width = `${pct}%`;
        }
      };
      updateUI();
      const uiTimer = setInterval(updateUI, 180);

      try {
        const runLane = async () => {
          while (true) {
            if (!state.wallet || state.consolidateCancel || firstErr) return;
            const i = nextIdx++;
            if (i >= totalChunks) return;
            const ch = plan.chunks[i];

            const lightBundle = await fetchConsistentMerklePaths(base, ch.notes);
            if (!state.wallet || state.consolidateCancel || firstErr) return;
            if (!lightBundle) throw new Error('Consolidation requires a v0.10+ RPC node supporting /api/merkle/path');

            const proved = await wasmCallAsync('buildAndProvePayment', JSON.stringify({
              chain_id: state.chainId || '',
              seed_hex: state.wallet.seed_hex,
              height: state.lastHeight,
              state_root: lightBundle.anchorRoot,
              light_inputs: lightBundle.lightInputs,
              to_address: state.wallet.address,
              amount_atomic: ch.sendAmount,
              fee_atomic: ch.fee,
              memo: `Consolidate ${ch.notes.length} notes`,
            }));
            if (!state.wallet || firstErr) return;

            const subResp = await rpcFetch(`/api/tx/submit`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: proved.tx_json,
            });
            const subText = await subResp.text();
            if (!subResp.ok) throw new Error(`Consolidation batch ${i + 1} rejected (${subResp.status}): ${subText}`);

            markNotesPendingSpentJS(ch.notes);
            doneCount++;
            mergedNotes += ch.notes.length;
            mergedAtomic += ch.sendAmount;
            if (isAuto) state.autoConsolidateDoneTxs++;
          }
        };

        const lanes = await Promise.allSettled(
          Array.from({ length: concurrency }, () => runLane())
        );
        for (const lr of lanes) {
          if (lr.status === 'rejected' && !firstErr) firstErr = lr.reason;
        }
      } finally {
        clearInterval(uiTimer);
      }

      const wallSec = ((performance.now() - wallStart) / 1000).toFixed(1);
      if (doneCount === 0) {
        if (!isAuto) throw firstErr || new Error('Consolidation canceled before any batch was broadcast.');
        return;
      }

      if (isAuto) {
        if (autoPill) autoPill.textContent = `✓ Auto-merged ${mergedNotes} → ${doneCount} notes (${wallSec}s)`;
        setTimeout(() => {
          if (autoPill && !state.consolidateRunning) autoPill.classList.add('hidden');
        }, 5000);
      } else {
        resEl.innerHTML = `<strong>Parallel Consolidation Complete (${wallSec}s · ${concurrency}× workers)!</strong> Merged <strong>${mergedNotes}</strong> small notes into <strong>${doneCount}</strong> large note${doneCount > 1 ? 's' : ''} (<span class="mono">${formatQTP(mergedAtomic)}</span> · total fee <span class="mono">${formatQTP(doneCount * state.minTxFee)}</span>). Syncing updated notes in 4 seconds…`;
        resEl.classList.remove('hidden');
        showToast(`Merged ${mergedNotes} notes → ${doneCount} large note(s) in ${wallSec}s!`);
      }
      if (!state.sendRunning) {
        setTimeout(() => {
          if (state.wallet && !state.sendRunning) syncChainState();
        }, 4000);
      }
    } catch (e) {
      if (!isAuto) {
        errEl.textContent = e.message;
        errEl.classList.remove('hidden');
      }
    } finally {
      state.consolidateRunning = false;
      state.consolidatePromise = null;
      if (!isAuto) {
        runBtn.disabled = false;
        stopBtn.classList.add('hidden');
        progWrap.classList.add('hidden');
      }
    }
  })();
  state.consolidatePromise = run;
  return run;
}

// ---------- Recovery Tab: Shamir Split, Print & Self-Test ----------
function applyShamirPreset() {
  const val = document.getElementById('shamir-preset').value;
  const mEl = document.getElementById('shamir-m');
  const nEl = document.getElementById('shamir-n');
  if (val === '2-3') { mEl.value = 2; nEl.value = 3; }
  else if (val === '3-5') { mEl.value = 3; nEl.value = 5; }
  else if (val === '2-2') { mEl.value = 2; nEl.value = 2; }
}

const STORAGE_HINTS = [
  'Home Safe / Printed Metal or Paper Card',
  'Encrypted Cloud Drive / Password Manager',
  'Trusted Family Member / Bank Safety Box',
  'Secondary Offline USB Drive',
  'Off-Site Office / Trusted Attorney',
];

function doGenerateShamirShares() {
  const m = parseInt(document.getElementById('shamir-m').value, 10);
  const n = parseInt(document.getElementById('shamir-n').value, 10);
  try {
    const res = wasmCall('splitShamir', state.wallet.seed_hex, m, n);
    state.generatedShares = res.shares;
    const container = document.getElementById('shamir-cards-container');
    const shortAddr = state.wallet.address.slice(0, 22) + '…' + state.wallet.address.slice(-10);

    container.innerHTML = res.shares.map((sh, i) => {
      const info = wasmCall('parseShareInfo', sh);
      const hint = STORAGE_HINTS[i] || `Independent Location #${i + 1}`;
      return `
        <div class="share-card">
          <div class="share-card-top">
            <div>
              <strong>QuantaPay Quantum-Safe Recovery Card — Share ${i + 1} of ${n}</strong>
              <div class="muted" style="font-size:12px;">Suggested location: <strong>${hint}</strong> · Wallet: <span class="mono">${shortAddr}</span></div>
            </div>
            <div class="inline-row">
              <span class="pill pill-violet">${m}-of-${n} · Group ${info.group_id}</span>
              <button class="btn btn-secondary btn-sm no-print" data-click="copyText('${jsArg(sh)}', 'Share ${i + 1} copied!')">Copy Share</button>
            </div>
          </div>
          <div class="share-text">${sh}</div>
          <div class="muted" style="font-size:11.5px; margin-top:8px;">
            Recover at <strong>https://wallet.quantapay.org</strong> (or CLI: <span class="mono">pqpay wallet recover</span>) using any <strong>${m}</strong> cards from Group <span class="mono">${info.group_id}</span>. Alone, this card leaks mathematically 0 bits.
          </div>
        </div>
      `;
    }).join('');

    document.getElementById('shamir-output-section').classList.remove('hidden');
    document.getElementById('btn-print-shares').classList.remove('hidden');
    document.getElementById('btn-verify-shares').classList.remove('hidden');
    document.getElementById('shamir-verify-banner').classList.add('hidden');
    document.getElementById('backup-reminder').classList.add('hidden');
    showToast(`Generated ${m}-of-${n} quantum-safe Shamir shares!`);
  } catch (e) {
    showToast(e.message);
  }
}

function verifyGeneratedSharesRoundTrip() {
  const m = parseInt(document.getElementById('shamir-m').value, 10);
  const shares = state.generatedShares;
  if (!shares || shares.length < m) return;
  // Verify both first M shares AND last M shares reconstruct the EXACT same stealth address!
  const subA = shares.slice(0, m);
  const subB = shares.slice(shares.length - m);
  const recA = wasmCall('combineShamir', JSON.stringify(subA));
  const recB = wasmCall('combineShamir', JSON.stringify(subB));
  const ok = recA.seed_hex === state.wallet.seed_hex && recB.seed_hex === state.wallet.seed_hex && recA.address === state.wallet.address;
  const b = document.getElementById('shamir-verify-banner');
  b.classList.remove('hidden');
  if (ok) {
    b.className = 'banner banner-ok';
    b.textContent = `✓ Cryptographic Self-Test PASSED: Both first-${m} and last-${m} share subsets reconstructed the exact master seed and qtpzk1... stealth address (SHA-3 integrity tag verified).`;
  } else {
    b.className = 'banner banner-err';
    b.textContent = '✗ Self-test failed — do not use these shares!';
  }
}

function toggleMnemonicVisibility() {
  const grid = document.getElementById('mnemonic-grid');
  const ph = document.getElementById('mnemonic-hidden-placeholder');
  const btn = document.getElementById('btn-toggle-mnemonic');
  const showing = !grid.classList.contains('hidden');
  if (showing) {
    grid.classList.add('hidden');
    grid.innerHTML = '';
    ph.classList.remove('hidden');
    btn.textContent = 'Reveal 24 Words';
  } else {
    const words = state.wallet.mnemonic.split(' ');
    grid.innerHTML = words.map((w, i) => `<div class="word-chip"><span class="word-idx">${i + 1}.</span>${escapeHtml(w)}</div>`).join('');
    grid.classList.remove('hidden');
    ph.classList.add('hidden');
    btn.textContent = 'Hide 24 Words';
  }
}

async function doExportEncryptedVault() {
  const pass = document.getElementById('export-pass').value;
  if (!pass || pass.length < 8) {
    showToast('Enter a passphrase of at least 8 characters to encrypt the export file.');
    return;
  }
  const encrypted = await encryptVaultPayload(state.wallet.seed_hex, state.wallet.address, pass);
  const blob = new Blob([JSON.stringify(encrypted, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `quantapay-vault-${state.wallet.spend_pk_hash.slice(0, 8)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  document.getElementById('export-pass').value = '';
  showToast('Encrypted AES-256-GCM vault downloaded!');
}

// ---------- Delegated Staking (Stake Under a Validator) ----------
async function refreshDelegatedStaking() {
  const base = state.rpcUrl.replace(/\/+$/, '');
  const valTbody = document.getElementById('stake-validators-tbody');
  const myTbody = document.getElementById('stake-my-tbody');
  const sel = document.getElementById('delegate-val-select');
  try {
    const [vRes, dRes] = await Promise.all([
      rpcFetch(`/api/validators`).then(r => r.json()),
      state.wallet
        ? rpcFetch(`/api/staking/delegations?delegator=${encodeURIComponent(state.wallet.spend_pk_hash)}`).then(r => r.json())
        : Promise.resolve({ delegations: [] }),
    ]);
    const vals = vRes.validators || [];
    if (vRes.height) state.lastHeight = vRes.height;
    document.getElementById('stake-active-count').textContent = `${vRes.active_count ?? vals.length} / ${vRes.max_validators || 64}`;
    document.getElementById('stake-epoch-info').textContent = `Next epoch: #${vRes.next_epoch_height || '—'}`;
    document.getElementById('stake-total-net').textContent = vRes.total_active_stake_qtp || '—';
    const mult = vRes.max_delegation_multiplier || 0;
    const satPct = ((vRes.saturation_cap_bps || 0) / 100).toFixed(0);
    const minDelText = `Min ${vRes.min_delegation_qtp || '10 QTP'}`;
    const capParts = [];
    if (mult > 0) capParts.push(`Cap ${mult}x bond`);
    if (Number(satPct) > 0) capParts.push(`${satPct}% sat`);
    document.getElementById('stake-min-del').textContent = capParts.length ? `${minDelText} · ${capParts.join(' · ')}` : minDelText;

    const prevSelected = sel.value;
    const activeVals = vals.filter(v => v.status === 'ACTIVE');
    sel.innerHTML = activeVals.length
      ? activeVals.map(v => {
          const isFull = v.max_delegation_atomic > 0 && !v.delegation_remaining_atomic;
          const tag = isFull ? ' [FULL]' : (v.saturated ? ' [SATURATED]' : '');
          return `<option value="${escapeHtml(v.validator_id)}">${escapeHtml(v.moniker || v.validator_id.slice(0, 12))}${tag} · ${((v.commission_bps || 500) / 100).toFixed(1)}% comm · ${escapeHtml(v.total_stake_qtp || v.stake_qtp)}</option>`;
        }).join('')
      : '<option value="">No ACTIVE validators available</option>';
    if (prevSelected && activeVals.some(v => v.validator_id === prevSelected)) sel.value = prevSelected;

    valTbody.innerHTML = vals.length
      ? vals.map(v => {
          const isFull = v.max_delegation_atomic > 0 && !v.delegation_remaining_atomic;
          const capHint = v.max_delegation_atomic > 0
            ? (isFull
                ? `<span class="pill pill-rose" style="font-size:10px; padding:1px 6px;">FULL (${escapeHtml(v.max_delegation_qtp || '')})</span>`
                : `<div class="muted" style="font-size:11px;">Cap: ${escapeHtml(v.delegation_remaining_qtp || '0 QTP')} left</div>`)
            : '';
          const satBadge = v.saturated
            ? `<span class="pill pill-amber" style="font-size:10px; padding:1px 6px;" title="Exceeds ${(vRes.saturation_cap_bps || 1500)/100}% weight cap — rewards diluted">SATURATED (${((v.saturation_bps || 10000)/100).toFixed(0)}%)</span>`
            : (v.saturation_bps ? `<div class="muted" style="font-size:11px;">Sat: ${((v.saturation_bps)/100).toFixed(0)}%${v.effective_voting_weight_qtp ? ` · BFT ${escapeHtml(v.effective_voting_weight_qtp)}` : ''}</div>` : '');
          return `
        <tr>
          <td><strong>${escapeHtml(v.moniker || 'validator')}</strong><div class="mono muted" style="font-size:11px;">${escapeHtml(v.validator_id.slice(0, 16))}…</div></td>
          <td><span class="pill ${v.status === 'ACTIVE' ? 'pill-emerald' : ''}">${escapeHtml(v.status)}</span></td>
          <td class="mono">${escapeHtml(v.stake_qtp || '0 QTP')}</td>
          <td class="mono" style="color:var(--emerald);">${escapeHtml(v.delegated_stake_qtp || '0 QTP')} <span class="muted">(${v.delegator_count || 0})</span>${capHint}</td>
          <td class="mono" style="color:var(--cyan);">${escapeHtml(v.total_stake_qtp || v.stake_qtp || '0 QTP')}${satBadge}</td>
          <td class="mono">${((v.commission_bps || 500) / 100).toFixed(1)}%</td>
          <td>${v.status === 'ACTIVE' ? `<button class="btn btn-primary btn-sm" ${isFull ? 'disabled title="Validator delegation cap reached"' : ''} data-click="selectValidatorForDelegation('${jsArg(v.validator_id)}')">${isFull ? 'Full' : 'Delegate'}</button>` : '<span class="muted">—</span>'}</td>
        </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="muted">No validators found.</td></tr>';

    const dels = dRes.delegations || [];
    let totalDel = 0, totalPend = 0, totalClaimed = 0;
    dels.forEach(d => {
      if (d.status === 'ACTIVE') totalDel += (d.amount_atomic || 0);
      totalPend += (d.pending_rewards_atomic || 0);
      totalClaimed += (d.total_claimed_atomic || 0);
    });
    document.getElementById('stake-my-delegated').textContent = `${(totalDel / 1e8).toFixed(4)} QTP`;
    document.getElementById('stake-my-count').textContent = `${dels.length} position${dels.length === 1 ? '' : 's'}`;
    document.getElementById('stake-my-rewards').textContent = `${(totalPend / 1e8).toFixed(6)} QTP`;
    document.getElementById('stake-my-claimed').textContent = `Claimed: ${(totalClaimed / 1e8).toFixed(6)} QTP`;

    myTbody.innerHTML = dels.length
      ? dels.map(d => `
        <tr>
          <td><strong>${escapeHtml(d.validator_moniker || d.validator_id.slice(0, 12))}</strong><div class="mono muted" style="font-size:11px;">${escapeHtml(d.validator_id.slice(0, 16))}…</div></td>
          <td class="mono">${escapeHtml(d.amount_qtp)}</td>
          <td class="mono" style="color:var(--amber);">${escapeHtml(d.pending_rewards_qtp)}</td>
          <td class="mono" style="color:var(--emerald);">${escapeHtml(d.total_claimed_qtp)}</td>
          <td><span class="pill ${d.status === 'ACTIVE' ? 'pill-emerald' : ''}">${escapeHtml(d.status)}</span></td>
          <td class="inline-row">
            <button class="btn btn-emerald btn-sm" ${(d.pending_rewards_atomic || 0) === 0 ? 'disabled' : ''} data-click="doClaimStakingRewards('${jsArg(d.validator_id)}')">Claim</button>
            ${d.status === 'ACTIVE' ? `<button class="btn btn-secondary btn-sm" data-click="doUndelegateStake('${jsArg(d.validator_id)}')">Undelegate</button>` : `<span class="muted" style="font-size:11px;">Unbonds #${Number(d.unbond_complete_height) || 0}</span>`}
          </td>
        </tr>`).join('')
      : '<tr><td colspan="6" class="muted">No delegations yet. Select an active validator above to delegate and earn block rewards!</td></tr>';
  } catch (err) {
    valTbody.innerHTML = `<tr><td colspan="7" class="muted">Failed to load validators: ${escapeHtml(err.message)}</td></tr>`;
  }
}

function selectValidatorForDelegation(valID) {
  const sel = document.getElementById('delegate-val-select');
  sel.value = valID;
  sel.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function doDelegateStake() {
  const errBox = document.getElementById('delegate-error');
  const okBox = document.getElementById('delegate-result');
  errBox.classList.add('hidden');
  okBox.classList.add('hidden');
  try {
    if (!state.wallet) throw new Error('Unlock your wallet first');
    const valID = document.getElementById('delegate-val-select').value;
    if (!valID) throw new Error('Select an ACTIVE validator');
    const amtQTP = parseFloat(document.getElementById('delegate-amount-qtp').value);
    if (!amtQTP || amtQTP < 10) throw new Error('Minimum delegation is 10 QTP');
    const amtAtomic = String(Math.round(amtQTP * 1e8));
    const signed = wasmCall('signDelegate', state.wallet.seed_hex, valID, state.wallet.address, amtAtomic, Math.floor(Date.now() / 1000));
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/staking/delegate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    if (data.consensus_replicated) {
      okBox.textContent = `✓ Delegation StateOp submitted to BFT consensus (${data.op_id ? data.op_id.slice(0, 12) + '…' : 'queued'})! Confirmation arrives in ~3s.`;
    } else {
      const del = data.delegation || {};
      okBox.textContent = `✓ Delegated ${del.amount_qtp || `${amtQTP} QTP`} under ${del.validator_moniker || valID.slice(0, 12)}! Rewards will accrue on every new block.`;
    }
    okBox.classList.remove('hidden');
    showToast('Delegation confirmed!');
    refreshDelegatedStaking();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove('hidden');
  }
}

async function doClaimStakingRewards(valID) {
  try {
    const signed = wasmCall('signClaimRewards', state.wallet.seed_hex, valID, Math.floor(Date.now() / 1000));
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/staking/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast(data.consensus_replicated ? 'Reward claim submitted to BFT consensus!' : `Claimed ${data.claimed_qtp || 'rewards'}!`);
    refreshDelegatedStaking();
  } catch (err) {
    showToast(`Claim error: ${err.message}`);
  }
}

async function doUndelegateStake(valID) {
  try {
    const signed = wasmCall('signUndelegate', state.wallet.seed_hex, valID, state.lastHeight || 0);
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/staking/undelegate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast(
      data.consensus_replicated
        ? 'Undelegation submitted to BFT consensus!'
        : `Undelegating — completes at block #${data.delegation?.unbond_complete_height ?? 'soon'}`
    );
    refreshDelegatedStaking();
  } catch (err) {
    showToast(`Undelegate error: ${err.message}`);
  }
}

// ---------- P2P Swap Orderbook (Buy / Sell QTP + Maker Offers) ----------
async function refreshSwapOrderbook() {
  const asset = document.getElementById('ob-filter-asset').value;
  const side = document.getElementById('ob-filter-side').value;
  const tbody = document.getElementById('ob-offers-tbody');
  const fillsWrap = document.getElementById('ob-my-fills-wrap');
  const fillsTbody = document.getElementById('ob-fills-tbody');
  try {
    const params = new URLSearchParams();
    if (state.wallet) params.set('participant', state.wallet.spend_pk_hash);
    const res = await rpcFetch(`/api/swaps/offers?${params.toString()}`).then(r => r.json());
    const allOpen = (res.offers || []).filter(o => o.status === 'OPEN');
    state.swapOffersCache = allOpen;
    updateQuickSwapQuote();

    const offers = allOpen.filter(o => (!asset || o.counter_asset === asset) && (!side || o.side === side));
    tbody.innerHTML = offers.length
      ? offers.map(o => {
          const isMine = state.wallet && o.maker_pk_hash === state.wallet.spend_pk_hash;
          const badge = o.side === 'SELL_QTP'
            ? '<span class="pill pill-emerald">Buy QTP</span>'
            : '<span class="pill">Sell QTP</span>';
          return `<tr>
            <td>${badge}</td>
            <td><strong>${escapeHtml(o.counter_asset)}</strong> <span class="muted">(${escapeHtml(o.counter_chain)})</span></td>
            <td class="mono">${escapeHtml(o.price_per_qtp)} ${escapeHtml(o.counter_asset)}</td>
            <td class="mono">${escapeHtml(o.min_qtp)} – ${escapeHtml(o.max_qtp)}</td>
            <td class="mono" style="color:var(--cyan);">${escapeHtml(o.available_qtp)}</td>
            <td>${escapeHtml(o.maker_label || o.maker_pk_hash.slice(0, 12))}${o.maker_counterparty_addr ? `<div class="mono muted" style="font-size:10px;">${escapeHtml(o.maker_counterparty_addr.slice(0, 20))}…</div>` : ''}</td>
            <td class="inline-row">
              <button class="btn btn-emerald btn-sm" data-click="doTakeSwapOffer('${jsArg(o.id)}', '${jsArg(o.counter_asset)}', '${jsArg(o.counter_chain)}', '${jsArg(o.maker_pk_hash)}', '${jsArg(o.price_per_qtp)}', '${jsArg(o.side)}')">Take Quote</button>
              ${isMine ? `<button class="btn btn-secondary btn-sm" data-click="doCancelSwapOffer('${jsArg(o.id)}')">Cancel</button>` : ''}
            </td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="muted">No open offers matching filter. Click "+ Post My Own Liquidity Offer" below or run <code>pqpay swap maker</code>!</td></tr>';

    const fills = res.fills || [];
    if (fills.length > 0) {
      fillsWrap.classList.remove('hidden');
      fillsTbody.innerHTML = fills.map(f => {
        const fillBadge = f.status === 'COMPLETED' ? 'pill-emerald' : (f.status === 'SWAP_LOCKED' ? 'pill-cyan' : 'pill-amber');
        const hasSaved = Boolean(findSavedSwapSecret(f.hash_lock, f.swap_id, f.xmr_refund_pub));
        return `
        <tr>
          <td class="mono">${escapeHtml(f.id.slice(0, 12))}…</td>
          <td>${escapeHtml(f.side)} · <strong>${escapeHtml(f.counter_asset)}</strong></td>
          <td class="mono">${escapeHtml(f.qtp_amount)}</td>
          <td class="mono">${escapeHtml(f.counter_amount)} ${escapeHtml(f.counter_asset)}</td>
          <td><span class="pill ${fillBadge}">${escapeHtml(f.status)}</span> ${hasSaved ? '<span class="pill pill-cyan">🔑 Secret</span>' : ''}</td>
          <td class="mono">${f.swap_id && !/^0+$/.test(f.swap_id) ? escapeHtml(f.swap_id.slice(0, 14)) + '…' : '<span class="muted">Waiting for Maker lock…</span>'}</td>
        </tr>`;
      }).join('');
    } else {
      fillsWrap.classList.add('hidden');
    }
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">Failed to load orderbook: ${escapeHtml(err.message)}</td></tr>`;
  }
}

async function doPostSwapOffer() {
  const errBox = document.getElementById('ob-error');
  const okBox = document.getElementById('ob-result');
  errBox.classList.add('hidden');
  okBox.classList.add('hidden');
  try {
    if (!state.wallet) throw new Error('Unlock your wallet first');
    const minQ = parseFloat(document.getElementById('ob-post-min').value);
    const maxQ = parseFloat(document.getElementById('ob-post-max').value);
    const availQ = parseFloat(document.getElementById('ob-post-avail').value);
    const payload = {
      side: document.getElementById('ob-post-side').value,
      maker_address: state.wallet.address,
      maker_counterparty_addr: document.getElementById('ob-post-counter-addr').value.trim(),
      maker_label: document.getElementById('ob-post-label').value.trim(),
      counter_asset: document.getElementById('ob-post-asset').value,
      price_per_qtp: document.getElementById('ob-post-price').value.trim(),
      min_qtp_atomic: Math.round(minQ * 1e8),
      max_qtp_atomic: Math.round(maxQ * 1e8),
      available_qtp_atomic: Math.round(availQ * 1e8),
      ttl_blocks: 1440,
      nonce: Math.floor(Date.now() / 1000),
    };
    const signed = wasmCall('signPostOffer', state.wallet.seed_hex, JSON.stringify(payload));
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/swaps/offers/post`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    okBox.textContent = `✓ Live Offer ${data.offer.id.slice(0, 12)}… posted (${data.offer.side} ${data.offer.available_qtp} @ ${data.offer.price_per_qtp} ${data.offer.counter_asset}/QTP)!`;
    okBox.classList.remove('hidden');
    showToast('Liquidity offer posted!');
    refreshSwapOrderbook();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove('hidden');
  }
}

async function doTakeSwapOffer(offerID, asset, chain, makerPK, price, makerSide = '', overrideQtpAmt = null) {
  const errBox = document.getElementById('ob-error');
  const okBox = document.getElementById('ob-result');
  const qsErr = document.getElementById('qs-error');
  const qsOk = document.getElementById('qs-result');
  errBox?.classList.add('hidden');
  okBox?.classList.add('hidden');
  qsErr?.classList.add('hidden');
  qsOk?.classList.add('hidden');
  try {
    if (!state.wallet) throw new Error('Unlock your wallet first');
    const qtpAmt = overrideQtpAmt !== null ? overrideQtpAmt : parseFloat(document.getElementById('ob-take-qtp').value);
    if (!qtpAmt || qtpAmt <= 0) throw new Error('Enter a valid Take Amount (QTP) above');

    const isXMR = asset === 'XMR';
    let hashLockHex = '';
    let xmrRefundPubHex = '';
    const secretBox = document.getElementById('swap-secret-box');

    if (isXMR) {
      const sh = wasmCall('generateXMRKeyShare');
      hashLockHex = sh.public_spend_hex;
      // Leave xmr_refund_pub_hex empty: the Maker supplies their own refund share P_B when locking QTP (R8-P9-1).
      xmrRefundPubHex = '';
      recordSwapSecret({
        kind: 'XMR',
        hash_lock_hex: sh.public_spend_hex,
        xmr_private_spend_hex: sh.private_spend_hex,
        xmr_public_spend_hex: sh.public_spend_hex,
        xmr_private_view_hex: sh.private_view_hex,
        offer_id: offerID,
        asset,
        created_at: Date.now(),
      });
      if (secretBox) {
        secretBox.innerHTML =
          `<strong style="color:var(--amber);">XMR Spend Share s (SAVED IN VAULT):</strong> ${escapeHtml(sh.private_spend_hex)}<br/>` +
          `<strong style="color:var(--emerald);">XMR Public Spend P:</strong> ${escapeHtml(sh.public_spend_hex)}`;
        secretBox.classList.remove('hidden');
      }
      if (document.getElementById('xmr-pub-b')) {
        document.getElementById('xmr-pub-b').value = sh.public_spend_hex;
        document.getElementById('xmr-view-b').value = sh.private_view_hex;
      }
    } else {
      const sec = wasmCall('generateSwapSecret');
      state.swapSecret = sec;
      hashLockHex = sec.hash_lock_hex;
      recordSwapSecret({
        kind: 'HTLC',
        preimage_hex: sec.preimage_hex,
        hash_lock_hex: sec.hash_lock_hex,
        offer_id: offerID,
        asset,
        created_at: Date.now(),
      });
      if (secretBox) {
        const preDisplay = String(sec.preimage_hex || '').startsWith('0x') ? sec.preimage_hex : '0x' + sec.preimage_hex;
        const hlDisplay = String(sec.hash_lock_hex || '').startsWith('0x') ? sec.hash_lock_hex : '0x' + sec.hash_lock_hex;
        secretBox.innerHTML = `<strong>Preimage (SAVED IN VAULT):</strong> ${escapeHtml(preDisplay)}<br/><strong>SHA-256 HashLock:</strong> ${escapeHtml(hlDisplay)}`;
        secretBox.classList.remove('hidden');
        document.getElementById('btn-copy-preimage')?.classList.remove('hidden');
        document.getElementById('btn-copy-hashlock')?.classList.remove('hidden');
      }
      if (document.getElementById('evm-preimage')) document.getElementById('evm-preimage').value = sec.preimage_hex;
    }

    const extAddr = getExternalReceivingAddr(asset);
    const takeParams = {
      offer_id: offerID,
      taker_address: state.wallet.address,
      taker_counterparty_addr: extAddr,
      qtp_amount_atomic: Math.round(qtpAmt * 1e8),
      hash_lock_hex: hashLockHex,
      xmr_refund_pub_hex: xmrRefundPubHex,
      nonce: Math.floor(Date.now() / 1000),
    };
    const evmRcptEl = document.getElementById('evm-recipient');
    if (evmRcptEl && !evmRcptEl.value.trim() && state.externalAddrs && state.externalAddrs.evm) {
      evmRcptEl.value = state.externalAddrs.evm;
    }
    const signed = wasmCall('signTakeOffer', state.wallet.seed_hex, JSON.stringify(takeParams));
    const resp = await rpcFetch(`/api/swaps/offers/take`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);

    // Auto-populate downstream Advanced swap form so nothing needs manual copy-paste.
    const counterEst = data.fill?.counter_amount || String(qtpAmt * (parseFloat(price) || 0));
    if (document.getElementById('swap-direction')) {
      document.getElementById('swap-direction').value = makerSide === 'BUY_QTP' ? 'QTP_TO_EVM' : 'EVM_TO_QTP';
    }
    if (document.getElementById('swap-qtp-amt')) document.getElementById('swap-qtp-amt').value = String(qtpAmt);
    if (document.getElementById('swap-evm-chain') && chain) document.getElementById('swap-evm-chain').value = chain;
    if (document.getElementById('swap-evm-token') && asset) document.getElementById('swap-evm-token').value = asset;
    if (document.getElementById('swap-evm-amt')) document.getElementById('swap-evm-amt').value = counterEst;
    if (document.getElementById('swap-hashlock')) document.getElementById('swap-hashlock').value = hashLockHex;
    if (document.getElementById('swap-rcpt-pk') && makerPK) document.getElementById('swap-rcpt-pk').value = makerPK;
    if (document.getElementById('swap-xmr-refund-pub') && xmrRefundPubHex) document.getElementById('swap-xmr-refund-pub').value = '0x' + xmrRefundPubHex;
    if (document.getElementById('swap-evm-mode')) {
      document.getElementById('swap-evm-mode').value =
        asset === 'XMR' ? 'XMR_ED25519' : (asset === 'BTC' ? 'BTC_HTLC' : (asset === 'ZEC' ? 'ZEC_P2SH' : 'EPHEMERAL_CREATE2'));
    }
    autoFillEvmTokenContract();

    const msgHtml = `✓ Order Fill <code>${escapeHtml(data.fill.id.slice(0, 12))}…</code> reserved (${escapeHtml(data.fill.qtp_amount)} ⇄ <strong>${escapeHtml(data.fill.counter_amount)} ${escapeHtml(asset)}</strong>)! Your fresh ${isXMR ? 'XMR split-key share' : 'HTLC secret'} is encrypted in your vault — track progress below.`;
    if (okBox) { okBox.innerHTML = msgHtml; okBox.classList.remove('hidden'); }
    if (qsOk) { qsOk.innerHTML = msgHtml; qsOk.classList.remove('hidden'); }
    showToast('Quote reserved & secret encrypted in vault!');
    refreshSwapTabAll();
  } catch (err) {
    if (errBox) { errBox.textContent = err.message; errBox.classList.remove('hidden'); }
    if (qsErr) { qsErr.textContent = err.message; qsErr.classList.remove('hidden'); }
  }
}

async function doCancelSwapOffer(offerID) {
  try {
    const signed = wasmCall('signCancelOffer', state.wallet.seed_hex, offerID);
    const base = state.rpcUrl.replace(/\/+$/, '');
    const resp = await rpcFetch(`/api/swaps/offers/cancel`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast('Offer canceled');
    refreshSwapOrderbook();
  } catch (err) {
    showToast(`Cancel failed: ${err.message}`);
  }
}

// ---------- RPC Settings (Multi-Sentry Pool) ----------
function saveRPCUrl() {
  const raw = document.getElementById('rpc-url-input').value.trim();
  if (!raw) return;
  const eps = parseRpcEndpoints(raw);
  state.syncCancelToken++;
  state.syncInFlight = false;
  state.rpcEndpoints = eps;
  state.rpcUrl = eps[0];
  state.sseErrorCount = 0;
  state.scannedUntil = 0;
  state.ownedNotesByLeaf = {};
  state.lastOutputs = [];
  state.lastHeight = 0;
  localStorage.setItem(RPC_STORAGE_KEY, eps[0]);
  localStorage.setItem(RPC_POOL_STORAGE_KEY, eps.join(', '));
  document.getElementById('rpc-url-input').value = eps.join(', ');
  updateRPCStatusBadge();
  showToast(`Saved ${eps.length} RPC sentry endpoint${eps.length > 1 ? 's' : ''} (primary: ${eps[0]})`);
  syncChainState();
  connectLiveSSE();
  if (eps.length >= 2) verifyCrossSentryConsensus();
}

function resetDefaultRPC() {
  state.syncCancelToken++;
  state.syncInFlight = false;
  state.rpcEndpoints = [DEFAULT_RPC];
  state.rpcUrl = DEFAULT_RPC;
  state.sseErrorCount = 0;
  state.scannedUntil = 0;
  state.ownedNotesByLeaf = {};
  state.lastOutputs = [];
  state.lastHeight = 0;
  localStorage.setItem(RPC_STORAGE_KEY, DEFAULT_RPC);
  localStorage.setItem(RPC_POOL_STORAGE_KEY, DEFAULT_RPC);
  document.getElementById('rpc-url-input').value = DEFAULT_RPC;
  updateRPCStatusBadge();
  showToast('RPC reset to explorer.quantapay.org');
  syncChainState();
  connectLiveSSE();
}

// ---------- Phase 10.4 Optional Turbo Light Scan Server (qtpvk1... Read-Only) ----------
function updateScanServerBadge() {
  const pill = document.getElementById('scan-server-pill');
  if (!pill) return;
  if (!state.scanServerUrl) {
    pill.className = 'pill';
    pill.textContent = 'Off (Direct Local Scan)';
    return;
  }
  let host = state.scanServerUrl;
  try { host = new URL(state.scanServerUrl).host; } catch {}
  if (state.scanServerUsedLastSync) {
    pill.className = 'pill pill-emerald';
    pill.textContent = `⚡ Turbo Active (${host})`;
  } else {
    pill.className = 'pill pill-cyan';
    pill.textContent = `Configured (${host})`;
  }
}

async function trySyncViaScanServer(myToken, newlyDiscoveredInSync) {
  const base = state.scanServerUrl.replace(/\/+$/, '');
  if (!base || !state.wallet || !state.wallet.viewing_key) return null;

  // 1. Register ONLY read-only qtpvk1... (ZERO SpendKey!) to obtain per-account X-Scan-Token.
  const regHeaders = { 'Content-Type': 'application/json' };
  if (state.scanServerAdminToken) {
    regHeaders['Authorization'] = `Bearer ${state.scanServerAdminToken}`;
  }
  const regResp = await fetch(`${base}/api/scan/register`, {
    method: 'POST',
    headers: regHeaders,
    body: JSON.stringify({
      viewing_key: state.wallet.viewing_key,
      birthday_leaf: state.scannedUntil || 0,
    }),
  });
  if (!regResp.ok) {
    const txt = await regResp.text().catch(() => '');
    throw new Error(`HTTP ${regResp.status}${txt ? ' ' + txt.slice(0, 80) : ''}`);
  }
  const regData = await regResp.json();
  if (!regData.auth_token) throw new Error('missing auth_token');
  state.scanServerAuthToken = regData.auth_token;

  // 2. Fetch ONLY this wallet's matched raw compact_outputs starting from state.scannedUntil.
  let since = state.scannedUntil || 0;
  let height = state.lastHeight || 0;
  let root = state.lastRoot || '';
  let minFee = state.minTxFee || 10000;
  let scannedUntil = since;
  const allMatched = [];

  while (true) {
    if (myToken !== state.syncCancelToken || !state.wallet) return null;
    const resp = await fetch(`${base}/api/scan/notes?since=${since}&limit=4000`, {
      headers: { 'X-Scan-Token': state.scanServerAuthToken },
    });
    if (!resp.ok) throw new Error(`notes HTTP ${resp.status}`);
    const page = await resp.json();
    height = page.height || height;
    root = page.state_root || root;
    minFee = page.min_tx_fee || minFee;
    scannedUntil = Math.max(scannedUntil, page.scanned_until || 0);
    const batch = Array.isArray(page.compact_outputs) ? page.compact_outputs : [];
    for (const item of batch) allMatched.push(item);
    if (!page.has_more || batch.length === 0 || (page.next_since || 0) <= since) {
      break;
    }
    since = page.next_since;
  }

  // 3. Trustlessly decrypt, verify Poseidon commitments, and derive SpendKey nullifiers LOCALLY in WASM!
  for (let off = 0; off < allMatched.length; off += WASM_SCAN_SLICE_SIZE) {
    if (myToken !== state.syncCancelToken || !state.wallet) return null;
    const slice = allMatched.slice(off, off + WASM_SCAN_SLICE_SIZE);
    const scan = await wasmCallAsync('scanOutputs', state.wallet.seed_hex, JSON.stringify(slice));
    for (const n of (scan.notes || [])) {
      if (!state.ownedNotesByLeaf[n.leaf_index]) newlyDiscoveredInSync.push(n);
      state.ownedNotesByLeaf[n.leaf_index] = n;
    }
  }

  return { height, root, minFee, scannedUntil };
}

function saveScanServerConfig() {
  const url = (document.getElementById('scan-server-url-input')?.value || '').trim().replace(/\/+$/, '');
  const tok = (document.getElementById('scan-server-token-input')?.value || '').trim();
  const banner = document.getElementById('scan-server-banner');
  if (url && !/^https?:\/\/.+/i.test(url)) {
    if (banner) {
      banner.className = 'banner banner-err';
      banner.textContent = 'Scan Server URL must start with http:// or https://';
      banner.classList.remove('hidden');
    }
    return;
  }
  if (banner) banner.classList.add('hidden');
  state.scanServerUrl = url;
  state.scanServerAdminToken = tok;
  state.scanServerAuthToken = '';
  if (url) {
    localStorage.setItem(SCAN_SERVER_URL_KEY, url);
    if (tok) localStorage.setItem(SCAN_SERVER_ADMIN_TOKEN_KEY, tok);
    else localStorage.removeItem(SCAN_SERVER_ADMIN_TOKEN_KEY);
    showToast(`Saved Turbo Scan Server (${url}) — syncing…`);
  } else {
    localStorage.removeItem(SCAN_SERVER_URL_KEY);
    localStorage.removeItem(SCAN_SERVER_ADMIN_TOKEN_KEY);
    showToast('Turbo Scan Server disabled (using direct local scan)');
  }
  updateScanServerBadge();
  if (state.wallet) syncChainState();
}

function disableScanServer() {
  const urlEl = document.getElementById('scan-server-url-input');
  const tokEl = document.getElementById('scan-server-token-input');
  if (urlEl) urlEl.value = '';
  if (tokEl) tokEl.value = '';
  state.scanServerUrl = '';
  state.scanServerAdminToken = '';
  state.scanServerAuthToken = '';
  state.scanServerUsedLastSync = false;
  localStorage.removeItem(SCAN_SERVER_URL_KEY);
  localStorage.removeItem(SCAN_SERVER_ADMIN_TOKEN_KEY);
  document.getElementById('scan-server-banner')?.classList.add('hidden');
  updateScanServerBadge();
  showToast('Turbo Scan Server disabled — direct zero-trust local scan active');
}

async function testScanServerConnection() {
  const url = (document.getElementById('scan-server-url-input')?.value || '').trim().replace(/\/+$/, '');
  const banner = document.getElementById('scan-server-banner');
  if (!banner) return;
  if (!/^https?:\/\/.+/i.test(url)) {
    banner.className = 'banner banner-err';
    banner.textContent = 'Enter a valid http:// or https:// Scan Server URL first.';
    banner.classList.remove('hidden');
    return;
  }
  banner.className = 'banner';
  banner.textContent = `Probing ${url}/api/scan/status…`;
  banner.classList.remove('hidden');
  try {
    const t0 = performance.now();
    const resp = await fetch(`${url}/api/scan/status`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const st = await resp.json();
    const ms = Math.round(performance.now() - t0);
    banner.className = 'banner banner-ok';
    banner.textContent = `✓ Reachable in ${ms} ms · Height #${(st.upstream_height || 0).toLocaleString()} · ${(st.indexed_outputs || 0).toLocaleString()} outputs indexed · SSE ${st.sse_connected ? 'LIVE' : 'polling'} · Accounts ${st.accounts_count || 0}/${st.max_accounts || 256}`;
  } catch (e) {
    banner.className = 'banner banner-err';
    banner.textContent = `Connection failed: ${e.message}`;
  }
}

// ---------- Phase 10.5C: Native Zero-Custody USD / Yield-Funded L1 Subscriptions ----------
let lastResolvedSubMerchant = null;

function updateSubFormHints() {
  const denom = (document.getElementById('sub-denom')?.value || 'USD').toUpperCase();
  const usdEl = document.getElementById('sub-usd-amt');
  const usdLbl = document.getElementById('sub-usd-label');
  const maxEl = document.getElementById('sub-max-qtp');
  const maxLbl = document.getElementById('sub-maxqtp-label');
  const depLbl = document.getElementById('sub-deposit-label');
  if (denom === 'QUSD') {
    if (usdLbl) usdLbl.textContent = 'Cycle Price (qUSD)';
    if (usdEl) usdEl.disabled = false;
    if (maxLbl) maxLbl.textContent = 'Max QTP (unused in qUSD)';
    if (maxEl) maxEl.disabled = true;
    if (depLbl) depLbl.textContent = 'Initial Buffer (qUSD)';
  } else if (denom === 'QTP') {
    if (usdLbl) usdLbl.textContent = 'Cycle Price (unused)';
    if (usdEl) usdEl.disabled = true;
    if (maxLbl) maxLbl.textContent = 'Fixed QTP / Pull';
    if (maxEl) maxEl.disabled = false;
    if (depLbl) depLbl.textContent = 'Initial Buffer (QTP)';
  } else {
    if (usdLbl) usdLbl.textContent = 'Cycle Price (USD)';
    if (usdEl) usdEl.disabled = false;
    if (maxLbl) maxLbl.textContent = 'Max QTP / Pull (Crash Guard)';
    if (maxEl) maxEl.disabled = false;
    if (depLbl) depLbl.textContent = 'Initial Buffer (QTP)';
  }
}

async function resolveSubMerchantHint() {
  const raw = (document.getElementById('sub-merchant-to')?.value || '').trim();
  const hint = document.getElementById('sub-merchant-hint');
  const pkWrap = document.getElementById('sub-merchant-pk-wrap');
  const pkInput = document.getElementById('sub-merchant-pk');
  lastResolvedSubMerchant = null;
  if (!raw) {
    if (hint) hint.innerHTML = 'Enter an <span class="mono">@handle</span> or <span class="mono">qtp1s...</span> to auto-resolve &amp; SHA3-verify the merchant\'s ML-DSA-87 ID.';
    if (pkWrap) pkWrap.classList.add('hidden');
    return null;
  }
  if (raw.startsWith('@') || raw.toLowerCase().startsWith('qtp1s')) {
    try {
      const resp = await rpcFetch(`/api/directory/resolve?q=${encodeURIComponent(raw)}`);
      const rec = await resp.json();
      if (!resp.ok) throw new Error(rec.error || `HTTP ${resp.status}`);
      const checkPtr = raw.toLowerCase().startsWith('qtp1s') ? raw : rec.pointer;
      const ver = wasmCall('verifyShortPointer', checkPtr, rec.address);
      if (!ver || !ver.valid) throw new Error('SHA3-256 pointer verification FAILED!');
      lastResolvedSubMerchant = {
        address: rec.address,
        spend_pk_hash: rec.spend_pk_hash,
        label: rec.handle ? `@${rec.handle}` : (rec.label || rec.pointer.slice(0, 14) + '…'),
      };
      if (pkInput) pkInput.value = rec.spend_pk_hash;
      if (pkWrap) pkWrap.classList.add('hidden');
      if (hint) {
        hint.innerHTML = `<span style="color:var(--emerald);">✓ SHA3-256 Verified: ${escapeHtml(lastResolvedSubMerchant.label)}</span> · SpendPK <span class="mono">${escapeHtml(rec.spend_pk_hash.slice(0, 16))}…</span>`;
      }
      return lastResolvedSubMerchant;
    } catch (e) {
      if (hint) hint.innerHTML = `<span style="color:var(--rose);">✗ Resolve failed: ${escapeHtml(e.message)}</span>`;
      if (pkWrap) pkWrap.classList.remove('hidden');
      return null;
    }
  }
  if (pkWrap) pkWrap.classList.remove('hidden');
  if (hint) hint.innerHTML = 'Raw <span class="mono">qtpzk1...</span> detected — also enter the merchant\'s 64-hex SpendPKHash below (or use their <span class="mono">@handle</span> / <span class="mono">qtp1s...</span>).';
  return null;
}

async function doCreateSubscription() {
  const banner = document.getElementById('sub-banner');
  const btn = document.getElementById('btn-sub-create');
  if (!state.wallet) { showToast('Unlock your wallet first'); return; }
  if (banner) banner.classList.add('hidden');
  try {
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Signing ML-DSA-87…';
    const rawTo = (document.getElementById('sub-merchant-to')?.value || '').trim();
    const plan = (document.getElementById('sub-plan-name')?.value || '').trim();
    if (!rawTo || !plan) throw new Error('Merchant and Plan Name are required');

    let merchantAddr = rawTo;
    let merchantPK = (document.getElementById('sub-merchant-pk')?.value || '').trim();
    let merchantLabel = '';
    if (rawTo.startsWith('@') || rawTo.toLowerCase().startsWith('qtp1s')) {
      const resolved = await resolveSubMerchantHint();
      if (!resolved) throw new Error('Could not resolve & SHA3-verify merchant @handle / qtp1s... pointer');
      merchantAddr = resolved.address;
      merchantPK = resolved.spend_pk_hash;
      merchantLabel = resolved.label;
    }
    if (!/^[0-9a-fA-F]{64}$/.test(merchantPK)) {
      throw new Error('Valid 64-hex Merchant SpendPKHash is required');
    }
    const denom = (document.getElementById('sub-denom')?.value || 'USD').toUpperCase();
    const usdAmt = parseFloat(document.getElementById('sub-usd-amt')?.value || '0') || 0;
    const maxQTP = parseFloat(document.getElementById('sub-max-qtp')?.value || '0') || 0;
    const period = Math.max(1, parseInt(document.getElementById('sub-period')?.value || '60', 10) || 60);
    const funding = (document.getElementById('sub-funding')?.value || 'YIELD_FIRST_FALLBACK').toUpperCase();
    const settle = (document.getElementById('sub-settle')?.value || 'USDC').toUpperCase();
    const deposit = parseFloat(document.getElementById('sub-deposit')?.value || '0') || 0;

    const amountMicroUSD = (denom === 'USD' || denom === 'QUSD') ? Math.round(usdAmt * 1e6) : 0;
    const maxQTPAtomic = (denom === 'USD' || denom === 'QTP') ? Math.round(maxQTP * 1e8) : 0;
    const depositAtomic = denom === 'QUSD' ? Math.round(deposit * 1e6) : Math.round(deposit * 1e8);

    const signed = wasmCall('signCreateSubscription', state.wallet.seed_hex, JSON.stringify({
      merchant_pk_hash: merchantPK,
      merchant_address: merchantAddr,
      merchant_label: merchantLabel,
      plan_name: plan,
      denom,
      amount_micro_usd: amountMicroUSD,
      max_qtp_per_pull_atomic: maxQTPAtomic,
      period_blocks: period,
      funding_mode: funding,
      settlement_asset: settle,
      initial_deposit: depositAtomic,
      nonce: Date.now(),
    }));
    const resp = await rpcFetch('/api/subscriptions/create', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    if (banner) {
      banner.className = 'banner banner-ok';
      banner.textContent = `✓ Zero-Custody L1 Subscription created (${(data.subscription_id || signed.subscription_id || '').slice(0, 14)}…) · ${data.consensus_sync ? 'broadcasting to BFT validators (commits in ~1 block)' : 'active immediately'}`;
      banner.classList.remove('hidden');
    }
    showToast('Zero-Custody Subscription submitted!');
    setTimeout(() => refreshSubscriptions(), 2200);
  } catch (e) {
    if (banner) {
      banner.className = 'banner banner-err';
      banner.textContent = `Subscription failed: ${e.message}`;
      banner.classList.remove('hidden');
    }
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign ML-DSA-87 & Create Zero-Custody Subscription';
  }
}

async function doTopUpSubscription(subID, denom, fromYield) {
  if (!state.wallet) { showToast('Unlock your wallet first'); return; }
  const unit = denom === 'QUSD' ? 'qUSD' : 'QTP';
  const label = fromYield ? `Route real staking yield (${unit}) into subscription buffer:` : `Add ${unit} deposit to subscription buffer:`;
  const raw = prompt(label, denom === 'QUSD' ? '10.00' : '0.25');
  if (raw === null) return;
  const val = parseFloat(raw);
  if (!(val > 0)) { showToast('Enter a positive amount'); return; }
  const addAtomic = denom === 'QUSD' ? Math.round(val * 1e6) : Math.round(val * 1e8);
  try {
    const signed = wasmCall('signTopUpSubscription', state.wallet.seed_hex, subID, addAtomic, !!fromYield, Date.now());
    const resp = await rpcFetch('/api/subscriptions/topup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast(fromYield ? '✓ Staking yield routed into subscription buffer!' : '✓ Subscription buffer topped up!');
    setTimeout(() => refreshSubscriptions(), 2200);
  } catch (e) {
    showToast(`Top-up failed: ${e.message}`);
  }
}

async function doPullSubscription(subID, nextCycle) {
  if (!state.wallet) { showToast('Unlock your wallet first'); return; }
  try {
    const signed = wasmCall('signPullSubscription', state.wallet.seed_hex, subID, Number(nextCycle));
    const resp = await rpcFetch('/api/subscriptions/pull', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast(`⚡ Billing Cycle #${nextCycle} pull submitted!`);
    setTimeout(() => refreshSubscriptions(), 2200);
  } catch (e) {
    showToast(`Pull rejected: ${e.message}`);
  }
}

async function doCancelSubscription(subID) {
  if (!state.wallet) { showToast('Unlock your wallet first'); return; }
  const rec = (state.subById && state.subById[subID]) || null;
  const label = rec ? rec.plan_name : subID.slice(0, 12);
  if (!confirm(`Cancel "${label}" unconditionally and reclaim 100% of the remaining buffer immediately?`)) return;
  try {
    const signed = wasmCall('signCancelSubscription', state.wallet.seed_hex, subID);
    const resp = await rpcFetch('/api/subscriptions/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: signed.request_json,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    showToast('✓ Unconditional 1-Click Cancel submitted — remaining balance refunded!');
    setTimeout(() => refreshSubscriptions(), 2200);
  } catch (e) {
    showToast(`Cancel failed: ${e.message}`);
  }
}

async function refreshSubscriptions() {
  const tbody = document.getElementById('sub-tbody');
  const pill = document.getElementById('sub-oracle-pill');
  if (!tbody) return;
  try {
    const data = await rpcFetch('/api/subscriptions').then(r => r.json());
    if (pill) {
      const twap = data.oracle_twap_micro_usd > 0 ? data.oracle_twap_usd : 'Awaiting 2/3 Votes';
      pill.textContent = `Oracle TWAP: ${twap}${data.oracle_stale_frozen ? ' (STALE PAUSED)' : ''}`;
      pill.className = data.oracle_stale_frozen ? 'pill pill-rose' : (data.oracle_twap_micro_usd > 0 ? 'pill pill-emerald' : 'pill pill-cyan');
    }
    const myPK = state.wallet ? state.wallet.spend_pk_hash : '';
    const showAll = !!document.getElementById('sub-show-all')?.checked;
    const rows = (data.subscriptions || []).filter(s => {
      if (showAll || !myPK) return true;
      return s.subscriber_pk_hash === myPK || s.merchant_pk_hash === myPK;
    });
    state.subById = {};
    for (const s of rows) {
      if (s && s.id) state.subById[s.id] = s;
    }
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">No subscriptions found for this wallet yet. Create a zero-custody subscription above!</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(s => {
      const isSub = myPK && s.subscriber_pk_hash === myPK;
      const isMerch = myPK && s.merchant_pk_hash === myPK;
      const roleBadge = isSub
        ? '<span class="pill pill-cyan" style="font-size:10.5px;">Subscriber</span>'
        : (isMerch ? '<span class="pill pill-emerald" style="font-size:10.5px;">Merchant</span>' : '<span class="pill" style="font-size:10.5px;">Observer</span>');
      const priceDesc = s.denom === 'USD'
        ? `${escapeHtml(s.amount_usd_formatted)} / ${s.period_blocks} blks <div class="muted" style="font-size:11px;">Cap: ${escapeHtml(s.max_qtp_formatted || '—')}</div>`
        : (s.denom === 'QUSD'
          ? `${escapeHtml(s.amount_usd_formatted)} qUSD / ${s.period_blocks} blks`
          : `${escapeHtml(s.max_qtp_formatted)} / ${s.period_blocks} blks`);
      const fundBadge = `<span class="mono" style="font-size:11px; color:var(--cyan);">${escapeHtml(s.funding_mode)}</span> → <strong>${escapeHtml(s.settlement_asset)}</strong>`;
      const effStatus = s.effective_status || s.status || 'ACTIVE';
      const dueInfo = s.status !== 'ACTIVE'
        ? `<span class="muted">Ended at #${s.canceled_height || 0}</span>`
        : (s.next_due_error
          ? `<span style="color:var(--amber); font-size:11.5px;">${escapeHtml(s.next_due_error)}</span>`
          : `<strong class="mono">${escapeHtml(s.next_due_formatted || '—')}</strong><div class="muted" style="font-size:11px;">${s.due_now ? 'Due NOW (Cycle #' + (s.pull_count + 1) + ')' : 'In ' + s.blocks_until_due + ' blocks (Cycle #' + (s.pull_count + 1) + ')'}</div>${typeof s.runway_cycles === 'number' ? `<div style="font-size:11px; color:${s.low_runway_warning ? 'var(--amber)' : 'var(--emerald)'};">${s.low_runway_warning ? '⚠ ' : ''}Runway: ${s.runway_cycles.toFixed(2)} cycles · Yield cov: ${s.yield_coverage_pct || 0}%</div>` : ''}`);
      let stPill = '<span class="pill pill-emerald">ACTIVE</span>';
      if (effStatus === 'CANCELED') {
        stPill = '<span class="pill pill-rose">CANCELED</span>';
      } else if (effStatus === 'PAST_DUE') {
        stPill = `<span class="pill pill-amber">PAST_DUE</span><div class="muted" style="font-size:10.5px; margin-top:2px;">Grace: ${s.grace_blocks_remaining || 0} blks left</div>`;
      } else if (effStatus === 'PAUSED') {
        stPill = '<span class="pill">PAUSED</span><div class="muted" style="font-size:10.5px; margin-top:2px;">Top up to resume</div>';
      }
      const bucketDetail = (s.yield_balance_formatted || s.reserve_balance_formatted)
        ? `Yield: ${escapeHtml(s.yield_balance_formatted || '0')} · Res: ${escapeHtml(s.reserve_balance_formatted || '0')}`
        : `Yield funded: ${escapeHtml(s.yield_formatted)} · Pulls: ${s.pull_count}`;
      let actions = '<span class="muted" style="font-size:11.5px;">—</span>';
      if (s.status === 'ACTIVE') {
        const btns = [];
        if (isSub) {
          const safeId = /^[0-9a-fA-F]{64}$/.test(s.id) ? s.id : '';
          const safeDenom = ['USD', 'QUSD', 'QTP'].includes(s.denom) ? s.denom : 'USD';
          btns.push(`<button class="btn btn-secondary btn-sm" style="padding:4px 8px; font-size:11px;" data-click="doTopUpSubscription('${safeId}','${safeDenom}',true)">+ Yield</button>`);
          btns.push(`<button class="btn btn-secondary btn-sm" style="padding:4px 8px; font-size:11px;" data-click="doTopUpSubscription('${safeId}','${safeDenom}',false)">+ Deposit</button>`);
          btns.push(`<button class="btn btn-danger btn-sm" style="padding:4px 8px; font-size:11px;" data-click="doCancelSubscription('${safeId}')">✕ Cancel</button>`);
        }
        if (isMerch) {
          const safeId = /^[0-9a-fA-F]{64}$/.test(s.id) ? s.id : '';
          btns.push(`<button class="btn btn-emerald btn-sm" style="padding:4px 8px; font-size:11px;" ${s.due_now ? '' : 'disabled'} data-click="doPullSubscription('${safeId}',${Number(s.pull_count) + 1})">⚡ Pull #${Number(s.pull_count) + 1}</button>`);
        }
        if (btns.length > 0) actions = `<div class="inline-row" style="gap:5px; flex-wrap:wrap;">${btns.join('')}</div>`;
      }
      return `
        <tr>
          <td><strong>${escapeHtml(s.plan_name)}</strong> ${roleBadge}<div class="mono muted" style="font-size:11px;">${escapeHtml(s.merchant_label || s.merchant_pk_hash.slice(0, 14) + '…')} · ID ${escapeHtml(s.id.slice(0, 10))}…</div></td>
          <td>${priceDesc}<div style="margin-top:2px;">${fundBadge}</div></td>
          <td class="mono">${escapeHtml(s.balance_formatted)}<div class="muted" style="font-size:11px;">${bucketDetail} · Pulls: ${s.pull_count}</div></td>
          <td>${dueInfo}</td>
          <td>${stPill}</td>
          <td>${actions}</td>
        </tr>
      `;
    }).join('');
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">Subscriptions endpoint pending validator upgrade to v0.18.0 (${escapeHtml(e.message)})</td></tr>`;
  }
}

// ---------- Strict CSP Zero-Eval Event Dispatcher ----------
function dismissBackupReminder() {
  document.getElementById('backup-reminder')?.classList.add('hidden');
}

function printRecoveryCards() {
  window.print();
}

const UI_ACTIONS = {
      addShamirInputRow,
      applyManualQRPayload,
      applyShamirPreset,
      applyVaultPreset,
      autoFillEvmTokenContract,
      cancelConsolidation,
      cancelHighValueSend,
      cancelPOSCheckout,
      cancelSendBatch,
      claimTestnetFaucet,
      clearExternalAddresses,
      closeQRScanner,
      configureHighValueGuard,
      configurePOSMaxSlippage,
      confirmHighValueSend,
      connectMetaMask,
      convertSendFiatToQTP,
      copyAllPaymentProofs,
      copyMakerBotCommand,
      copyPOSPayLink,
      copyPOSURI,
      copyPaymentShareURL,
      copyPaymentURI,
      copyText,
      decodeQRImageFile,
      disableScanServer,
      dismissBackupReminder,
      doAuditViewingKey,
      doBuildSharedXMRAddr,
      doBuildStatelessInvoice,
      doBuildZECHTLC,
      doCancelSubscription,
      doCancelSwapOffer,
      doCancelVault,
      doClaimStakingRewards,
      doCombineXMRKeys,
      doConsolidateNotes,
      doCreateCrossChainSwap,
      doCreateSocialVault,
      doCreateSubscription,
      doCreateWallet,
      doDelegateStake,
      doExecuteVault,
      doExportEncryptedVault,
      doGenerateShamirShares,
      doGenerateSwapSecret,
      doGenerateXMRShare,
      doImportWallet,
      doPostSwapOffer,
      doPullSubscription,
      doPunishQtpSwap,
      doQuickSwapExecute,
      doRecoverShamir,
      doRefundQtpSwap,
      doRegisterDirectoryHandle,
      doSendPrivateTx,
      doTakeSwapOffer,
      doTopUpSubscription,
      doUndelegateStake,
      doVerifyPaymentProof,
      evmApproveToken,
      evmClaimHTLC,
      evmLockHTLC,
      evmLookupByHashLock,
      evmRefundHTLC,
      exportPOSShiftCSV,
      fetchPOSStableQuote,
      fillExternalEvmFromMetaMask,
      fillMaxSend,
      fillOwnViewingKeyForAudit,
      flipQuickSwapDirection,
      forceFullRescan,
      forgetSavedVault,
      handleImportVaultFile,
      hideSetupModals,
      launchStablecoinSettlementFromPOS,
      liveValidateRecipient,
      liveValidateShamirSlots,
      loadSwapIntoEvmPanel,
      lockWallet,
      oneClickCombineXMRSwap,
      onSendAmountInput,
      onSendAssetChange,
      openMakerPostForCurrentPair,
      openPOSPayLink,
      openQRScanner,
      pickSavedContact,
      printRecoveryCards,
      promptClaimQtpSwap,
      promptGuardianApprove,
      promptInstallPWA,
      refreshCrossChainSwaps,
      refreshDelegatedStaking,
      refreshMyDirectoryStatus,
      refreshSocialVaults,
      refreshSubscriptions,
      refreshSwapOrderbook,
      refreshSwapTabAll,
      resetDefaultRPC,
      resetPOSCheckout,
      resolveSubMerchantHint,
      saveCurrentRecipientAsContact,
      saveExternalAddresses,
      saveRPCUrl,
      saveScanServerConfig,
      selectQuickSwapAsset,
      selectValidatorForDelegation,
      setPOSHedgePct,
      setPOSPresetAmount,
      setQuickSwapAmount,
      setQuickSwapPct,
      setSwapUiMode,
      showSetupModal,
      startOneClickRefund,
      startPOSCheckout,
      switchTab,
      syncChainState,
      testScanServerConnection,
      toggleAutoConsolidate,
      toggleConsolidatePanel,
      toggleMnemonicVisibility,
      togglePOSAutoHedge,
      togglePOSSound,
      toggleViewingKeyReveal,
      triggerQRImagePicker,
      unlockSavedVault,
      updateConsolidatePreview,
      updateEvmModeLabels,
      updatePOSHedgePreview,
      updatePaymentURI,
      updateQuickSwapQuote,
      updateSendSplitPreview,
      updateSubFormHints,
      updateVaultDelayPreview,
      verifyCrossSentryConsensus,
      verifyGeneratedSharesRoundTrip
};

const BLOCKED_STATE_PATH_KEYS = new Set([
  '__proto__', 'constructor', 'prototype',
  'wallet', 'seed_hex', 'spend_key', 'view_key', 'mnemonic', 'swapSecret', 'vaultKey', 'encryptedVault',
]);

function resolveSafeStatePath(expr) {
  if (!/^state(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(expr)) return undefined;
  const parts = expr.split('.').slice(1);
  let cur = state;
  for (const p of parts) {
    if (BLOCKED_STATE_PATH_KEYS.has(p)) return undefined;
    if (cur == null || !Object.prototype.hasOwnProperty.call(cur, p)) return undefined;
    cur = cur[p];
  }
  return cur;
}

function parseActionArg(rawArg, el) {
  const tok = rawArg.trim();
  if (!tok) return undefined;
  if ((tok.startsWith("'") && tok.endsWith("'")) || (tok.startsWith('"') && tok.endsWith('"'))) {
    const q = tok[0];
    let out = '';
    for (let i = 1; i < tok.length - 1; i++) {
      const ch = tok[i];
      if (ch === '\\' && i + 1 < tok.length - 1) {
        const nxt = tok[++i];
        out += nxt === 'n' ? '\n' : nxt === 't' ? '\t' : nxt;
      } else if (ch === q) {
        out += q;
      } else {
        out += ch;
      }
    }
    return out;
  }
  if (tok === 'true') return true;
  if (tok === 'false') return false;
  if (tok === 'null') return null;
  if (tok === 'undefined') return undefined;
  if (tok === 'this') return el;
  if (tok === 'this.value') return el ? el.value : '';
  if (/^-?\d+(?:\.\d+)?$/.test(tok)) return Number(tok);
  if (tok.startsWith('state.')) return resolveSafeStatePath(tok);
  throw new Error('Disallowed UI action argument: ' + tok);
}

function invokeUiAction(expr, el) {
  const s = String(expr || '').trim();
  if (!s) return;
  const bare = s.match(/^([A-Za-z_][A-Za-z0-9_]*)$/);
  if (bare) {
    const fn = UI_ACTIONS[bare[1]];
    if (typeof fn === 'function') fn();
    return;
  }
  const call = s.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*\(([\s\S]*)\)\s*;?$/);
  if (!call) return;
  const fn = UI_ACTIONS[call[1]];
  if (typeof fn !== 'function') return;
  const rawArgs = call[2].trim();
  const args = [];
  if (rawArgs) {
    let cur = '';
    let quote = '';
    for (let i = 0; i < rawArgs.length; i++) {
      const ch = rawArgs[i];
      if (quote) {
        cur += ch;
        if (ch === '\\' && i + 1 < rawArgs.length) {
          cur += rawArgs[++i];
        } else if (ch === quote) {
          quote = '';
        }
      } else if (ch === "'" || ch === '"') {
        quote = ch;
        cur += ch;
      } else if (ch === ',') {
        args.push(parseActionArg(cur, el));
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim() !== '') args.push(parseActionArg(cur, el));
  }
  fn(...args);
}

document.addEventListener('click', (e) => {
  const el = e.target && e.target.closest ? e.target.closest('[data-click]') : null;
  if (el && !el.disabled) invokeUiAction(el.getAttribute('data-click'), el);
});
document.addEventListener('change', (e) => {
  const el = e.target && e.target.closest ? e.target.closest('[data-change]') : null;
  if (el) invokeUiAction(el.getAttribute('data-change'), el);
});
document.addEventListener('input', (e) => {
  const el = e.target && e.target.closest ? e.target.closest('[data-input]') : null;
  if (el) invokeUiAction(el.getAttribute('data-input'), el);
});
document.addEventListener('blur', (e) => {
  const el = e.target && e.target.nodeType === 1 ? e.target : null;
  if (el && el.hasAttribute('data-blur')) invokeUiAction(el.getAttribute('data-blur'), el);
}, true);
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter') return;
  const el = e.target && e.target.closest ? e.target.closest('[data-enter]') : null;
  if (el) invokeUiAction(el.getAttribute('data-enter'), el);
});

// Start WASM engine immediately
bootWASM().catch(err => {
  document.getElementById('view-loading').innerHTML = `
    <h2 style="color:var(--rose);">Failed to Initialize Post-Quantum WASM Engine</h2>
    <p class="muted">${escapeHtml(err.message)}</p>
    <p class="muted">If opening from disk, use the single-file <code>quantapay-wallet-offline.html</code> bundle (browsers block separate <code>fetch()</code> requests on <code>file://</code>).</p>
  `;
  const pill = document.getElementById('wasm-status-pill');
  pill.className = 'pill pill-rose';
  pill.textContent = 'WASM Load Error';
});
