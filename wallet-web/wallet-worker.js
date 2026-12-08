// QuantaPay Background Prover & Scanner Web Worker
// Runs heavy 128-bit Goldilocks zk-STARK proving and ML-KEM-1024 scanning completely off
// the browser's main UI thread so the wallet stays 60fps responsive with zero freezes.
importScripts('./wasm_exec.js');

let ready = false;

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  if (msg.type === 'init') {
    try {
      const go = new Go();
      const readyPromise = new Promise(resolve => { self.__onQuantaPayWASMReady = resolve; });
      const { instance } = await WebAssembly.instantiate(msg.wasmBytes, go.importObject);
      go.run(instance);
      await readyPromise;
      ready = true;
      self.postMessage({ type: 'ready' });
    } catch (e) {
      self.postMessage({ type: 'init_error', error: String(e && e.message ? e.message : e) });
    }
    return;
  }

  if (msg.type === 'call') {
    const id = msg.id;
    try {
      if (!ready || !self.QuantaPayWASM || typeof self.QuantaPayWASM[msg.fn] !== 'function') {
        throw new Error(`Worker WASM function ${msg.fn} unavailable`);
      }
      const raw = self.QuantaPayWASM[msg.fn](...(msg.args || []));
      self.postMessage({ type: 'result', id, raw });
    } catch (e) {
      self.postMessage({ type: 'error', id, error: String(e && e.message ? e.message : e) });
    }
  }
};
