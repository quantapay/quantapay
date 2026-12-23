/*
 * QuantaPay Web Checkout SDK (Stripe-Style 3-Line Zero-Custody Embed)
 * Usage:
 *   <script src="https://wallet.quantapay.org/quantapay-checkout.js"></script>
 *   <script>
 *     QuantaPayCheckout.open({
 *       to: '@coffee',           // 69-char qtp1s... short pointer, @handle, or qtpzk1...
 *       amountQTP: 10,
 *       fiatCurrency: 'USD',
 *       fiatAmount: '5.00',
 *       merchant: 'QuantaPay Cafe',
 *       title: 'Iced Matcha Latte',
 *       onPaid: (receipt) => console.log('Cryptographically verified!', receipt)
 *     });
 *   </script>
 */
(function (global) {
  'use strict';

  const DEFAULT_WALLET_ORIGIN = 'https://wallet.quantapay.org';
  const DEFAULT_RPC_URL = 'https://explorer.quantapay.org';
  const SCRIPT_BASE = (function () {
    try {
      const s = document.currentScript;
      if (s && s.src) return new URL('.', s.src).href;
    } catch (_) {}
    return DEFAULT_WALLET_ORIGIN + '/';
  })();

  let qrLoadPromise = null;
  function ensureQRLoaded() {
    if (global.QuantaPayQR && typeof global.QuantaPayQR.toSVG === 'function') {
      return Promise.resolve(global.QuantaPayQR);
    }
    if (qrLoadPromise) return qrLoadPromise;
    qrLoadPromise = new Promise(function (resolve, reject) {
      const sc = document.createElement('script');
      sc.src = SCRIPT_BASE + 'qr.js';
      sc.async = true;
      sc.onload = function () { resolve(global.QuantaPayQR); };
      sc.onerror = function () { reject(new Error('Failed to load QuantaPay QR module')); };
      document.head.appendChild(sc);
    });
    return qrLoadPromise;
  }

  function genOrderId() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const buf = new Uint8Array(6);
    if (global.crypto && global.crypto.getRandomValues) {
      global.crypto.getRandomValues(buf);
    } else {
      for (let i = 0; i < 6; i++) buf[i] = Math.floor(Math.random() * 256);
    }
    let out = 'ORD-';
    for (let i = 0; i < 6; i++) out += chars[buf[i] % chars.length];
    return out;
  }

  function qtpToAtomic(amountQTP) {
    const n = Number(amountQTP);
    if (!Number.isFinite(n) || n <= 0) return 0;
    return Math.round(n * 1e8);
  }

  function b64urlEncodeJSON(obj) {
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function escapeHTML(s) {
    return String(s || '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  async function resolveRecipientForVerify(rpcUrl, target) {
    const t = String(target || '').trim();
    if (t.startsWith('qtpzk1')) return { address: t, pointer: '', handle: '' };
    const r = await fetch(rpcUrl.replace(/\/$/, '') + '/api/directory/resolve?q=' + encodeURIComponent(t));
    const j = await r.json();
    if (!r.ok || !j.address) {
      throw new Error(j.error || ('Could not resolve ' + t + ' in QuantaPay directory'));
    }
    return j;
  }

  async function verifyReceiptOnChain(rpcUrl, proofCode, recipientAddress, minAtomic) {
    const body = { payment_proof: proofCode, strict: true };
    if (recipientAddress) body.expected_address = recipientAddress;
    const r = await fetch(rpcUrl.replace(/\/$/, '') + '/api/proof/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const j = await r.json();
    if (!r.ok || !j.valid) {
      throw new Error(j.error || 'Payment proof verification failed');
    }
    if (!j.confirmed_on_chain) {
      throw new Error('Payment proof is not yet confirmed on-chain');
    }
    if (recipientAddress && j.recipient_verified !== true) {
      throw new Error('Payment proof recipient mismatch');
    }
    if (minAtomic > 0 && Number(j.value_atomic || 0) < minAtomic) {
      throw new Error('Underpayment: verified ' + j.value_qtp + ', expected at least ' + (minAtomic / 1e8) + ' QTP');
    }
    return j;
  }

  function open(opts) {
    opts = opts || {};
    const to = String(opts.to || '').trim();
    if (!to) throw new Error('QuantaPayCheckout.open requires opts.to (qtp1s..., @handle, or qtpzk1...)');

    const walletOrigin = String(opts.walletOrigin || DEFAULT_WALLET_ORIGIN).replace(/\/$/, '');
    const rpcUrl = String(opts.rpcUrl || DEFAULT_RPC_URL).replace(/\/$/, '');
    const orderId = String(opts.orderId || genOrderId()).trim();
    const amountAtomic = opts.amountAtomic ? Number(opts.amountAtomic) : qtpToAtomic(opts.amountQTP || 0);
    const amountQTPDisplay = amountAtomic > 0 ? (amountAtomic / 1e8).toString() : '';
    const title = String(opts.title || 'Private Checkout').slice(0, 80);
    const merchant = String(opts.merchant || 'QuantaPay Merchant').slice(0, 48);
    const fiatLine = (opts.fiatCurrency && opts.fiatAmount)
      ? (String(opts.fiatAmount) + ' ' + String(opts.fiatCurrency).toUpperCase())
      : '';
    const memo = (title + ' [' + orderId + ']').slice(0, 50);

    // Build compact PayPay-style QR URI when recipient is a short pointer or @handle.
    let qrPayload = '';
    const q = new URLSearchParams();
    if (amountQTPDisplay) q.set('amount', amountQTPDisplay);
    if (memo) q.set('memo', memo);
    if (to.startsWith('qtp1s') || to.startsWith('@')) {
      qrPayload = 'quantapay:' + to + (q.toString() ? ('?' + q.toString()) : '');
    }

    // Build checkout popup payload for https://wallet.quantapay.org/#checkout=...
    const checkoutPayload = {
      v: 1,
      id: orderId,
      to: to,
      title: title,
      merchant: merchant,
      amount: amountAtomic,
      fiat_ccy: opts.fiatCurrency || '',
      fiat_amt: opts.fiatAmount || '',
      origin: global.location ? global.location.origin : ''
    };
    const walletCheckoutUrl = walletOrigin + '/#checkout=' + encodeURIComponent(b64urlEncodeJSON(checkoutPayload));

    // Remove any existing modal cleanly.
    const existing = document.getElementById('qtp-checkout-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'qtp-checkout-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.style.cssText = [
      'position:fixed', 'inset:0', 'z-index:2147483647',
      'background:rgba(4,8,20,0.78)', 'backdrop-filter:blur(8px)',
      'display:flex', 'align-items:center', 'justify-content:center',
      'padding:16px', 'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif'
    ].join(';');

    overlay.innerHTML =
      '<div style="width:100%;max-width:440px;background:#0f1629;color:#eef3ff;border:1px solid rgba(108,142,255,0.28);border-radius:18px;box-shadow:0 24px 70px rgba(0,0,0,0.55);overflow:hidden;">' +
        '<div style="padding:18px 20px;background:linear-gradient(135deg,rgba(79,124,255,0.22),rgba(0,224,184,0.12));border-bottom:1px solid rgba(255,255,255,0.08);display:flex;justify-content:space-between;align-items:center;">' +
          '<div>' +
            '<div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#74f2ce;font-weight:700;">QuantaPay Zero-Custody Checkout</div>' +
            '<div style="font-size:16px;font-weight:700;margin-top:2px;">' + escapeHTML(merchant) + '</div>' +
          '</div>' +
          '<button id="qtp-co-close" type="button" aria-label="Close" style="background:rgba(255,255,255,0.08);border:none;color:#eef3ff;width:30px;height:30px;border-radius:50%;cursor:pointer;font-size:16px;">✕</button>' +
        '</div>' +
        '<div style="padding:18px 20px;">' +
          '<div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:12px;">' +
            '<div>' +
              '<div style="font-size:14px;color:#cdd8f6;font-weight:600;">' + escapeHTML(title) + '</div>' +
              '<div style="font-size:11px;color:#8fa2cf;margin-top:2px;">Order ' + escapeHTML(orderId) + ' · To ' + escapeHTML(to.length > 26 ? to.slice(0, 22) + '…' : to) + '</div>' +
            '</div>' +
            '<div style="text-align:right;">' +
              '<div style="font-size:20px;font-weight:800;color:#74f2ce;">' + escapeHTML(amountQTPDisplay ? amountQTPDisplay + ' QTP' : 'Open Amount') + '</div>' +
              (fiatLine ? '<div style="font-size:12px;color:#8fa2cf;">≈ ' + escapeHTML(fiatLine) + '</div>' : '') +
            '</div>' +
          '</div>' +
          '<div id="qtp-co-qr-wrap" style="background:#ffffff;border-radius:14px;padding:12px;display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:200px;margin-bottom:14px;">' +
            '<div id="qtp-co-qr" style="line-height:0;"></div>' +
            '<div style="color:#334155;font-size:11px;margin-top:6px;font-weight:600;">Scan with QuantaPay Wallet (PayPay-Style Fast QR)</div>' +
          '</div>' +
          '<button id="qtp-co-open-vault" type="button" style="width:100%;padding:12px 16px;border-radius:11px;border:none;cursor:pointer;font-weight:700;font-size:14px;background:linear-gradient(135deg,#4f7cff,#00d4aa);color:#04111d;margin-bottom:10px;">' +
            'Pay Privately with QuantaPay Vault →' +
          '</button>' +
          '<div id="qtp-co-status" style="font-size:12px;color:#9bb0de;text-align:center;min-height:18px;margin-bottom:10px;">' +
            '128-bit Goldilocks zk-STARK · ML-KEM-1024 Stealth · Zero Card Fees' +
          '</div>' +
          '<details style="border-top:1px solid rgba(255,255,255,0.08);padding-top:10px;">' +
            '<summary style="font-size:12px;color:#8fa2cf;cursor:pointer;">Paid from another device? Verify receipt (qtppayproof1...)</summary>' +
            '<div style="display:flex;gap:8px;margin-top:8px;">' +
              '<input id="qtp-co-proof-input" type="text" placeholder="Paste qtppayproof1..." style="flex:1;background:#080d1a;border:1px solid rgba(108,142,255,0.3);border-radius:8px;color:#eef3ff;padding:8px 10px;font-size:12px;"/>' +
              '<button id="qtp-co-verify-btn" type="button" style="padding:8px 12px;border-radius:8px;border:none;background:#26396b;color:#eef3ff;font-weight:600;font-size:12px;cursor:pointer;">Verify</button>' +
            '</div>' +
          '</details>' +
        '</div>' +
      '</div>';

    document.body.appendChild(overlay);

    const statusEl = overlay.querySelector('#qtp-co-status');
    const qrEl = overlay.querySelector('#qtp-co-qr');
    let popupRef = null;
    let closed = false;

    function setStatus(msg, color) {
      if (statusEl) {
        statusEl.textContent = msg;
        statusEl.style.color = color || '#9bb0de';
      }
    }

    function closeModal(reason) {
      if (closed) return;
      closed = true;
      global.removeEventListener('message', onMessage);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      if (reason && typeof opts.onCancel === 'function') opts.onCancel(reason);
    }

    async function handleProof(proofCode, extra) {
      setStatus('Verifying 128-bit Poseidon payment proof on-chain…', '#facc15');
      try {
        const resolved = await resolveRecipientForVerify(rpcUrl, to);
        const verified = await verifyReceiptOnChain(rpcUrl, proofCode, resolved.address, amountAtomic);
        const receipt = {
          orderId: orderId,
          verified: true,
          valueAtomic: verified.value_atomic,
          valueQTP: verified.value_qtp,
          commitment: verified.commitment,
          blockHeight: verified.block_height,
          memo: verified.memo,
          paymentProof: proofCode,
          sigHash: extra && extra.sigHash ? extra.sigHash : ''
        };
        setStatus('✓ Payment Verified On-Chain (' + receipt.valueQTP + ', Block #' + receipt.blockHeight + ')!', '#4ade80');
        if (typeof opts.onPaid === 'function') {
          opts.onPaid(receipt);
        }
        if (opts.autoCloseMs !== 0) {
          setTimeout(function () { closeModal(null); }, opts.autoCloseMs || 1800);
        }
      } catch (err) {
        setStatus('Verification failed: ' + err.message, '#f87171');
      }
    }

    function onMessage(ev) {
      if (ev.origin !== walletOrigin) return;
      const d = ev.data;
      if (!d || d.type !== 'QUANTAPAY_PAYMENT_PROOF') return;
      if (d.orderId && d.orderId !== orderId) return;
      if (popupRef && !popupRef.closed) {
        try { popupRef.close(); } catch (_) {}
      }
      handleProof(d.paymentProof, d);
    }
    global.addEventListener('message', onMessage);

    overlay.querySelector('#qtp-co-close').addEventListener('click', function () {
      closeModal('user_closed');
    });
    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) closeModal('backdrop_click');
    });

    overlay.querySelector('#qtp-co-open-vault').addEventListener('click', function () {
      setStatus('Waiting for zero-knowledge proof from QuantaPay Vault…', '#74f2ce');
      popupRef = global.open(walletCheckoutUrl, 'QuantaPayCheckoutVault', 'width=520,height=760,noopener=no');
      if (!popupRef) {
        setStatus('Popup blocked — please allow popups or scan the QR code above.', '#facc15');
      }
    });

    overlay.querySelector('#qtp-co-verify-btn').addEventListener('click', function () {
      const inp = overlay.querySelector('#qtp-co-proof-input');
      const code = inp ? inp.value.trim() : '';
      if (!code) { setStatus('Paste a qtppayproof1... receipt first.', '#facc15'); return; }
      handleProof(code, null);
    });

    // Render PayPay-style QR (if full qtpzk1... was passed, resolve or fall back to checkout URL).
    ensureQRLoaded().then(function (QR) {
      const qrText = qrPayload || walletCheckoutUrl;
      QR.renderInto(qrEl, qrText, 196);
    }).catch(function (err) {
      qrEl.innerHTML = '<div style="color:#64748b;font-size:12px;padding:12px;">' + escapeHTML(err.message) + '</div>';
    });

    return {
      orderId: orderId,
      close: function () { closeModal('programmatic'); }
    };
  }

  global.QuantaPayCheckout = {
    version: '0.16.0',
    open: open
  };
})(typeof window !== 'undefined' ? window : globalThis);
