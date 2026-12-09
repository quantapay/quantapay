/*
 * QuantaPay Zero-Dependency ISO/IEC 18004 QR Code Generator (Versions 1..20, Byte Mode, ECC M/L).
 * Exact bit-for-bit mirror of pkg/directory/qr.go (verified against independent BCH + GF(256) RS decoder).
 */
(function (global) {
  'use strict';

  const SPEC_M = [
    null,
    [10, 1], [16, 1], [26, 1], [18, 2], [24, 2],
    [16, 4], [18, 4], [22, 4], [22, 5], [26, 5],
    [30, 5], [22, 8], [22, 9], [24, 9], [24, 10],
    [28, 10], [28, 11], [26, 13], [26, 14], [26, 16]
  ];
  const SPEC_L = [
    null,
    [7, 1], [10, 1], [15, 1], [20, 1], [26, 1],
    [18, 2], [20, 2], [24, 2], [30, 2], [18, 4],
    [20, 4], [24, 4], [26, 4], [30, 4], [22, 6],
    [24, 6], [28, 6], [30, 6], [28, 7], [28, 8]
  ];
  const ALIGN = [
    null, null,
    [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
    [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54],
    [6, 32, 58], [6, 34, 62], [6, 26, 46, 66], [6, 26, 48, 70], [6, 26, 50, 74],
    [6, 30, 54, 78], [6, 30, 56, 82], [6, 30, 58, 86], [6, 34, 62, 90]
  ];

  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x >= 256) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGenerator(deg) {
    let g = [1];
    for (let i = 0; i < deg; i++) {
      const next = new Array(g.length + 1).fill(0);
      const root = GF_EXP[i];
      for (let j = 0; j < g.length; j++) {
        next[j] ^= g[j];
        next[j + 1] ^= gfMul(g[j], root);
      }
      g = next;
    }
    return g;
  }

  function rsRemainder(data, ecLen) {
    const gen = rsGenerator(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1];
      rem[ecLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return rem;
  }

  function totalCodewords(ver) {
    const size = 4 * ver + 17;
    let total = size * size - 3 * 64 - 2 * (size - 16) - 31;
    if (ver >= 7) total -= 36;
    const coords = ALIGN[ver];
    if (coords) {
      const n = coords.length;
      const patterns = n * n - 3;
      const timingOverlaps = 2 * (n - 2);
      total -= patterns * 25 - timingOverlaps * 5;
    }
    return Math.floor(total / 8);
  }

  function maskBit(mask, r, c) {
    switch (mask) {
      case 0: return ((r + c) % 2) === 0;
      case 1: return (r % 2) === 0;
      case 2: return (c % 3) === 0;
      case 3: return ((r + c) % 3) === 0;
      case 4: return ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0;
      case 5: return (((r * c) % 2) + ((r * c) % 3)) === 0;
      case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0;
      default: return ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0;
    }
  }

  function formatBits(ecc, mask) {
    const eccBits = ecc === 'L' ? 1 : 0; // L=01, M=00
    const data = (eccBits << 3) | (mask & 7);
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) {
      if ((rem & (1 << i)) !== 0) rem ^= 0x537 << (i - 10);
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function versionBits(ver) {
    let rem = ver << 12;
    for (let i = 17; i >= 12; i--) {
      if ((rem & (1 << i)) !== 0) rem ^= 0x1f25 << (i - 12);
    }
    return (ver << 12) | rem;
  }

  function drawFormat(grid, size, ecc, mask) {
    const bits = formatBits(ecc, mask);
    for (let i = 0; i <= 5; i++) grid[8 * size + i] = ((bits >> (14 - i)) & 1);
    grid[8 * size + 7] = (bits >> 8) & 1;
    grid[8 * size + 8] = (bits >> 7) & 1;
    grid[7 * size + 8] = (bits >> 6) & 1;
    for (let i = 0; i <= 5; i++) grid[(5 - i) * size + 8] = (bits >> (5 - i)) & 1;
    for (let i = 0; i < 7; i++) grid[(size - 1 - i) * size + 8] = (bits >> (14 - i)) & 1;
    for (let i = 0; i < 8; i++) grid[8 * size + (size - 8 + i)] = (bits >> (7 - i)) & 1;
  }

  function penalty(grid, size) {
    let pen = 0;
    for (let r = 0; r < size; r++) {
      let c0 = grid[r * size], run = 1;
      for (let c = 1; c < size; c++) {
        if (grid[r * size + c] === c0) run++;
        else { if (run >= 5) pen += 3 + (run - 5); c0 = grid[r * size + c]; run = 1; }
      }
      if (run >= 5) pen += 3 + (run - 5);
    }
    for (let c = 0; c < size; c++) {
      let c0 = grid[c], run = 1;
      for (let r = 1; r < size; r++) {
        if (grid[r * size + c] === c0) run++;
        else { if (run >= 5) pen += 3 + (run - 5); c0 = grid[r * size + c]; run = 1; }
      }
      if (run >= 5) pen += 3 + (run - 5);
    }
    for (let r = 0; r < size - 1; r++) {
      for (let c = 0; c < size - 1; c++) {
        const v = grid[r * size + c];
        if (v === grid[r * size + c + 1] && v === grid[(r + 1) * size + c] && v === grid[(r + 1) * size + c + 1]) pen += 3;
      }
    }
    let dark = 0;
    for (let i = 0; i < grid.length; i++) if (grid[i]) dark++;
    const pct = Math.floor((dark * 100) / (size * size));
    pen += Math.floor(Math.abs(pct - 50) / 5) * 10;
    return pen;
  }

  function encode(text) {
    const data = new TextEncoder().encode(String(text || ''));
    if (data.length === 0) throw new Error('empty QR payload');

    let ecc = 'M', ver = 0, spec = null, totalDataCW = 0;
    function pick(level, table) {
      for (let v = 1; v <= 20; v++) {
        const sp = table[v];
        const tot = totalCodewords(v);
        const dataCW = tot - sp[0] * sp[1];
        const ccBits = v < 10 ? 8 : 16;
        if (4 + ccBits + data.length * 8 <= dataCW * 8) {
          ecc = level; ver = v; spec = sp; totalDataCW = dataCW;
          return true;
        }
      }
      return false;
    }
    if (!pick('M', SPEC_M) && !pick('L', SPEC_L)) {
      throw new Error('QR payload exceeds 858 bytes (use a 69-char qtp1s... short pointer!)');
    }

    const bits = [];
    function pushBits(val, n) {
      for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    }
    pushBits(0x4, 4);
    pushBits(data.length, ver < 10 ? 8 : 16);
    for (let i = 0; i < data.length; i++) pushBits(data[i], 8);
    const term = Math.min(4, totalDataCW * 8 - bits.length);
    pushBits(0, term);
    while (bits.length % 8 !== 0) bits.push(0);

    const codewords = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      codewords.push(b);
    }
    const pads = [0xec, 0x11];
    for (let i = 0; codewords.length < totalDataCW; i++) codewords.push(pads[i & 1]);

    const ecPerBlock = spec[0], numBlocks = spec[1];
    const shortLen = Math.floor(totalDataCW / numBlocks);
    const longBlocks = totalDataCW % numBlocks;
    const shortBlocks = numBlocks - longBlocks;

    const dataBlocks = [], ecBlocks = [];
    let off = 0;
    for (let b = 0; b < numBlocks; b++) {
      const blen = shortLen + (b >= shortBlocks ? 1 : 0);
      const slice = Uint8Array.from(codewords.slice(off, off + blen));
      dataBlocks.push(slice);
      ecBlocks.push(rsRemainder(slice, ecPerBlock));
      off += blen;
    }

    const finalCW = [];
    const maxDataLen = shortLen + (longBlocks > 0 ? 1 : 0);
    for (let i = 0; i < maxDataLen; i++) {
      for (let b = 0; b < numBlocks; b++) {
        if (i < dataBlocks[b].length) finalCW.push(dataBlocks[b][i]);
      }
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (let b = 0; b < numBlocks; b++) finalCW.push(ecBlocks[b][i]);
    }

    const size = 4 * ver + 17;
    const base = new Uint8Array(size * size);
    const isFunc = new Uint8Array(size * size);
    function setFunc(r, c, dark) {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        base[r * size + c] = dark ? 1 : 0;
        isFunc[r * size + c] = 1;
      }
    }

    function drawFinder(r0, c0) {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = r0 + dr, c = c0 + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          let dark = false;
          if (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6) {
            if (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)) dark = true;
          }
          setFunc(r, c, dark);
        }
      }
    }
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    for (let i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }

    const coords = ALIGN[ver];
    if (coords) {
      const last = coords[coords.length - 1];
      for (let ri = 0; ri < coords.length; ri++) {
        for (let ci = 0; ci < coords.length; ci++) {
          const r0 = coords[ri], c0 = coords[ci];
          if ((r0 === 6 && c0 === 6) || (r0 === 6 && c0 === last) || (r0 === last && c0 === 6)) continue;
          for (let dr = -2; dr <= 2; dr++) {
            for (let dc = -2; dc <= 2; dc++) {
              const dist = Math.max(Math.abs(dr), Math.abs(dc));
              setFunc(r0 + dr, c0 + dc, dist !== 1);
            }
          }
        }
      }
    }

    for (let i = 0; i <= 8; i++) {
      if (i !== 6) { setFunc(8, i, false); setFunc(i, 8, false); }
    }
    for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, false);
    for (let i = 0; i < 7; i++) setFunc(size - 1 - i, 8, false);
    setFunc(4 * ver + 9, 8, true);

    if (ver >= 7) {
      const vb = versionBits(ver);
      for (let i = 0; i < 18; i++) {
        const dark = ((vb >>> i) & 1) !== 0;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setFunc(b, a, dark);
        setFunc(a, b, dark);
      }
    }

    let bitIdx = 0;
    const totalBits = finalCW.length * 8;
    let upward = true;
    for (let col = size - 1; col >= 1; col -= 2) {
      if (col === 6) col = 5;
      for (let step = 0; step < size; step++) {
        const r = upward ? (size - 1 - step) : step;
        for (let dc = 0; dc < 2; dc++) {
          const c = col - dc;
          if (isFunc[r * size + c]) continue;
          let dark = 0;
          if (bitIdx < totalBits) dark = (finalCW[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          base[r * size + c] = dark;
          bitIdx++;
        }
      }
      upward = !upward;
    }

    let bestMask = 0, bestPen = 1e9, bestGrid = null;
    for (let mask = 0; mask < 8; mask++) {
      const grid = new Uint8Array(base);
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          const idx = r * size + c;
          if (!isFunc[idx] && maskBit(mask, r, c)) grid[idx] ^= 1;
        }
      }
      drawFormat(grid, size, ecc, mask);
      const p = penalty(grid, size);
      if (p < bestPen) { bestPen = p; bestMask = mask; bestGrid = grid; }
    }

    return { version: ver, size: size, ecc: ecc, mask: bestMask, modules: bestGrid };
  }

  function toSVG(text, pixelSize, opts) {
    const qr = encode(text);
    const px = pixelSize || 220;
    const quiet = (opts && typeof opts.quiet === 'number') ? opts.quiet : 4;
    const fg = (opts && opts.fg) || '#0a0e1a';
    const bg = (opts && opts.bg) || '#ffffff';
    const dim = qr.size + 2 * quiet;
    let d = '';
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (qr.modules[r * qr.size + c]) {
          d += 'M' + (c + quiet) + ',' + (r + quiet) + 'h1v1h-1z';
        }
      }
    }
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + dim + ' ' + dim +
      '" width="' + px + '" height="' + px + '" shape-rendering="crispEdges" role="img" aria-label="QuantaPay QR Code">' +
      '<rect width="' + dim + '" height="' + dim + '" fill="' + bg + '"/>' +
      '<path fill="' + fg + '" d="' + d + '"/></svg>';
  }

  function renderInto(el, text, pixelSize, opts) {
    if (!el) return null;
    const svg = toSVG(text, pixelSize, opts);
    el.innerHTML = svg;
    return svg;
  }

  global.QuantaPayQR = { encode: encode, toSVG: toSVG, renderInto: renderInto };
})(typeof window !== 'undefined' ? window : globalThis);
