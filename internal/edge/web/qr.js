// AERO Edge Console - 二维码编码器（字节模式，纠错等级 M，版本 1–10，最多 213 字节）。
// 零依赖；只用于把订阅链接画成 SVG。算法依 ISO/IEC 18004：RS 纠错（GF(256)，多项式 0x11D）、8 种掩码按罚分选优、格式/版本信息 BCH。
(() => {
  'use strict';

  // 版本 → [每块纠错字节, 第一组块数, 第一组每块数据字节, 第二组块数, 第二组每块数据字节]（等级 M）
  const EC_M = [
    null,
    [10, 1, 16, 0, 0], [16, 1, 28, 0, 0], [26, 1, 44, 0, 0], [18, 2, 32, 0, 0], [24, 2, 43, 0, 0],
    [16, 4, 27, 0, 0], [18, 4, 31, 0, 0], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37], [26, 4, 43, 1, 44],
  ];
  const ALIGN = [null, [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
  const MAX_VERSION = 10;

  // GF(256)
  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  })();
  const gmul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);

  function rsGenerator(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gmul(poly[j], EXP[i]);
      }
      poly = next;
    }
    return poly;
  }

  function rsRemainder(data, degree) {
    const gen = rsGenerator(degree);
    const rem = new Array(degree).fill(0);
    for (const b of data) {
      const factor = b ^ rem.shift();
      rem.push(0);
      for (let i = 0; i < degree; i++) rem[i] ^= gmul(gen[i + 1], factor);
    }
    return rem;
  }

  function utf8(str) {
    return Array.from(new TextEncoder().encode(str));
  }

  function dataCapacity(version) {
    const [, g1, d1, g2, d2] = EC_M[version];
    return g1 * d1 + g2 * d2;
  }

  function pickVersion(len) {
    for (let v = 1; v <= MAX_VERSION; v++) {
      const lenBits = v < 10 ? 8 : 16;
      if (4 + lenBits + len * 8 <= dataCapacity(v) * 8) return v;
    }
    return 0;
  }

  function buildCodewords(bytes, version) {
    const cap = dataCapacity(version) * 8;
    const bits = [];
    const push = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    push(0x4, 4);
    push(bytes.length, version < 10 ? 8 : 16);
    for (const b of bytes) push(b, 8);
    push(0, Math.min(4, cap - bits.length));
    while (bits.length % 8) bits.push(0);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) {
      let v = 0;
      for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
      data.push(v);
    }
    for (let pad = 0xec; data.length < cap / 8; pad ^= 0xec ^ 0x11) data.push(pad);

    const [ecLen, g1, d1, g2, d2] = EC_M[version];
    const blocks = [];
    let off = 0;
    for (let i = 0; i < g1 + g2; i++) {
      const n = i < g1 ? d1 : d2;
      const blk = data.slice(off, off + n);
      off += n;
      blocks.push({ data: blk, ec: rsRemainder(blk, ecLen) });
    }
    const out = [];
    const maxData = Math.max(d1, d2 || 0);
    for (let i = 0; i < maxData; i++) for (const b of blocks) if (i < b.data.length) out.push(b.data[i]);
    for (let i = 0; i < ecLen; i++) for (const b of blocks) out.push(b.ec[i]);
    return out;
  }

  function bch(value, poly, valueBits, totalBits) {
    let v = value << (totalBits - valueBits);
    const polyBits = Math.floor(Math.log2(poly));
    for (let i = totalBits - 1; i >= polyBits; i--) if ((v >>> i) & 1) v ^= poly << (i - polyBits);
    return (value << (totalBits - valueBits)) | v;
  }

  const MASKS = [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (r, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];

  function makeMatrix(version) {
    const size = 17 + 4 * version;
    const m = Array.from({ length: size }, () => new Array(size).fill(false));
    const fn = Array.from({ length: size }, () => new Array(size).fill(false)); // 功能图形（数据不能占用）
    const set = (r, c, v) => { m[r][c] = v; fn[r][c] = true; };

    const finder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = r0 + dr, c = c0 + dc;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          const inRing = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 && (dr === 0 || dr === 6 || dc === 0 || dc === 6);
          const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          set(r, c, inRing || inCore);
        }
      }
    };
    finder(0, 0); finder(0, size - 7); finder(size - 7, 0);
    for (let i = 8; i < size - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    const pos = ALIGN[version];
    const last = pos.length ? pos[pos.length - 1] : 0;
    for (const r of pos) {
      for (const c of pos) {
        if ((r === 6 && c === 6) || (r === 6 && c === last) || (r === last && c === 6)) continue; // 与三个定位图形重叠的跳过（与定时图形相交的要画）
        for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) set(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
      }
    }
    set(size - 8, 8, true); // 固定暗模块
    // 预留格式信息区
    for (let i = 0; i < 9; i++) { if (!fn[8][i]) set(8, i, false); if (!fn[i][8]) set(i, 8, false); }
    for (let i = 0; i < 8; i++) { if (!fn[8][size - 1 - i]) set(8, size - 1 - i, false); if (!fn[size - 1 - i][8]) set(size - 1 - i, 8, false); }
    if (version >= 7) {
      const info = bch(version, 0x1f25, 6, 18);
      for (let i = 0; i < 18; i++) {
        const bit = ((info >>> i) & 1) === 1;
        const a = Math.floor(i / 3), b = (i % 3) + size - 11;
        set(a, b, bit);
        set(b, a, bit);
      }
    }
    return { m, fn, size };
  }

  function placeData(mat, codewords) {
    const { m, fn, size } = mat;
    let bitIdx = 0;
    const total = codewords.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          const upward = ((right + 1) & 2) === 0;
          const r = upward ? size - 1 - vert : vert;
          if (fn[r][c]) continue;
          if (bitIdx < total) {
            m[r][c] = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
            bitIdx++;
          }
        }
      }
    }
  }

  function applyMask(mat, k) {
    const out = mat.m.map((row) => row.slice());
    for (let r = 0; r < mat.size; r++) for (let c = 0; c < mat.size; c++) if (!mat.fn[r][c] && MASKS[k](r, c)) out[r][c] = !out[r][c];
    return out;
  }

  function setFormat(m, size, mask) {
    const bits = bch((0 << 3) | mask, 0x537, 5, 15) ^ 0x5412; // 等级 M = 00
    const bit = (i) => ((bits >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) m[i][8] = bit(i);
    m[7][8] = bit(6); m[8][8] = bit(7); m[8][7] = bit(8);
    for (let i = 9; i < 15; i++) m[8][14 - i] = bit(i);
    for (let i = 0; i < 8; i++) m[8][size - 1 - i] = bit(i);
    for (let i = 8; i < 15; i++) m[size - 15 + i][8] = bit(i);
    m[size - 8][8] = true;
  }

  function penalty(m, size) {
    let p = 0;
    for (let pass = 0; pass < 2; pass++) {
      for (let a = 0; a < size; a++) {
        let run = 1;
        for (let b = 1; b < size; b++) {
          const cur = pass ? m[b][a] : m[a][b], prev = pass ? m[b - 1][a] : m[a][b - 1];
          if (cur === prev) { run++; if (run === 5) p += 3; else if (run > 5) p++; } else run = 1;
        }
      }
    }
    for (let r = 0; r < size - 1; r++) for (let c = 0; c < size - 1; c++) if (m[r][c] === m[r][c + 1] && m[r][c] === m[r + 1][c] && m[r][c] === m[r + 1][c + 1]) p += 3;
    const pat = [true, false, true, true, true, false, true, false, false, false, false];
    const rev = pat.slice().reverse();
    const at = (r, c, horiz) => (horiz ? m[r][c] : m[c][r]);
    for (let pass = 0; pass < 2; pass++) {
      for (let a = 0; a < size; a++) {
        for (let b = 0; b + 11 <= size; b++) {
          let f = true, g = true;
          for (let k = 0; k < 11 && (f || g); k++) {
            const v = at(a, b + k, pass === 0);
            if (v !== pat[k]) f = false;
            if (v !== rev[k]) g = false;
          }
          if (f) p += 40;
          if (g) p += 40;
        }
      }
    }
    let dark = 0;
    for (const row of m) for (const v of row) if (v) dark++;
    p += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
    return p;
  }

  // encode 返回 {size, modules(二维布尔数组)}；超过容量返回 null。
  function encode(text) {
    const bytes = utf8(text);
    const version = pickVersion(bytes.length);
    if (!version) return null;
    const mat = makeMatrix(version);
    placeData(mat, buildCodewords(bytes, version));
    let best = null, bestScore = Infinity;
    for (let k = 0; k < 8; k++) {
      const m = applyMask(mat, k);
      setFormat(m, mat.size, k);
      const s = penalty(m, mat.size);
      if (s < bestScore) { bestScore = s; best = m; }
    }
    return { size: mat.size, modules: best };
  }

  // svg 返回自包含的 SVG 字符串（深色模块用 currentColor，静区 4 模块）；文本太长返回空串。
  function svg(text) {
    const q = encode(text);
    if (!q) return '';
    const quiet = 4, n = q.size + quiet * 2;
    let d = '';
    for (let r = 0; r < q.size; r++) {
      let c = 0;
      while (c < q.size) {
        if (!q.modules[r][c]) { c++; continue; }
        let e = c;
        while (e < q.size && q.modules[r][e]) e++;
        d += `M${c + quiet} ${r + quiet}h${e - c}v1h-${e - c}z`;
        c = e;
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges" role="img" aria-label="订阅二维码"><rect width="${n}" height="${n}" class="qr-bg"/><path d="${d}" class="qr-fg"/></svg>`;
  }

  window.AeroQR = { encode, svg, maxBytes: dataCapacity(MAX_VERSION) - 3 };
})();
