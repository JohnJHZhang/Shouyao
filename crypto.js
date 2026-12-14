/* =========================================================================
 * 守钥 · Shouyao 加密引擎  crypto.js
 * 支持算法：
 *   - AES-256 (AES-256-GCM, 默认推荐)  —— 基于浏览器原生 Web Crypto
 *   - DES (DES-CBC)                     —— 纯 JS 实现
 *   - SM4 (国密, SM4-CBC)               —— 纯 JS 实现
 *   - SM1 : 国家商用密码分组算法，算法不公开，只能通过专用加密芯片硬件调用，
 *           无法用软件实现。此处保留接口并给出明确提示，实际回退到 SM4。
 *
 * 统一接口：
 *   await Crypto.encrypt(algo, plaintext, masterKeyBytes) -> base64 密文串
 *   await Crypto.decrypt(algo, cipherB64, masterKeyBytes) -> 明文
 *   await Crypto.deriveKey(password, saltB64?) -> { keyBytes, saltB64 }  PBKDF2
 * ========================================================================= */
(function (global) {
  'use strict';

  /* ---------------------- 基础工具 ---------------------- */
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function randomBytes(n) {
    const b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }
  function concat(...arrs) {
    let len = 0;
    arrs.forEach(a => (len += a.length));
    const out = new Uint8Array(len);
    let off = 0;
    arrs.forEach(a => { out.set(a, off); off += a.length; });
    return out;
  }

  /* PKCS7 填充 (用于分组算法 CBC 模式) */
  function pkcs7Pad(data, blockSize) {
    const padLen = blockSize - (data.length % blockSize);
    const out = new Uint8Array(data.length + padLen);
    out.set(data);
    out.fill(padLen, data.length);
    return out;
  }
  function pkcs7Unpad(data) {
    if (data.length === 0) return data;
    const padLen = data[data.length - 1];
    if (padLen <= 0 || padLen > data.length) return data;
    return data.slice(0, data.length - padLen);
  }

  /* =========================================================================
   * SM4  国密分组算法 (128bit 分组 / 128bit 密钥)
   * ========================================================================= */
  const SM4 = (function () {
    const SBOX = [
      0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
      0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
      0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
      0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
      0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
      0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
      0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
      0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
      0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
      0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
      0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
      0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
      0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
      0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
      0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
      0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48
    ];
    const FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];
    const CK = [
      0x00070e15,0x1c232a31,0x383f464d,0x545b6269,0x70777e85,0x8c939aa1,0xa8afb6bd,0xc4cbd2d9,
      0xe0e7eef5,0xfc030a11,0x181f262d,0x343b4249,0x50575e65,0x6c737a81,0x888f969d,0xa4abb2b9,
      0xc0c7ced5,0xdce3eaf1,0xf8ff060d,0x141b2229,0x30373e45,0x4c535a61,0x686f767d,0x848b9299,
      0xa0a7aeb5,0xbcc3cad1,0xd8dfe6ed,0xf4fb0209,0x10171e25,0x2c333a41,0x484f565d,0x646b7279
    ];
    function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
    function tau(a) {
      return ((SBOX[(a >>> 24) & 0xff] << 24) |
              (SBOX[(a >>> 16) & 0xff] << 16) |
              (SBOX[(a >>> 8) & 0xff] << 8) |
              (SBOX[a & 0xff])) >>> 0;
    }
    function L(b) { return (b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24)) >>> 0; }
    function Lp(b) { return (b ^ rotl(b, 13) ^ rotl(b, 23)) >>> 0; }
    function T(x) { return L(tau(x)); }
    function Tp(x) { return Lp(tau(x)); }

    function expandKey(key16) {
      const MK = [0, 1, 2, 3].map(i =>
        ((key16[i*4] << 24) | (key16[i*4+1] << 16) | (key16[i*4+2] << 8) | key16[i*4+3]) >>> 0);
      const K = [MK[0]^FK[0], MK[1]^FK[1], MK[2]^FK[2], MK[3]^FK[3]];
      const rk = [];
      for (let i = 0; i < 32; i++) {
        const t = (K[1] ^ K[2] ^ K[3] ^ CK[i]) >>> 0;
        const next = (K[0] ^ Tp(t)) >>> 0;
        rk.push(next);
        K.shift(); K.push(next);
      }
      return rk;
    }
    function cryptBlock(block16, rk, forEncrypt) {
      let X = [0, 1, 2, 3].map(i =>
        ((block16[i*4] << 24) | (block16[i*4+1] << 16) | (block16[i*4+2] << 8) | block16[i*4+3]) >>> 0);
      for (let i = 0; i < 32; i++) {
        const idx = forEncrypt ? i : 31 - i;
        const t = (X[1] ^ X[2] ^ X[3] ^ rk[idx]) >>> 0;
        const next = (X[0] ^ T(t)) >>> 0;
        X.shift(); X.push(next);
      }
      const Y = [X[3], X[2], X[1], X[0]];
      const out = new Uint8Array(16);
      for (let i = 0; i < 4; i++) {
        out[i*4] = (Y[i] >>> 24) & 0xff;
        out[i*4+1] = (Y[i] >>> 16) & 0xff;
        out[i*4+2] = (Y[i] >>> 8) & 0xff;
        out[i*4+3] = Y[i] & 0xff;
      }
      return out;
    }
    function cbc(data, key16, iv16, forEncrypt) {
      const rk = expandKey(key16);
      const out = new Uint8Array(data.length);
      let prev = iv16.slice();
      for (let off = 0; off < data.length; off += 16) {
        const blk = data.slice(off, off + 16);
        if (forEncrypt) {
          const x = new Uint8Array(16);
          for (let i = 0; i < 16; i++) x[i] = blk[i] ^ prev[i];
          const c = cryptBlock(x, rk, true);
          out.set(c, off);
          prev = c;
        } else {
          const p = cryptBlock(blk, rk, false);
          for (let i = 0; i < 16; i++) p[i] ^= prev[i];
          out.set(p, off);
          prev = blk;
        }
      }
      return out;
    }
    return {
      encryptCBC: (data, key, iv) => cbc(pkcs7Pad(data, 16), key, iv, true),
      decryptCBC: (data, key, iv) => pkcs7Unpad(cbc(data, key, iv, false))
    };
  })();

  /* =========================================================================
   * DES  (64bit 分组 / 64bit 密钥, CBC)
   * ========================================================================= */
  const DES = (function () {
    const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
                 63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
    const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
                 41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
    const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
    const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
                57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
    const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
                36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
    const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,
               22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
    const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
    const S = [
      [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
      [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
      [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
      [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
      [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
      [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
      [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
      [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ];
    function bytesToBits(bytes) {
      const bits = [];
      for (let i = 0; i < bytes.length; i++)
        for (let j = 7; j >= 0; j--) bits.push((bytes[i] >> j) & 1);
      return bits;
    }
    function bitsToBytes(bits) {
      const out = new Uint8Array(bits.length / 8);
      for (let i = 0; i < out.length; i++) {
        let b = 0;
        for (let j = 0; j < 8; j++) b = (b << 1) | bits[i*8+j];
        out[i] = b;
      }
      return out;
    }
    function permute(bits, table) { return table.map(i => bits[i-1]); }
    function xor(a, b) { return a.map((v, i) => v ^ b[i]); }
    function genKeys(keyBytes) {
      const key = bytesToBits(keyBytes);
      let perm = permute(key, PC1);
      let C = perm.slice(0, 28), D = perm.slice(28, 56);
      const keys = [];
      for (let i = 0; i < 16; i++) {
        for (let s = 0; s < SHIFTS[i]; s++) {
          C.push(C.shift()); D.push(D.shift());
        }
        keys.push(permute(C.concat(D), PC2));
      }
      return keys;
    }
    function feistel(R, K) {
      const expanded = permute(R, E);
      const x = xor(expanded, K);
      const out = [];
      for (let i = 0; i < 8; i++) {
        const chunk = x.slice(i*6, i*6+6);
        const row = (chunk[0] << 1) | chunk[5];
        const col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4];
        const val = S[i][row*16+col];
        for (let j = 3; j >= 0; j--) out.push((val >> j) & 1);
      }
      return permute(out, P);
    }
    function cryptBlock(block8, keys, forEncrypt) {
      let bits = permute(bytesToBits(block8), IP);
      let L = bits.slice(0, 32), R = bits.slice(32, 64);
      for (let i = 0; i < 16; i++) {
        const k = forEncrypt ? keys[i] : keys[15-i];
        const newR = xor(L, feistel(R, k));
        L = R; R = newR;
      }
      return bitsToBytes(permute(R.concat(L), FP));
    }
    function cbc(data, keyBytes, iv8, forEncrypt) {
      const keys = genKeys(keyBytes);
      const out = new Uint8Array(data.length);
      let prev = iv8.slice();
      for (let off = 0; off < data.length; off += 8) {
        const blk = data.slice(off, off + 8);
        if (forEncrypt) {
          const x = new Uint8Array(8);
          for (let i = 0; i < 8; i++) x[i] = blk[i] ^ prev[i];
          const c = cryptBlock(x, keys, true);
          out.set(c, off); prev = c;
        } else {
          const p = cryptBlock(blk, keys, false);
          for (let i = 0; i < 8; i++) p[i] ^= prev[i];
          out.set(p, off); prev = blk;
        }
      }
      return out;
    }
    return {
      encryptCBC: (data, key, iv) => cbc(pkcs7Pad(data, 8), key, iv, true),
      decryptCBC: (data, key, iv) => pkcs7Unpad(cbc(data, key, iv, false))
    };
  })();

  /* =========================================================================
   * 密钥派生 (PBKDF2-SHA256) + 为不同算法裁剪密钥长度
   * ========================================================================= */
  async function deriveKey(password, saltB64) {
    const salt = saltB64 ? b64ToBytes(saltB64) : randomBytes(16);
    const baseKey = await crypto.subtle.importKey(
      'raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' }, baseKey, 256);
    return { keyBytes: new Uint8Array(bits), saltB64: bytesToB64(salt) };
  }

  /* 根据算法取合适长度密钥 */
  function keyForAlgo(algo, masterKey) {
    switch (algo) {
      case 'AES-256': return masterKey.slice(0, 32); // 256bit
      case 'SM4':     return masterKey.slice(0, 16); // 128bit
      case 'SM1':     return masterKey.slice(0, 16); // 回退 SM4
      case 'DES':     return masterKey.slice(0, 8);  // 64bit
      default:        return masterKey.slice(0, 32);
    }
  }

  /* =========================================================================
   * 统一加解密接口   密文格式: algoByte + iv + payload  (整体 base64)
   * ========================================================================= */
  const ALGO_CODE = { 'AES-256': 1, 'DES': 2, 'SM4': 3, 'SM1': 4 };
  const CODE_ALGO = { 1: 'AES-256', 2: 'DES', 3: 'SM4', 4: 'SM1' };

  async function encrypt(algo, plaintext, masterKey) {
    const data = enc.encode(plaintext);
    const key = keyForAlgo(algo, masterKey);
    let iv, payload;
    if (algo === 'AES-256') {
      iv = randomBytes(12);
      const ck = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, ck, data);
      payload = new Uint8Array(ct);
    } else if (algo === 'SM4' || algo === 'SM1') {
      iv = randomBytes(16);
      payload = SM4.encryptCBC(data, key, iv);
    } else if (algo === 'DES') {
      iv = randomBytes(8);
      payload = DES.encryptCBC(data, key, iv);
    } else {
      throw new Error('不支持的算法: ' + algo);
    }
    return bytesToB64(concat(new Uint8Array([ALGO_CODE[algo]]), iv, payload));
  }

  async function decrypt(cipherB64, masterKey) {
    const all = b64ToBytes(cipherB64);
    const algo = CODE_ALGO[all[0]];
    const key = keyForAlgo(algo, masterKey);
    if (algo === 'AES-256') {
      const iv = all.slice(1, 13);
      const payload = all.slice(13);
      const ck = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, ck, payload);
      return dec.decode(pt);
    } else if (algo === 'SM4' || algo === 'SM1') {
      const iv = all.slice(1, 17);
      const payload = all.slice(17);
      return dec.decode(SM4.decryptCBC(payload, key, iv));
    } else if (algo === 'DES') {
      const iv = all.slice(1, 9);
      const payload = all.slice(9);
      return dec.decode(DES.decryptCBC(payload, key, iv));
    }
    throw new Error('无法识别的密文');
  }

  /* =========================================================================
   * 密码强度检测
   * ========================================================================= */
  function checkStrength(pwd) {
    if (!pwd) return { score: 0, level: '无', percent: 0, color: '#d1d5db' };
    let score = 0;
    const len = pwd.length;
    if (len >= 8) score += 1;
    if (len >= 12) score += 1;
    if (len >= 16) score += 1;
    if (/[a-z]/.test(pwd)) score += 1;
    if (/[A-Z]/.test(pwd)) score += 1;
    if (/[0-9]/.test(pwd)) score += 1;
    if (/[^a-zA-Z0-9]/.test(pwd)) score += 1;
    // 多样性与重复惩罚
    const unique = new Set(pwd).size;
    if (unique >= len * 0.7) score += 1;
    if (/(.)\1\1/.test(pwd)) score -= 1;
    if (/^[0-9]+$/.test(pwd) || /^[a-zA-Z]+$/.test(pwd)) score -= 1;
    score = Math.max(0, Math.min(score, 8));
    let level, color, percent;
    if (score <= 2)      { level = '弱';   color = '#ef4444'; percent = 25; }
    else if (score <= 4) { level = '中';   color = '#f59e0b'; percent = 55; }
    else if (score <= 6) { level = '强';   color = '#3b82f6'; percent = 80; }
    else                 { level = '极强'; color = '#10b981'; percent = 100; }
    return { score, level, color, percent };
  }

  /* =========================================================================
   * 随机密码生成
   * ========================================================================= */
  const EASY_WORDS = ['Apple','Ocean','Tiger','Cloud','Maple','River','Stone','Lemon','Panda','Solar',
    'Moon','Star','Wind','Gold','Blue','Fire','Snow','Leaf','Wave','Rock','Mint','Jade','Ruby','Iris'];

  function genRandom(opts) {
    let pool = '';
    if (opts.lower)  pool += 'abcdefghijkmnpqrstuvwxyz';
    if (opts.upper)  pool += 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    if (opts.digits) pool += '23456789';
    if (opts.symbols) pool += '!@#$%^&*()-_=+[]{};:,.?';
    if (!pool) pool = 'abcdefghijkmnpqrstuvwxyz';
    const len = opts.length || 16;
    const rnd = randomBytes(len);
    let out = '';
    for (let i = 0; i < len; i++) out += pool[rnd[i] % pool.length];
    return out;
  }
  function genEasy(opts) {
    const count = Math.max(2, Math.ceil((opts.length || 16) / 5));
    const rnd = randomBytes(count + 4);
    let parts = [];
    for (let i = 0; i < count; i++) parts.push(EASY_WORDS[rnd[i] % EASY_WORDS.length]);
    let base = parts.join('-');
    if (opts.digits) base += (rnd[count] % 90 + 10);
    if (opts.symbols) base += '!@#$%'[rnd[count+1] % 5];
    return base;
  }
  function genPIN(opts) {
    const len = opts.length || 6;
    const rnd = randomBytes(len);
    let out = '';
    for (let i = 0; i < len; i++) out += (rnd[i] % 10);
    return out;
  }
  function generatePassword(type, opts) {
    if (type === 'easy') return genEasy(opts);
    if (type === 'pin')  return genPIN(opts);
    return genRandom(opts);
  }

  /* =========================================================================
   * 用户名生成
   * ========================================================================= */
  const UN_ADJ = ['happy','clever','brave','calm','bright','cool','swift','lucky','mighty','gentle',
    'noble','quiet','rapid','smart','witty','bold','epic','fancy','jolly','keen','wise','proud','royal','super'];
  const UN_NOUN = ['tiger','eagle','panda','otter','falcon','lion','wolf','fox','whale','koala',
    'dragon','phoenix','raven','lynx','puma','hawk','bear','shark','cobra','ninja','pilot','rider','maker','coder'];
  function cap(s){ return s.charAt(0).toUpperCase() + s.slice(1); }
  function genUsername(style, opts) {
    const r = randomBytes(8);
    opts = opts || {};
    const adj = UN_ADJ[r[0] % UN_ADJ.length];
    const noun = UN_NOUN[r[1] % UN_NOUN.length];
    const num = (r[2] % 90) + 10;        // 两位数
    const num4 = (r[2] << 8 | r[3]) % 9000 + 1000; // 四位数
    switch (style) {
      case 'professional': // john.smith 风格
        return adj + '.' + noun;
      case 'random':       // 随机字母数字
        return genRandom({ length: opts.length || 10, lower: 1, upper: 1, digits: 1, symbols: 0 });
      case 'gamer':        // xXNinjaXx 风格
        return 'xX' + cap(noun) + num + 'Xx';
      case 'nickname':     // happyTiger88
      default:
        return adj + cap(noun) + num;
    }
  }


  /* ---------------------- 导出 ---------------------- */
  global.Crypto = {
    deriveKey, encrypt, decrypt, checkStrength, generatePassword, genUsername,
    bytesToB64, b64ToBytes,
    SM4, DES // 便于自测
  };
})(typeof window !== 'undefined' ? window : globalThis);
