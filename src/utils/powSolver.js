// 极轻量零分配非阻塞 SHA-256 算力证明求解器（标准 FIPS 180-4 实现）
// 优化特性：
// 1. 首块 Midstate 预计算：${powSalt}:${hid}: 前 64 字节固定不变，仅在循环外压缩 1 次，热循环算力减半。
// 2. 热循环零堆内存分配：复用单一 256B ArrayBuffer 原地写入 base36 Nonce，消除数十万次 GC 抖动。
// 3. 每 8192 次哈希让出一次主线程帧，移动端 60fps 零卡顿，同时支持服务端攻击态高难度动态抬升。

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
])

const enc = new TextEncoder()
const W = new Uint32Array(64)
const SCRATCH = new Uint8Array(256)
const SCRATCH_DV = new DataView(SCRATCH.buffer)
const STATE = new Uint32Array(8)

function compressBlocks(dv, startOffset, endOffset, state) {
  let h0 = state[0], h1 = state[1], h2 = state[2], h3 = state[3]
  let h4 = state[4], h5 = state[5], h6 = state[6], h7 = state[7]

  for (let offset = startOffset; offset < endOffset; offset += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = dv.getUint32(offset + (i << 2), false)
    }
    for (let i = 16; i < 64; i++) {
      const w15 = W[i - 15], w2 = W[i - 2]
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
      const ch = (e & f) ^ ((~e) & g)
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const t2 = (S0 + maj) >>> 0

      h = g; g = f; f = e
      e = (d + t1) >>> 0
      d = c; c = b; b = a
      a = (t1 + t2) >>> 0
    }

    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0
  }

  state[0] = h0; state[1] = h1; state[2] = h2; state[3] = h3
  state[4] = h4; state[5] = h5; state[6] = h6; state[7] = h7
  return h0 >>> 0
}

function resetIv(state) {
  state[0] = 0x6a09e667; state[1] = 0xbb67ae85; state[2] = 0x3c6ef372; state[3] = 0xa54ff53a
  state[4] = 0x510e527f; state[5] = 0x9b05688c; state[6] = 0x1f83d9ab; state[7] = 0x5be0cd19
}

export function sha256FirstWord(asciiText) {
  const msg = enc.encode(asciiText)
  const bitLen = msg.length * 8
  const totalLen = ((msg.length + 9 + 63) >>> 6) << 6
  const useScratch = totalLen <= 256
  const buf = useScratch ? SCRATCH : new Uint8Array(totalLen)
  const dv = useScratch ? SCRATCH_DV : new DataView(buf.buffer)
  buf.fill(0, msg.length, totalLen)
  buf.set(msg, 0)
  buf[msg.length] = 0x80
  dv.setUint32(totalLen - 4, bitLen >>> 0, false)
  dv.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000) >>> 0, false)
  resetIv(STATE)
  return compressBlocks(dv, 0, totalLen, STATE)
}

export async function solvePowStamp(powSalt, hid, bits, signal) {
  if (!bits || bits <= 0) return '0'
  const shift = 32 - Math.min(28, bits)
  const prefix = `${powSalt}:${hid}:`
  const prefixBytes = enc.encode(prefix)
  const pLen = prefixBytes.length

  // 超长前缀安全回退分支
  if (pLen > 210) {
    for (let n = 0; ; n++) {
      if ((n & 8191) === 8191) {
        if (signal?.aborted) throw new Error('ABORTED')
        await new Promise(r => setTimeout(r, 0))
      }
      const nonce = n.toString(36)
      if ((sha256FirstWord(prefix + nonce) >>> shift) === 0) return nonce
    }
  }

  // 快路径：单次调用仅分配 1 个 256B 缓冲，预计算前缀完整 64B 分块 Midstate，热循环内零对象分配且并发安全
  const scratch = new Uint8Array(256)
  const scratchDv = new DataView(scratch.buffer)
  const localState = new Uint32Array(8)
  scratch.set(prefixBytes, 0)

  const midState = new Uint32Array(8)
  resetIv(midState)
  const remOffset = (pLen >>> 6) << 6
  if (remOffset > 0) {
    compressBlocks(scratchDv, 0, remOffset, midState)
  }

  for (let n = 0; ; n++) {
    if ((n & 8191) === 8191) {
      if (signal?.aborted) throw new Error('ABORTED')
      await new Promise(r => setTimeout(r, 0))
    }
    const nonce = n.toString(36)
    const nLen = nonce.length
    for (let j = 0; j < nLen; j++) {
      scratch[pLen + j] = nonce.charCodeAt(j)
    }
    const msgLen = pLen + nLen
    const totalLen = ((msgLen + 9 + 63) >>> 6) << 6
    scratch.fill(0, msgLen, totalLen)
    scratch[msgLen] = 0x80
    scratchDv.setUint32(totalLen - 4, (msgLen << 3) >>> 0, false)

    localState.set(midState)
    const firstWord = compressBlocks(scratchDv, remOffset, totalLen, localState)
    if ((firstWord >>> shift) === 0) {
      return nonce
    }
  }
}
