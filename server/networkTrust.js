// 网络边界信任链、IP 规范化 (IPv4 / RFC 4291 IPv6) 与边缘网关签名证明模块 (零外部依赖)
// 环环相扣职责：
// 1. P0 代理信任链：仅当直连 Socket 对端属于可信代理网段且边缘密钥/签名校验通过时，才采信边缘透传 IP，彻底封死伪造 X-Forwarded-For。
// 2. P0 源站防直连：支持静态 X-Origin-Secret 与防重放 HMAC 边缘请求证明 (X-Edge-Ts + X-Edge-Sig)。
// 3. P1 精准 IP 与子网统计：将 ::ffff:1.2.3.4 统一归一为 IPv4，将压缩态 IPv6 (如 2001:db8::1) 完整展开为 8 组 16-bit 标准十六进制后再提取 /64 子网。
import net from 'node:net'
import crypto from 'node:crypto'

const EDGE_MAX_SKEW_MS = 60 * 1000

export function safeEqualString(a, b) {
  if (!a || !b) return false
  const h1 = crypto.createHash('sha256').update(String(a)).digest()
  const h2 = crypto.createHash('sha256').update(String(b)).digest()
  return crypto.timingSafeEqual(h1, h2)
}

export function canonicalUrlPath(rawUrl = '') {
  const s = String(rawUrl || '')
  if (!s) return '/'
  if (s.startsWith('http://') || s.startsWith('https://')) {
    try {
      const u = new URL(s)
      return (u.pathname || '/') + (u.search || '')
    } catch {}
  }
  const hashIdx = s.indexOf('#')
  const clean = hashIdx >= 0 ? s.slice(0, hashIdx) : s
  return clean.startsWith('/') ? clean : `/${clean}`
}

function expandIpv6(ip) {
  let addr = ip.toLowerCase()
  // 处理内嵌 IPv4 尾段（如 64:ff9b::203.0.113.10）
  const lastColon = addr.lastIndexOf(':')
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const v4Part = addr.slice(lastColon + 1)
    if (net.isIP(v4Part) !== 4) return ''
    const nums = v4Part.split('.').map(Number)
    const hi = ((nums[0] << 8) | nums[1]).toString(16)
    const lo = ((nums[2] << 8) | nums[3]).toString(16)
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`
  }

  const dblParts = addr.split('::')
  if (dblParts.length > 2) return ''
  const left = dblParts[0] ? dblParts[0].split(':') : []
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(':') : []
  const missing = 8 - (left.length + right.length)
  if ((dblParts.length === 1 && missing !== 0) || (dblParts.length === 2 && missing < 1)) {
    return ''
  }
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  if (groups.length !== 8) return ''
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return ''
    groups[i] = groups[i].padStart(4, '0')
  }
  return groups.join(':')
}

export function canonicalizeIp(raw) {
  if (!raw || typeof raw !== 'string') return ''
  let candidate = raw.split(',')[0].trim()
  if (!candidate || candidate.length > 64) return ''

  // 处理带方括号的 IPv6 [2001:db8::1]:8080
  if (candidate.startsWith('[')) {
    const closeIdx = candidate.indexOf(']')
    if (closeIdx <= 1) return ''
    candidate = candidate.slice(1, closeIdx)
  }
  // 剥离链路本地网卡作用域后缀 (%eth0)
  const zoneIdx = candidate.indexOf('%')
  if (zoneIdx > 0) candidate = candidate.slice(0, zoneIdx)

  // 剥离 IPv4-mapped IPv6 前缀 (::ffff:1.2.3.4 或 0000:...:ffff:1.2.3.4)
  const lower = candidate.toLowerCase()
  if (lower.startsWith('::ffff:')) {
    const v4Candidate = candidate.slice(7)
    if (net.isIP(v4Candidate) === 4) return v4Candidate
  }

  const kind = net.isIP(candidate)
  if (kind === 4) {
    const parts = candidate.split('.')
    if (parts.length !== 4) return ''
    const normalized = []
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) return ''
      const n = Number(p)
      if (n < 0 || n > 255) return ''
      normalized.push(String(n))
    }
    return normalized.join('.')
  }
  if (kind === 6) {
    const expanded = expandIpv6(candidate)
    if (!expanded) return ''
    // 将展开态 0000:0000:0000:0000:0000:ffff:xxxx:xxxx 也统一归一为标准 IPv4
    if (expanded.startsWith('0000:0000:0000:0000:0000:ffff:')) {
      const hi = parseInt(expanded.slice(30, 34), 16)
      const lo = parseInt(expanded.slice(35, 39), 16)
      return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`
    }
    return expanded
  }
  return ''
}

export function isLoopbackIp(canonicalIp) {
  if (!canonicalIp) return false
  if (canonicalIp.startsWith('127.')) return true
  return canonicalIp === '0000:0000:0000:0000:0000:0000:0000:0001'
}

export function isPrivateOrIngressPeer(rawIp, extraTrustedIps = []) {
  const ip = canonicalizeIp(rawIp)
  if (!ip) return false
  if (isLoopbackIp(ip)) return true
  if (extraTrustedIps.some(t => canonicalizeIp(t) === ip)) return true

  if (ip.includes('.')) {
    const [a, b] = ip.split('.').map(Number)
    // RFC 1918 私网 + RFC 6598 容器云网关 CGNAT (100.64.0.0/10)
    if (a === 10) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 100 && b >= 64 && b <= 127) return true
    if (a === 169 && b === 254) return true
    return false
  }
  // IPv6 ULA (fc00::/7) 与 Link-Local (fe80::/10)
  const firstWord = parseInt(ip.slice(0, 4), 16)
  if ((firstWord & 0xfe00) === 0xfc00) return true
  if ((firstWord & 0xffc0) === 0xfe80) return true
  return false
}

export function extractCanonicalSubnet(rawIp) {
  const ip = canonicalizeIp(rawIp)
  if (!ip || isLoopbackIp(ip)) return ''
  if (ip.includes('.')) {
    const parts = ip.split('.')
    return `v4:${parts[0]}.${parts[1]}.${parts[2]}.0/24`
  }
  const groups = ip.split(':')
  return `v6:${groups.slice(0, 4).join(':')}::/64`
}

export function signEdgeProof(secret, { method, path, clientIp = '', timestamp }) {
  const canonicalPath = canonicalUrlPath(path)
  const normIp = canonicalizeIp(clientIp)
  const payload = `EDGE-V1\n${String(method).toUpperCase()}\n${canonicalPath}\n${normIp}\n${timestamp}`
  return crypto.createHmac('sha256', String(secret)).update(payload).digest('hex')
}

export function verifyEdgeProof(secret, {
  method,
  path,
  clientIp = '',
  timestamp,
  signature,
  maxSkewMs = EDGE_MAX_SKEW_MS
}) {
  if (!secret || !timestamp || typeof signature !== 'string' || !/^[0-9a-f]{64}$/i.test(signature)) {
    return false
  }
  const ts = Number(timestamp)
  if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > maxSkewMs) {
    return false
  }
  const expected = signEdgeProof(secret, { method, path, clientIp, timestamp: String(timestamp) })
  return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signature, 'hex'))
}
