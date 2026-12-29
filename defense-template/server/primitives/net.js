// 网络身份、CIDR 代理信任链与零密钥上线路边缘 HMAC 身份证明。
// IPv4 以 /32 为个体、/24 为子网；IPv6 以 /64 为个体、/48 为子网（抵御廉价 /64 IPv6 地址池轮换）。
import net from 'node:net'
import crypto from 'node:crypto'

export const INTERNAL_CIDRS = Object.freeze([
  '127.0.0.0/8',
  '::1/128',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '172.16.0.0/12',
  '192.168.0.0/16',
  'fc00::/7',
  'fe80::/10'
])

function expandV6(ip) {
  const [head, tail] = new URL(`http://[${ip}]`).hostname.slice(1, -1).split('::')
  const a = head ? head.split(':') : []
  if (tail === undefined) return a
  const b = tail ? tail.split(':') : []
  return [...a, ...Array(8 - a.length - b.length).fill('0'), ...b]
}

export function cleanIp(raw) {
  let s = String(raw || '').trim()
  if (!s) return ''
  if (s.startsWith('[')) {
    const close = s.indexOf(']')
    if (close > 1) s = s.slice(1, close)
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(s)) {
    s = s.slice(0, s.lastIndexOf(':'))
  }
  s = s.split('%')[0].toLowerCase().replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '')
  const ver = net.isIP(s)
  if (!ver) return ''
  if (ver === 6) {
    const g = expandV6(s)
    if (g.length === 8 && g[0] === '0' && g[1] === '0' && g[2] === '0' && g[3] === '0' && g[4] === '0' && g[5] === 'ffff') {
      const hi = parseInt(g[6], 16), lo = parseInt(g[7], 16)
      return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`
    }
  }
  return s
}

function ipToBytes(raw) {
  const ip = cleanIp(raw)
  if (!ip) return null
  if (net.isIP(ip) === 4) return Uint8Array.from(ip.split('.').map(Number))
  const out = new Uint8Array(16)
  const groups = expandV6(ip)
  for (let i = 0; i < 8; i++) {
    const v = parseInt(groups[i], 16)
    out[i * 2] = (v >>> 8) & 0xff
    out[i * 2 + 1] = v & 0xff
  }
  return out
}

export function isIpInCidr(rawIp, cidr) {
  if (!cidr || typeof cidr !== 'string') return false
  const [netRaw, bitsRaw] = cidr.trim().split('/')
  const a = ipToBytes(rawIp), b = ipToBytes(netRaw)
  if (!a || !b || a.length !== b.length) return false
  const maxBits = a.length * 8
  const bits = bitsRaw === undefined ? maxBits : Number(bitsRaw)
  if (!Number.isInteger(bits) || bits < 0 || bits > maxBits) return false
  const full = bits >>> 3, rem = bits & 7
  for (let i = 0; i < full; i++) if (a[i] !== b[i]) return false
  if (rem > 0) {
    const mask = (0xff << (8 - rem)) & 0xff
    if ((a[full] & mask) !== (b[full] & mask)) return false
  }
  return true
}

export const isIpInCidrs = (rawIp, cidrs = []) =>
  Array.isArray(cidrs) && cidrs.some(c => isIpInCidr(rawIp, c))

export function ipKey(raw) {
  const ip = cleanIp(raw)
  if (!ip) return 'unknown'
  return net.isIP(ip) === 4 ? ip : `${expandV6(ip).slice(0, 4).join(':')}::/64`
}

export function extractSubnet(raw) {
  const ip = cleanIp(raw)
  if (!ip || ip === '::1' || ip.startsWith('127.')) return ''
  return net.isIP(ip) === 4
    ? `v4:${ip.split('.').slice(0, 3).join('.')}.0/24`
    : `v6:${expandV6(ip).slice(0, 3).join(':')}::/48`
}

export function canonicalUrlPath(rawUrl) {
  const s = String(rawUrl || '/').split('#')[0] || '/'
  return s.startsWith('/') ? s : `/${s}`
}

// 边缘身份证明：Worker 对「时间、客户端 IP、方法、规范化路径、Host」签名，共享密钥本身永不上线路。
const MAX_SKEW_MS = 60000
const mac = (secret, parts) =>
  crypto.createHmac('sha256', secret).update(['v1', ...parts].join('\n')).digest('hex')

export function signEdge(secret, { ts = Date.now(), ip, method, url, host = '' }) {
  const normIp = cleanIp(ip) || String(ip || '').trim()
  return `v1.${ts}.${mac(secret, [ts, normIp, String(method || 'GET').toUpperCase(), canonicalUrlPath(url), host])}`
}

export function verifyEdge(secrets, req) {
  const [v, ts, sig] = String(req.get?.('x-edge-auth') || req.headers?.['x-edge-auth'] || '').split('.')
  if (v !== 'v1' || !/^\d{13}$/.test(ts) || !/^[0-9a-f]{64}$/.test(sig || '')) return null
  if (Math.abs(Date.now() - Number(ts)) > MAX_SKEW_MS) return null
  const ip = cleanIp(req.get?.('x-client-ip') || req.headers?.['x-client-ip'] || '')
  if (!ip) return null
  const host = String(req.get?.('x-edge-host') || req.headers?.['x-edge-host'] || '')
  const method = String(req.method || 'GET').toUpperCase()
  const url = canonicalUrlPath(req.originalUrl || req.url)
  const sigBuf = Buffer.from(sig, 'hex')
  const ok = secrets.some(s => crypto.timingSafeEqual(sigBuf, Buffer.from(mac(s, [ts, ip, method, url, host]), 'hex')))
  return ok ? { ip, host } : null
}
