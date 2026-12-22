// chars:允许的字符;head:开头要求;re:最终校验;numeric:是否放行系统默认纯数字号
export const rules = {
  wechat: { min:6, max:20, chars:/^[A-Za-z0-9_-]*$/, head:/^[A-Za-z_]/, re:/^[A-Za-z_][A-Za-z0-9_-]{5,19}$/, lower:true,
    text:'6–20 位字母、数字、_ 或 -,以字母或下划线开头' },
  qq: { min:5, max:11, chars:/^\d*$/, head:/^[1-9]/, re:/^[1-9]\d{4,10}$/,
    text:'5–11 位纯数字 QQ 号,首位不能为 0' },
  douyin: { min:4, max:16, chars:/^[A-Za-z0-9_.]*$/, re:/^[A-Za-z0-9_.]{4,16}$/,
    text:'4–16 位字母、数字、_ 或 .' },
  kuaishou: { min:8, max:20, chars:/^[A-Za-z0-9_-]*$/, head:/^[A-Za-z]/, numeric:/^\d{5,20}$/, re:/^[A-Za-z][A-Za-z0-9_-]{7,19}$/,
    text:'8–20 位字母、数字、_ 或 -,以字母开头;也支持纯数字 ID' },
  xiaohongshu: { min:6, max:15, chars:/^[A-Za-z0-9_]*$/, numeric:/^\d{6,20}$/, re:/^[A-Za-z0-9_]{6,15}$/,
    text:'6–15 位字母、数字或 _;也支持纯数字号' }
}
// final=false 用于输入中提示(不报“太短”),true 用于提交
export function checkAccount(key, value, final = false) {
  const r = rules[key], v = value.trim()
  if (!v) return final ? '请输入目标账号' : ''
  if (!r.chars.test(v)) return key === 'qq' ? 'QQ 号仅支持纯数字' : '含有不支持的字符(如中文、空格或特殊符号)'
  if (r.numeric?.test(v)) return ''
  const digits = r.numeric && /^\d+$/.test(v)
  if (r.head && !digits && !r.head.test(v)) {
    return key === 'qq' ? 'QQ 号不能以 0 开头' : key === 'wechat' ? '须以字母或下划线开头' : '须以字母开头'
  }
  if (v.length > (digits ? 20 : r.max)) return `最多 ${digits ? 20 : r.max} 位`
  if (final && !r.re.test(v)) return `至少 ${r.min} 位`
  return ''
}
