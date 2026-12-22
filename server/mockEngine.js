// 多平台动态模拟数据引擎（微信 / 抖音 / 快手 / 小红书）
// 每次核销成功后，按平台词库动态生成 5 条结构化举报记录
import crypto from 'node:crypto'

const STATUS_TAGS = ['记录匹配成功', '历史记录已同步', '来源校验通过']

const PLATFORM_DICT = {
  wechat: {
    prefix: 'WXJC',
    reporterPrefixes: ['wec', 'wxi', 'wx_'],
    types: ['骚扰/垃圾信息', '朋友圈违规营销', '欺诈风险反馈', '账号行为异常', '群聊违规举报'],
    reasons: [
      '频繁发送推广链接或诱导加群信息',
      '群聊内多次发布未经核实的引流文案',
      '朋友圈内容触发商业推广合规规则',
      '短时间高频添加好友被多位用户标记',
      '会话消息包含疑似诱导转账或导流话术',
      '发布搬运或存在版权争议的图文内容'
    ],
    nodes: ['华东安全监控节点-03', '华南风控中心节点-07', '深圳主干审计节点-02', '上海合规同步节点-05', '北京内容巡检节点-01'],
    channels: ['微信安全中心举报通道', '客户端会话一键投诉', '朋友圈内容反馈入口', '群聊安全巡检回传', '腾讯110小程序联动']
  },
  douyin: {
    prefix: 'DYJC',
    reporterPrefixes: ['dy_', 'dou', 'tt_'],
    types: ['作品搬运/侵权', '评论区引流违规', '直播间内容举报', '私信骚扰反馈', '虚假宣传投诉'],
    reasons: [
      '短视频封面及文案存在夸大或诱导互动描述',
      '评论区频繁留存第三方联系方式导流',
      '作品画面与原创作者内容高度重合被投诉',
      '直播口播涉及未经报备的引流或营销话术',
      '批量发送相似私信内容触发用户举报',
      '主页简介包含违规外链或导流暗示词'
    ],
    nodes: ['抖音风控监测节点-A4', '字节华北审核节点-09', '华东内容调度节点-06', '杭州直播监控节点-02', '成都合规回溯节点-11'],
    channels: ['抖音App作品举报入口', '直播间实时风控回传', '私信安全中心反馈', '创作者侵权投诉通道', '评论区治理同步接口']
  },
  kuaishou: {
    prefix: 'KSJC',
    reporterPrefixes: ['ks_', 'kua', 'kw_'],
    types: ['直播带货投诉', '作品内容违规', '私信导流举报', '账号资料异常', '同城引流反馈'],
    reasons: [
      '作品标题或字幕含引导站外交易描述',
      '直播互动过程中被观众举报存在夸大承诺',
      '私信自动回复包含第三方微信号或二维码',
      '同城页高频发布重复营销视频引发投诉',
      '短视频素材涉嫌未授权搬运二次剪辑',
      '个人签名或背景图存在违规推广信息'
    ],
    nodes: ['快手主站监控节点-05', '华北安全审查节点-08', '华中风控联动节点-03', '广州内容回传节点-04', '北京社区治理节点-01'],
    channels: ['快手客户端举报中心', '直播合规监测通道', '私信反诈举报入口', '社区公约用户反馈', '短视频巡检同步节点']
  },
  xiaohongshu: {
    prefix: 'XHSJC',
    reporterPrefixes: ['xhs', 'red', 'xh_'],
    types: ['笔记软广/导流', '图文搬运抄袭', '评论区违规推广', '私信引流举报', '虚假种草投诉'],
    reasons: [
      '笔记正文及评论区存在引导私聊加微行为',
      '图文配图涉嫌盗用其他博主原创实拍素材',
      '未报备商业推广内容被社区用户集中举报',
      '私信发送站外联系方式触发社区风控提示',
      '种草测评内容与实际体验不符遭到反馈',
      '账号高频发布同类营销话术触发异常监测'
    ],
    nodes: ['小红书社区监控节点-02', '上海内容合规节点-06', '华东风控同步节点-09', '北京原创保护节点-04', '华南审核回溯节点-03'],
    channels: ['小红书笔记举报入口', '薯管家社区反馈通道', '原创图文维权中心', '私信安全拦截回传', '评论区合规监测接口']
  }
}

function randInt(min, max) {
  return crypto.randomInt(min, max + 1)
}

function pick(arr) {
  return arr[crypto.randomInt(0, arr.length)]
}

function shuffle(arr) {
  const copy = [...arr]
  for (let i = copy.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1)
    ;[copy[i], copy[j]] = [copy[j], copy[i]]
  }
  return copy
}

function pad2(n) {
  return String(n).padStart(2, '0')
}

function formatDateTime(date) {
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`
}

function formatTimeCode(date) {
  return `${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`
}

function makeMaskedReporter(dict) {
  const prefix = pick(dict.reporterPrefixes)
  const suffix = String(randInt(100, 999))
  return `${prefix}**********${suffix}`
}

export function generateReportRecords(platform, account) {
  if (String(account || '').toLowerCase().includes('empty')) return []

  const dict = PLATFORM_DICT[platform] || PLATFORM_DICT.wechat
  const types = shuffle(dict.types)
  const reasons = shuffle(dict.reasons)
  const nodes = shuffle(dict.nodes)
  const channels = shuffle(dict.channels)

  // 生成最近 7 天内的 5 个递增/递减精确到秒的时间戳（按时间倒序排列）
  const now = Date.now()
  const offsetsMs = Array.from({ length: 5 }, (_, idx) => {
    const baseHours = (idx + 1) * randInt(4, 26)
    const extraSec = randInt(10, 3590)
    return baseHours * 3600 * 1000 + extraSec * 1000
  }).sort((a, b) => a - b)

  return offsetsMs.map((offset, i) => {
    const dt = new Date(now - offset)
    const seq = String(i + 1).padStart(3, '0')
    const tail = String(randInt(1000, 9999))
    return {
      id: `${platform}-${Date.now()}-${i}-${tail}`,
      time: formatDateTime(dt),
      status: STATUS_TAGS[i % STATUS_TAGS.length],
      account,
      reporter: makeMaskedReporter(dict),
      type: types[i % types.length],
      reason: reasons[i % reasons.length],
      node: nodes[i % nodes.length],
      channel: channels[i % channels.length],
      recordNo: `${dict.prefix}-${formatTimeCode(dt)}-${seq}-${tail}`
    }
  })
}
