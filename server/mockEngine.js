// 多平台安全风控违规核查数据引擎（微信 / QQ / 抖音 / 快手 / 小红书 单源共享）
// 特性：
// 1. 权威违规判定语态：全部采用平台安全中心/风控合规内审定性话术，明确引用规范条款、违规特征与隐性风控处置结果，零主观情绪词。
// 2. 模糊时间范围保护：遵循反恶意报复脱敏机制，隐藏具体日时分秒，仅输出 3–5 日归档时间范围窗口（且严格保持时间倒序与同账号确定性稳定）。
// 3. 强隐私遮挡：投诉发起方账号固定 8–10 位 * 不可逆掩码遮挡。

const STATUS_TAGS = ['违规存证已核实', '风控日志已归档', '多节点复核命中']

// 0–10 条自然加权随机分布
const COUNT_WEIGHTS = [
  [0, 8],
  [1, 10],
  [2, 14],
  [3, 16],
  [4, 14],
  [5, 12],
  [6, 9],
  [7, 7],
  [8, 4],
  [9, 3],
  [10, 3]
]

const PLATFORM_DICT = {
  wechat: {
    prefix: 'WXJC',
    nodes: ['深圳主干风控审计节点-02', '上海合规存证同步节点-05', '华南安全中心核查节点-07', '华东实时通信巡检节点-03', '北京内容安全复核节点-01', '广州关系链风控节点-06'],
    cases: [
      {
        type: '即时会话异常高频触达违规',
        rule: '《微信个人账号使用规范》第 3.2.1 条',
        reason: '单聊会话在短周期内连续下发高频文本或媒体消息，命中客户端反骚扰风控模型阈值，经接收端提交违规举报并完成服务端日志固证',
        action: '记入反骚扰违规台账 · 下调陌生会话触达权重',
        channel: '客户端会话违规投诉通道'
      },
      {
        type: '群聊公共空间刷屏及导流违规',
        rule: '《微信群聊外部信息管理规范》第 4.1 条',
        reason: '多人群组会话内短时密集发送连续消息或携带非授权引流语义，违反群聊信息发布频次与秩序管理条款，经群内关联账号举证核实',
        action: '群聊发言风控留痕 · 纳入账号社交信用评估',
        channel: '群聊安全合规巡检回传'
      },
      {
        type: '朋友圈营销导流及商业外显违规',
        rule: '《微信朋友圈内容安全规范》第 2.4 条',
        reason: '朋友圈公开发布的图文动态或配文命中未报备商业推广及私域导流特征库，违反朋友圈非商业化信息展示规范，已被关系链用户举报命中',
        action: '动态曝光权重隐性受限 · 违规快照归档',
        channel: '朋友圈违规举报同步入口'
      },
      {
        type: '第三方外链及卡片诱导分享违规',
        rule: '《微信外部链接内容管理规范》第 5.1 条',
        reason: '单聊或群聊中转发的外部网页链接、口令文本或小程序卡片命中诱导点击与非合规跳转识别规则，经接收方上报安全中心复核确认违规',
        action: '外链传播链路标记 · 关联账号列入观察池',
        channel: '微信安全中心外链核查通道'
      },
      {
        type: '好友添加请求频次及验证内容违规',
        rule: '《微信个人账号使用规范》第 3.1.4 条',
        reason: '主动发起好友添加或群聊来源验证请求时触发目标端异常拓客防护策略，验证附言或请求频次违反社交关系链健康管理规定',
        action: '关系链拓展风控计次 · 阶段性限制搜索权重',
        channel: '微信安全中心关系链风控'
      },
      {
        type: '私聊沟通言论不文明及冒犯违规',
        rule: '《微信个人账号使用规范》第 2.3.2 条',
        reason: '一对一会话上下文经投诉方授权上传核验，检出包含违规攻击性措辞或违背网络信息内容生态治理规定的不当表述，违规事实已核定',
        action: '会话违规证据固证 · 计入阶梯处罚前置记录',
        channel: '客户端聊天证据上传举报'
      },
      {
        type: '账号公开资料及签名导流违规',
        rule: '《微信账号资料合规管理细则》第 1.3 条',
        reason: '公开展示的昵称、头像或个性签名字段命中敏感引导词及违规联系方式变体特征，经用户举报触发资料合规巡检并判定违规',
        action: '资料合规风险标记 · 纳入定期回扫名单',
        channel: '账号资料违规举报通道'
      },
      {
        type: '多媒体图片及自定义表情违规传输',
        rule: '《微信内容生态治理规定》第 4.2 条',
        reason: '会话传输的图片截图或自定义表情素材命中视觉风控哈希特征库（含低俗擦边、恶意P图或违规文字水印），经交互端举报核验属实',
        action: '媒体哈希特征留档 · 触发内容安全预警',
        channel: '客户端多媒体违规上报'
      },
      {
        type: '实时音视频高频呼叫干扰违规',
        rule: '《微信个人账号使用规范》第 3.2.5 条',
        reason: '短时间内连续发起语音或视频呼叫请求且未获正常接听交互，违反实时通信防干扰管理条款，经受叫方提交违规打扰工单确认',
        action: '实时通信风控留痕 · 纳入异常行为画像',
        channel: '客户端实时通信投诉入口'
      },
      {
        type: '群内活动海报及二维码违规分发',
        rule: '《微信外部链接内容管理规范》第 6.2 条',
        reason: '在多人群聊内发送含外部识别码的海报图片、接龙或推广协作卡片，违反社群非授权营销信息管理条款，经群成员举报入库',
        action: '二维码识别风控记录 · 限制跨群批量转发',
        channel: '群聊安全合规巡检回传'
      },
      {
        type: '关系链解除前后持续骚扰违规',
        rule: '《微信个人账号使用规范》第 3.2.3 条',
        reason: '通讯录关系单向解除或拉黑操作前后存在违规纠缠及不当言论记录，关联方已通过微信安全中心补充历史聊天凭证并完成违规认定',
        action: '历史会话证据封存 · 记入高优先级风控台账',
        channel: '微信安全中心凭证补交入口'
      },
      {
        type: '视频号评论及转发互动言论违规',
        rule: '《微信视频号运营及互动规范》第 3.4 条',
        reason: '视频号公开发布评论或转发附言中检出不符合社区友善与真实性规范的违规语句，经内容浏览受众举报并由审核模型复核命中',
        action: '评论精选展示降权 · 互动违规流水归档',
        channel: '视频号内容治理同步接口'
      },
      {
        type: '红包及转账交互场景异常词汇违规',
        rule: '《微信支付关联社交行为合规指引》第 2.1 条',
        reason: '会话沟通中伴随交易词汇、外部导流收款或违规诱导转账表述，触发金融反诈与交易合规辅助语义预警并经相对方上报留档',
        action: '纳入交易安全协同观察池（L1 预警）',
        channel: '客户端反诈与风控联动通道'
      },
      {
        type: '跨设备或异常网络环境登录关联核查',
        rule: '《微信账号安全与环境合规策略》第 2.6 条',
        reason: '账号在收到他人投诉同期伴随网络环境切换或高频会话操作特征，命中自动化/非稳态环境行为风控规则并生成关联违规存证',
        action: '环境风控指纹登记 · 提升后续行为校验等级',
        channel: '终端环境风控自动协查'
      },
      {
        type: '关联批量违规工单穿透回溯命中',
        rule: '《微信平台违规联防处置规则》第 5.3 条',
        reason: '近期发生高频交互的群组或关联会话被纳入平台专项违规治理工单回溯范围，经上下文日志穿透比对确认存在违规互动关联',
        action: '建立被动联防档案 · 维持 30 日合规观察',
        channel: '微信安全中心专项回溯节点'
      }
    ]
  },
  qq: {
    prefix: 'QQJC',
    nodes: ['深圳腾讯安全主干节点-01', '华南QQ风控审计节点-04', '华东即时通信核查节点-06', '上海社群合规同步节点-03', '北京内容安全巡检节点-08', '成都边缘存证节点-02'],
    cases: [
      {
        type: 'QQ群聊高频刷屏及违规导流',
        rule: '《QQ群聊安全管理规范》第 3.1 条',
        reason: '多人群组会话内连续发送重复消息、外链口令或非授权推广文本，违反群聊信息秩序管理规范，经群管及群成员联合举报核实违规',
        action: '记入群聊违规信用流水 · 限制群发扩散权重',
        channel: 'QQ群安全中心联合举报'
      },
      {
        type: '临时会话及陌生人高频骚扰违规',
        rule: '《QQ账号使用与安全管理规则》第 4.2 条',
        reason: '通过群成员列表或号码检索发起非互关临时会话并连续下发消息，命中陌生人反骚扰拦截模型，经接收端提交违规投诉存证',
        action: '下调临时会话发起配额 · 纳入风控观察池',
        channel: '腾讯QQ安全中心举报通道'
      },
      {
        type: '私聊会话不当言论及人身冒犯违规',
        rule: '《QQ即时通信内容合规准则》第 2.2 条',
        reason: '一对一聊天记录经相对方通过客户端安全面板上传取证，检出违背文明互动规范的攻击性或冒犯性违规表述，已完成人工与策略复核',
        action: '聊天违规证据链封存 · 计入阶梯管控前置记录',
        channel: 'QQ客户端会话举证通道'
      },
      {
        type: 'QQ空间说说及评论违规信息发布',
        rule: '《QQ空间内容生态管理规范》第 3.3 条',
        reason: '空间公开发布的说说图文、转发动态或互动评论命中营销导流及敏感词风控规则，经好友关系链用户举报并核定违规',
        action: '空间动态推荐降权 · 违规快照同步归档',
        channel: 'QQ空间内容违规反馈入口'
      },
      {
        type: '群文件及外部卡片诱导跳转违规',
        rule: '《腾讯外部链接与文件传输安全规范》第 5.2 条',
        reason: '群共享上传文件或会话转发的第三方网页卡片携带未备案外链及诱导点击特征，违反平台外链安全策略并经接收方举报命中',
        action: '文件与外链哈希标记 · 触发传播链路风控',
        channel: 'QQ安全中心外链巡检回传'
      },
      {
        type: '高频添加好友及验证附言违规',
        rule: '《QQ账号使用与安全管理规则》第 4.1 条',
        reason: '短周期批量或高频发起加好友申请，或验证信息包含违规引流字样，触发账号关系链反滥用风控阈值并记录违规信号',
        action: '加好友验证风控计次 · 阶段性提高验证门槛',
        channel: 'QQ关系链反滥用风控节点'
      },
      {
        type: '个人资料卡签名及头像导流违规',
        rule: '《QQ个人资料展示合规细则》第 1.4 条',
        reason: '公开资料卡昵称、个性签名、精选照片或封面图检出违规站外引流暗示及不规范文本，经其他用户举报复核判定违规',
        action: '资料展示风控标记 · 列入周期性自动巡检',
        channel: '账号资料合规举报接口'
      },
      {
        type: '自定义表情包及截图违规传播',
        rule: '《QQ即时通信内容合规准则》第 2.6 条',
        reason: '聊天或群组内发送的自定义表情、改图或截图命中多媒体违规视觉特征库（含擦边暗示、恶意涂改或导流水印），经举报核实入库',
        action: '媒体指纹违规登记 · 限制高频图片下发',
        channel: 'QQ客户端多媒体举报入口'
      },
      {
        type: 'QQ频道及兴趣社群公域发言违规',
        rule: '《QQ频道社区自律公约》第 3.5 条',
        reason: '在公开频道、游戏社群或话题帖内的跟帖言论违反社区公共讨论秩序与友善规范，经频道管理端与用户双重上报核实违规',
        action: '公域频道发言权重下调 · 违规流水存证',
        channel: 'QQ频道合规治理同步通道'
      },
      {
        type: '语音及视频通话连续呼叫干扰违规',
        rule: '《QQ账号使用与安全管理规则》第 4.5 条',
        reason: '单向高频发起语音或视频呼叫请求触发受叫端通信防打扰策略，经对方提交实时通信违规打扰投诉并由服务端信令日志核实',
        action: '通信信令违规留痕 · 纳入异常行为评估',
        channel: 'QQ客户端实时通信投诉'
      },
      {
        type: '好友解除前后纠缠及补交凭证违规',
        rule: '《QQ账号使用与安全管理规则》第 4.6 条',
        reason: '双向好友删除或屏蔽操作前后存在违规言语或跨群追踪打扰行为，投诉方已通过腾讯安全中心提交历史会话证据并核定违规',
        action: '历史证据固证归档 · 提升账号风控关注等级',
        channel: '腾讯安全中心证据补交通道'
      },
      {
        type: '群二维码及外部社群推广违规',
        rule: '《QQ群聊安全管理规范》第 3.6 条',
        reason: '未经许可在其他群组或私聊会话中分发群二维码、外站邀请码及营销活动信息，违反跨群推广限制规则并被举报命中',
        action: '推广图文特征拦截存证 · 计入信用扣分预审',
        channel: 'QQ群安全中心联合举报'
      },
      {
        type: '交易及虚拟物品导流词汇敏感违规',
        rule: '《QQ网络反欺诈与交易合规规则》第 2.3 条',
        reason: '聊天文本中检出线下私下交易、代练合租或站外资金引导等高风险敏感语义，触发金融与反诈语义模型预警并经交互方上报',
        action: '列入交易风控观察池 · 关联会话重点留痕',
        channel: '客户端安全反诈协同通道'
      },
      {
        type: '多终端切换伴随异常交互风控命中',
        rule: '《QQ终端登录与行为安全策略》第 2.1 条',
        reason: '被投诉时间窗口内伴随非常用网络节点切换或高频群组消息操作，命中非稳态使用环境辅助风控策略并生成合规协查记录',
        action: '登录环境风险标记 · 增强异地操作校验',
        channel: '腾讯终端安全风控引擎'
      },
      {
        type: '涉违规群组关联上下文穿透命中',
        rule: '《腾讯社交生态联防治理规定》第 5.1 条',
        reason: '近期活跃发言的关联群组因其他成员批量违规被纳入专项清朗回溯，系统对群内近期交互记录穿透核查时命中关联不当互动',
        action: '建立被动关联风控档案 · 30 日合规观察',
        channel: '腾讯安全中心专项治理节点'
      }
    ]
  },
  douyin: {
    prefix: 'DYJC',
    nodes: ['抖音风控合规主干节点-A4', '字节华北内容审核节点-09', '华东公域流量巡检节点-06', '杭州直播实时风控节点-02', '成都违规回溯存证节点-11', '广州社区治理同步节点-05'],
    cases: [
      {
        type: '评论区不当言论及攻击性表达违规',
        rule: '《抖音社区自律公约》第 4.2 条',
        reason: '公开视频评论区发布的跟帖回复命中不友善言论及攻击性语境识别模型，违反社区理性友善互动条款，经互动用户举报复核确认违规',
        action: '评论排序折叠降权 · 记入社区互动违规台账',
        channel: '抖音评论区治理同步接口'
      },
      {
        type: '站内私信非互关高频触达及导流违规',
        rule: '《抖音私信安全与反骚扰规范》第 2.1 条',
        reason: '在非互关状态下主动发送私信消息或携带联系方式谐音变体，违反私信防打扰与严禁站外导流规定，经接收端举报并完成存证',
        action: '限制陌生人私信日配额 · 列入导流风控观察',
        channel: '抖音私信安全中心举报'
      },
      {
        type: '直播间公屏弹幕发言秩序违规',
        rule: '《抖音直播行为管理规范》第 3.4 条',
        reason: '直播间在线互动期间发送带节奏、刷屏或违规引导类弹幕文本，触发直播实时风控规则并经主播管理端与观众联合上报核实',
        action: '直播互动信用扣减 · 触发公屏发言频次限制',
        channel: '直播间实时风控回传通道'
      },
      {
        type: '公开发布作品图文及视听合规违规',
        rule: '《抖音社区内容创作规范》第 2.3 条',
        reason: '已发布作品的画面素材、字幕文案或音频背景检出夸大表述、争议导向或低质营销特征，经公域推荐流受众举报并由审核端判定违规',
        action: '作品公域推荐池限流 · 违规内容快照归档',
        channel: '抖音App作品违规举报入口'
      },
      {
        type: '个人主页简介及背景站外引流违规',
        rule: '《抖音账号主页信息管理细则》第 1.2 条',
        reason: '个人主页签名简介、头像或背景图中包含微信号/外部平台谐音符号及商业导流暗示，违反主页资料纯净度规范，经巡检举报命中',
        action: '主页搜索曝光降权 · 资料列入重点回扫队列',
        channel: '账号资料合规审核通道'
      },
      {
        type: '网络热梗滥用及阴阳怪气隐晦攻击违规',
        rule: '《抖音社区网络暴力治理规定》第 3.1 条',
        reason: '互动留言中使用隐喻、反讽或争议性网络黑话对特定对象实施贬损，命中语义大模型网暴识别策略并经被回复方投诉核定违规',
        action: '发言隐性折叠处置 · 计入账号友善度负向分',
        channel: '评论区反网暴专项治理接口'
      },
      {
        type: '高频访问他人主页及异常密集互动违规',
        rule: '《抖音异常交互与反爬反骚扰规则》第 4.4 条',
        reason: '短时段内针对特定账号集中访问主页、连续点赞历史作品或高频触发互动通知，命中异常骚扰式交互模型并经目标账号投诉留档',
        action: '交互行为风控降权 · 限制异常高频通知触达',
        channel: '抖音安全中心异常行为回传'
      },
      {
        type: '未经授权素材引用及原创同质化违规',
        rule: '《抖音知识产权与原创保护规范》第 2.5 条',
        reason: '发布或合拍转发的内容与站内既有原创素材存在高度画面/文案重合且未获有效授权，经权利人或巡检节点提交违规搬运核查命中',
        action: '降低自然推荐权重 · 原创度风险标记存证',
        channel: '创作者版权与原创核查通道'
      },
      {
        type: '粉丝群及站内群聊违规营销分享',
        rule: '《抖音群聊社区管理规范》第 3.2 条',
        reason: '在粉丝群或兴趣群聊内转发非合规商品链接、外部活动信息或诱导性图文，违反群聊信息发布规范，经群成员举报核实违规',
        action: '社群互动风控记次 · 限制跨群分享权限权重',
        channel: '抖音社群治理合规通道'
      },
      {
        type: '同城频道地域争议及引战言论违规',
        rule: '《抖音社区自律公约》第 4.5 条',
        reason: '在同城地理位置分发内容下发布易挑起地域对立或群体争端的评论表述，违反社区和谐讨论规范并经同城受众举报命中',
        action: '同城流量互动降权 · 违规言论快照固证',
        channel: '同城内容风控巡检回传'
      },
      {
        type: '站内高频私信转发视频骚扰违规',
        rule: '《抖音私信安全与反骚扰规范》第 2.4 条',
        reason: '通过分享面板向非高频互动用户连续推送短视频链接或卡片，触发接收端批量消息反打扰规则并被提交非预期推送投诉',
        action: '分享触达权重受限 · 记入私信反骚扰流水',
        channel: '抖音私信安全中心举报'
      },
      {
        type: '评论区软性广告及商业种草引流违规',
        rule: '《抖音商业内容合规管理规范》第 3.3 条',
        reason: '在热门作品评论区发布含产品推荐、店铺指引或私信询价暗示的回复，命中评论区软广引流风控模型并经社区用户举报核实',
        action: '商业引流风险标记 · 评论仅自见/后置折叠',
        channel: '抖音商业风控监测节点'
      },
      {
        type: '虚假不实信息跟风传播及误导违规',
        rule: '《抖音不实信息治理实施细则》第 2.1 条',
        reason: '作品表述或评论跟帖中引用未经官方证实的传闻信息，存在误导公众认知风险，经辟谣联动机制与用户举报交叉核定违规',
        action: '内容传播链路限流 · 纳入真实性合规观察',
        channel: '抖音辟谣与真实性审核通道'
      },
      {
        type: '多账号/异常设备环境协同互动风控命中',
        rule: '《抖音账号诚信与反作弊规范》第 5.1 条',
        reason: '账号互动行为在被举报周期内检出设备环境波动或操作节律异常，命中反作弊矩阵辅助判定规则并生成账号诚信风险记录',
        action: '账号诚信分隐性扣减 · 提升行为验证码触发率',
        channel: '字节反作弊风控引擎回传'
      },
      {
        type: '公域高热争议话题专项清朗回溯命中',
        rule: '《抖音社区专项治理公告》联防条款',
        reason: '账号近期参与评论或转发的高热争议作品被平台纳入专项治理下架，经评论区全量回溯审计确认该账号存在关联违规跟帖记录',
        action: '建立专项回溯存证 · 维持 30 日风控观察态',
        channel: '抖音社区专项治理回溯节点'
      }
    ]
  },
  kuaishou: {
    prefix: 'KSJC',
    nodes: ['快手主站风控审计节点-05', '华北内容安全核查节点-08', '华中直播风控联动节点-03', '广州社区治理回传节点-04', '北京合规存证中心节点-01', '武汉边缘巡检节点-06'],
    cases: [
      {
        type: '短视频评论区违规言论及引战投诉',
        rule: '《快手社区管理规范》第 3.2 条',
        reason: '公开作品评论区发布的留言包含贬损、挑衅或违背社区文明互动准则的违规表述，经社区用户举报并由审核系统复核判定违规',
        action: '评论排序下沉折叠 · 记入账号违规信用流水',
        channel: '快手客户端违规举报中心'
      },
      {
        type: '直播间公屏违规发言及带节奏干扰',
        rule: '《快手直播社区治理规范》第 4.1 条',
        reason: '直播互动期间连续发送刷屏口号、争议带节奏言论或违规连麦喊话，触发直播实时风控策略并经主播场控端提交违规协查',
        action: '直播互动权限降级观察 · 违规弹幕快照存证',
        channel: '快手直播合规实时监测通道'
      },
      {
        type: '私信非互关骚扰及站外导流违规',
        rule: '《快手私信沟通与反欺诈规范》第 2.2 条',
        reason: '向弱关系账号高频发送私信或夹带站外社交账号/交易引导词，命中私信反骚扰与反导流风控模型，经接收方举报核实入库',
        action: '限制陌生私信发送频次 · 列入导流风控名单',
        channel: '快手私信安全举报入口'
      },
      {
        type: '短视频封面标题夸大诱导及低质违规',
        rule: '《快手短视频内容审核标准》第 2.4 条',
        reason: '发布视频的封面视觉、标题文案或正片内容存在博眼球诱导点击及内容适切性违规特征，经发现页受众举报复核确认违规',
        action: '单作品公域曝光限流 · 账号内容质量分下调',
        channel: '短视频内容巡检同步节点'
      },
      {
        type: '个人主页简介及背景违规引流信息',
        rule: '《快手账号资料合规管理规则》第 1.3 条',
        reason: '个人主页签名文本、昵称或背景图检出违规外部联络方式暗示及未授权商业导流字样，违反账号基础资料规范并被举报命中',
        action: '主页搜索权重隐性下调 · 列入资料巡检池',
        channel: '快手客户端违规举报中心'
      },
      {
        type: '同城频道互动擦边及不当搭讪违规',
        rule: '《快手社区管理规范》第 3.5 条',
        reason: '在同城附近流下的评论留言或主页互动中检出轻浮搭讪、不良暗示或冒犯性措辞，违反社区健康交友规范并经目标用户投诉核实',
        action: '同城分发互动降权 · 记入不良交互风控台账',
        channel: '同城社区公约治理通道'
      },
      {
        type: '粉丝团群聊违规推广及秩序破坏',
        rule: '《快手群聊运营与互动规范》第 3.1 条',
        reason: '在主播粉丝群或兴趣群组内发布外部导流链接、刷屏信息或引战言论，违反群组秩序条款，经群成员及管理员上报核定违规',
        action: '社群信用标记留痕 · 限制群内富媒体外发',
        channel: '快手社群合规治理接口'
      },
      {
        type: '异常高频主页访问及密集点赞骚扰违规',
        rule: '《快手异常交互行为管控规则》第 4.3 条',
        reason: '短时间内针对单一账号密集访问主页并连续执行点赞/评论操作，触发反异常打扰风控策略并由受访端提交违规骚扰上报',
        action: '交互通知触达限流 · 纳入异常行为监控画像',
        channel: '快手安全中心风控回传'
      },
      {
        type: '非原创搬运剪辑及素材重合违规',
        rule: '《快手原创保护与版权治理规范》第 2.6 条',
        reason: '发布作品与站内既有作品在画面帧特征或音频文案上高度重合且缺乏有效二创增量，经版权巡检与用户举报双重判定同质化违规',
        action: '取消公域冷启动助推 · 原创度违规档案登记',
        channel: '短视频原创巡检同步节点'
      },
      {
        type: '对主播及创作者恶意揣测与贬损违规',
        rule: '《快手网络暴力防治专项规定》第 2.1 条',
        reason: '针对他人公开作品或直播片段发表恶意揣测、贴标签或人身贬损评论，违反社区反网暴保护条款，经当事人举报核实存证',
        action: '评论隐性屏蔽处置 · 纳入高风险言论观察池',
        channel: '快手反网暴专项举报通道'
      },
      {
        type: '私信发送违规图片及表情暗示',
        rule: '《快手私信沟通与反欺诈规范》第 2.5 条',
        reason: '私信传输的图片或表情素材命中不良视觉识别特征及违规二维码导流检测，经接收方一键举报并完成服务端取证',
        action: '多媒体私信风控限制 · 违规哈希归档',
        channel: '快手私信安全举报入口'
      },
      {
        type: '评论区商业询价及软性卖货导流违规',
        rule: '《快手电商及商业营销合规规范》第 5.2 条',
        reason: '非合规带货场景下在作品或评论区发布商品引流、私下交易或渠道推广信息，违反平台商业生态秩序并被社区举报命中',
        action: '商业导流违规记次 · 限制评论区高曝光展示',
        channel: '快手商业风控合规节点'
      },
      {
        type: '未经核实社会传闻跟帖扩散违规',
        rule: '《快手不实信息管理规范》第 3.1 条',
        reason: '在公共热点视频下方发布或附和未经证实的误导性言论，违反社区真实信息传播准则，经内容安全巡检与用户反馈核定违规',
        action: '热点话题互动降权 · 记入合规观察名单',
        channel: '快手客户端违规举报中心'
      },
      {
        type: '设备/IP波动伴随高频操作异常命中',
        rule: '《快手账号安全与反作弊规则》第 4.6 条',
        reason: '被投诉时间段内账号存在高频互动节律或网络节点异常跳变特征，命中平台反自动化风控辅助模型并同步生成安全审计记录',
        action: '标记非稳态环境风险 · 强化敏感操作核验',
        channel: '快手反作弊安全引擎'
      },
      {
        type: '违规作品互动链路专项回溯关联命中',
        rule: '《快手清朗专项联防治理规定》第 6.1 条',
        reason: '账号近期参与互动或转发的关联作品因违规被平台处置，系统在回溯清理违规传播链时命中该账号关联不当互动记录',
        action: '建立被动关联存证 · 维持 30 日风控观察',
        channel: '快手专项治理回溯中心'
      }
    ]
  },
  xiaohongshu: {
    prefix: 'XHSJC',
    nodes: ['上海小红书社区合规主节点-02', '华东笔记内容风控节点-06', '杭州商业生态审核节点-09', '北京原创与版权保护节点-04', '华南反作弊回溯节点-03', '武汉互动安全巡检节点-07'],
    cases: [
      {
        type: '未报备商业软广及违规种草导流',
        rule: '《小红书商业内容违规管理规范》第 2.1 条',
        reason: '笔记正文、配图或评论区回复中提及具体品牌渠道、购买指引或变相合作推广信息且未走蒲公英报备链路，经用户举报与商业风控核定软广违规',
        action: '笔记商业限流处置 · 记入商业合规扣分台账',
        channel: '小红书商业生态违规监测'
      },
      {
        type: '笔记评论区不友善言论及攻击违规',
        rule: '《小红书社区公约》第 3.1 条',
        reason: '公开笔记下方发表的评论或楼中楼回复命中阴阳怪气、人身贬损及不友善攻击识别模型，违反社区真诚友善原则，经举报复核确认违规',
        action: '评论折叠沉底处置 · 社区友善度分值下调',
        channel: '评论区合规监测同步接口'
      },
      {
        type: '站内私信联系方式变体站外导流违规',
        rule: '《小红书私信导流及反骚扰规范》第 1.2 条',
        reason: '私信会话中发送微信号/手机号谐音、表情符号拼接或外站引流话术，命中私信高精度反导流风控模型并经接收端举报固证',
        action: '私信触达能力隐性限权 · 列入高风险导流池',
        channel: '私信安全风控拦截回传'
      },
      {
        type: '个人主页简介及瞬间违规引流暗示',
        rule: '《小红书账号资料合规管理细则》第 2.3 条',
        reason: '个人主页简介、昵称、置顶瞬间或背景图包含站外联络暗号、商务承接或私域引流引导词，违反主页合规规范并被巡检举报命中',
        action: '账号搜索结果降权 · 资料列入高频复查池',
        channel: '薯管家社区合规举报通道'
      },
      {
        type: '图文笔记夸大宣传及虚假滤镜误导违规',
        rule: '《小红书社区内容真实性规范》第 2.4 条',
        reason: '公开发布笔记的标题封面或功效体验描述存在绝对化用语、夸大对比或缺乏客观依据，经发现页受众举报并由内容审核端判定违规',
        action: '取消发现页公域推荐 · 真实性风险快照留档',
        channel: '小红书笔记违规举报入口'
      },
      {
        type: '未经授权图文排版借鉴及搬运同质化违规',
        rule: '《小红书原创保护与反抄袭规范》第 3.4 条',
        reason: '发布笔记在首图构图、花字排版或正文框架上与站内既有原创笔记高度雷同，经原创作者维权或视觉查重引擎核实构成同质化违规',
        action: '自然推荐权重压制 · 原创合规风险登记',
        channel: '原创图文版权维权中心'
      },
      {
        type: '热门话题标签无关挂载及滥用违规',
        rule: '《小红书话题与搜索秩序规范》第 4.1 条',
        reason: '发布内容批量挂载与正文核心主题无关的高热流量话题标签以获取不当曝光，违反搜索与话题分发秩序规则并经用户反馈核实',
        action: '剔除话题页搜索收录 · 记入流量作弊观察',
        channel: '小红书笔记违规举报入口'
      },
      {
        type: '商品及门店恶意差评/无凭据避雷争议违规',
        rule: '《小红书消费评价客观性规范》第 3.2 条',
        reason: '围绕特定品牌、门店或服务发布的单方指控/避雷言论缺乏完整消费凭证支撑，存在商业诋毁或片面误导风险，经相关方举证投诉核定违规',
        action: '争议内容仅自见/限流 · 存证纳入法务协查池',
        channel: '薯管家权益与评价核查通道'
      },
      {
        type: '异常高频主页回访及批量互动刷量嫌疑',
        rule: '《小红书反作弊与虚假互动治理规范》第 5.1 条',
        reason: '短时间内密集访问特定账号或连续执行高频点赞/收藏/求互粉操作，命中虚假互暖与异常骚扰风控模型并经受访账号举报入库',
        action: '互动权重识别降级 · 触发账号诚信风险留痕',
        channel: '小红书反作弊安全中心回传'
      },
      {
        type: '群聊及打卡小组内违规拉人导流',
        rule: '《小红书群聊自律管理规范》第 2.5 条',
        reason: '在站内兴趣群聊或话题小组内发送外部社群邀请、拼团推广或争议性刷屏言论，违反群聊合规公约并经群成员举报核实',
        action: '社群功能信用扣减 · 限制入群与群发频次',
        channel: '薯管家社区合规举报通道'
      },
      {
        type: '评论区求私信/求链接诱导互动违规',
        rule: '《小红书商业内容违规管理规范》第 2.6 条',
        reason: '在笔记正文或评论区使用“滴滴”“看主页”“私我发渠道”等典型诱导私信导流话术，命中导流语义风控规则并被举报确认违规',
        action: '诱导评论自动折叠 · 账号导流风险等级上调',
        channel: '评论区合规监测同步接口'
      },
      {
        type: '医美健康及功效类敏感词越界表述违规',
        rule: '《小红书医疗健康与功效品类规范》第 1.5 条',
        reason: '分享日常护肤、保健或体验心得时触及功效承诺、医疗暗示等平台严控敏感词红线，触发品类专项合规拦截并经举报复核归档',
        action: '高敏品类分发受限 · 违规词条快照存证',
        channel: '垂直品类专项合规审核节点'
      },
      {
        type: '私信非预期批量垂询及骚扰投诉',
        rule: '《小红书私信导流及反骚扰规范》第 1.6 条',
        reason: '向非互关用户连续发送私信问询或推广信息，触发接收端防打扰保护机制并经对方点击违规举报按钮上传通信元数据确认',
        action: '陌生人私信开启受限 · 记入反骚扰风控流水',
        channel: '私信安全风控拦截回传'
      },
      {
        type: '多网络环境切换伴随异常操作风控命中',
        rule: '《小红书账号安全与反灰产规则》第 4.4 条',
        reason: '账号在被举报周期内检出网络代理波动或操作频次异常，命中设备与环境诚信风控辅助策略，已生成异常环境联动审计记录',
        action: '设备环境风险标记 · 纳入重点风控观察池',
        channel: '小红书安全风控引擎'
      },
      {
        type: '涉违规营销矩阵专项清朗回溯关联命中',
        rule: '《小红书虚假种草专项治理公告》联防条款',
        reason: '账号近期参与评论、收藏或互动的关联笔记因违规营销被专项清理，经互动图谱穿透回溯确认存在关联违规互动留痕',
        action: '建立专项联防档案 · 维持 30 日权重观察期',
        channel: '小红书专项清朗回溯节点'
      }
    ]
  }
}

const LOWER = 'abcdefghjkmnpqrstuvwxyz'
const ALNUM = 'abcdefghjkmnpqrstuvwxyz23456789'
const DIGITS = '0123456789'

function rotl32(x, k) {
  return ((x << k) | (x >>> (32 - k))) >>> 0
}

function mix32(z) {
  z = (z ^ (z >>> 16)) >>> 0
  z = Math.imul(z, 0x85ebca6b) >>> 0
  z = (z ^ (z >>> 13)) >>> 0
  z = Math.imul(z, 0xc2b2ae35) >>> 0
  return (z ^ (z >>> 16)) >>> 0
}

// 确定性 128-bit xoshiro128** 伪随机数发生器（由服务端 HMAC-SHA256 密钥加盐种子初始化，同账号零漂移、离线不可预测）
function createSeededRng(seedKey, seedHex = '') {
  let s0, s1, s2, s3
  if (typeof seedHex === 'string' && /^[0-9a-f]{32,}$/i.test(seedHex)) {
    s0 = parseInt(seedHex.slice(0, 8), 16) >>> 0
    s1 = parseInt(seedHex.slice(8, 16), 16) >>> 0
    s2 = parseInt(seedHex.slice(16, 24), 16) >>> 0
    s3 = parseInt(seedHex.slice(24, 32), 16) >>> 0
    if (seedHex.length >= 64) {
      s0 = (s0 ^ parseInt(seedHex.slice(32, 40), 16)) >>> 0
      s1 = (s1 ^ parseInt(seedHex.slice(40, 48), 16)) >>> 0
      s2 = (s2 ^ parseInt(seedHex.slice(48, 56), 16)) >>> 0
      s3 = (s3 ^ parseInt(seedHex.slice(56, 64), 16)) >>> 0
    }
  } else {
    let h0 = 0x811c9dc5, h1 = 0x9e3779b9, h2 = 0x85ebca6b, h3 = 0xc2b2ae35
    const str = String(seedKey || '')
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i)
      h0 = Math.imul(h0 ^ ch, 0x01000193) >>> 0
      h1 = Math.imul(h1 ^ (ch + i), 0x85ebca6b) >>> 0
      h2 = Math.imul(h2 ^ (ch * 31), 0xc2b2ae35) >>> 0
      h3 = Math.imul(h3 ^ (ch ^ (i << 3)), 0x27d4eb2d) >>> 0
    }
    s0 = mix32(h0); s1 = mix32(h1); s2 = mix32(h2); s3 = mix32(h3)
  }
  if ((s0 | s1 | s2 | s3) === 0) s0 = 0x9e3779b9

  function nextU32() {
    const result = Math.imul(rotl32(Math.imul(s1, 5) >>> 0, 7), 9) >>> 0
    const t = (s1 << 9) >>> 0
    s2 ^= s0
    s3 ^= s1
    s1 ^= s2
    s0 ^= s3
    s2 ^= t
    s3 = rotl32(s3, 11)
    return result
  }

  for (let i = 0; i < 16; i++) nextU32()

  function below(max) {
    if (max <= 1) return 0
    const limit = 0x100000000 - (0x100000000 % max)
    let x = 0
    do {
      x = nextU32()
    } while (x >= limit)
    return x % max
  }

  return {
    nextU32,
    below,
    int: (min, max) => min + below(max - min + 1),
    chars: (charset, len) => {
      let s = ''
      for (let i = 0; i < len; i++) s += charset[below(charset.length)]
      return s
    }
  }
}

function pickWeightedCount(rng) {
  const totalWeight = COUNT_WEIGHTS.reduce((sum, [, w]) => sum + w, 0)
  let r = rng.below(totalWeight)
  for (const [count, w] of COUNT_WEIGHTS) {
    if (r < w) return count
    r -= w
  }
  return 3
}

function shuffle(arr, rng) {
  const copy = [...arr]
  for (let i = copy.length - 1; i > 0; i--) {
    const j = rng.below(i + 1)
    ;[copy[i], copy[j]] = [copy[j], copy[i]]
  }
  return copy
}

function pad2(n) {
  return String(n).padStart(2, '0')
}

const TZ_OFFSET_MS = 8 * 3600 * 1000
const DAY_MS = 86400 * 1000

function toBeijingDateStr(ms) {
  const d = new Date(ms + TZ_OFFSET_MS)
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`
}

// 格式化为脱敏归档时间范围（不暴露具体哪一天几时几分几秒，仅显示 3–5 日服务端归档窗口，且保持严格时间倒序）
function formatFuzzyTimeRange(endMs, spanDays) {
  const startMs = endMs - spanDays * DAY_MS
  return `${toBeijingDateStr(startMs)} 至 ${toBeijingDateStr(endMs)}`
}

function formatBatchCode(endMs, rng) {
  const d = new Date(endMs + TZ_OFFSET_MS)
  return `${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}B${rng.int(1, 9)}`
}

// 稳定时间锚点：锁定当前北京时间当月 1 日 00:00:00，确保同账号反复查询/容器重启后零漂移且永不出现未来时间
function resolveStableAnchorMs(anchorMs) {
  if (Number.isFinite(anchorMs) && anchorMs > 0) return anchorMs
  const nowBj = new Date(Date.now() + TZ_OFFSET_MS)
  return Date.UTC(nowBj.getUTCFullYear(), nowBj.getUTCMonth(), 1, 0, 0, 0) - TZ_OFFSET_MS
}

function makeMaskedReporter(platform, rng) {
  const stars = '*'.repeat(rng.int(8, 10))
  const mode = rng.below(3)

  if (platform === 'wechat') {
    if (mode === 0) return `wxid_${rng.chars(ALNUM, 1)}${stars}${rng.chars(ALNUM, 2)}`
    if (mode === 1) return `${rng.chars(LOWER, 2)}_${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars(LOWER, 2)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(ALNUM, 2)}`
  }
  if (platform === 'qq') {
    if (mode === 0) return `${rng.chars('123456789', 1)}${stars}${rng.chars(DIGITS, 2)}`
    if (mode === 1) return `qq_${rng.chars('123456789', 1)}${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 1)}`
  }
  if (platform === 'douyin') {
    if (mode === 0) return `dy${rng.chars(ALNUM, 1)}${stars}${rng.chars(DIGITS, 2)}`
    if (mode === 1) return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars(LOWER, 2)}${stars}${rng.chars(DIGITS, 2)}`
  }
  if (platform === 'kuaishou') {
    if (mode === 0) return `ks${rng.chars(ALNUM, 1)}${stars}${rng.chars(DIGITS, 2)}`
    if (mode === 1) return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 2)}`
    return `${rng.chars(LOWER, 2)}_${stars}${rng.chars(ALNUM, 2)}`
  }
  if (mode === 0) return `xhs_${rng.chars(ALNUM, 1)}${stars}${rng.chars(DIGITS, 2)}`
  if (mode === 1) return `${rng.chars('123456789', 1)}${rng.chars(DIGITS, 1)}${stars}${rng.chars(DIGITS, 2)}`
  return `${rng.chars(LOWER, 2)}${stars}${rng.chars(ALNUM, 2)}`
}

export function generateReportRecords(platform, account, { seedHex = '', anchorMs } = {}) {
  const cleanAccount = String(account || '').trim()
  const normAccount = cleanAccount.toLowerCase()
  const rng = createSeededRng(`${platform}:${normAccount}`, seedHex)

  const count = pickWeightedCount(rng)
  if (count === 0) return []

  const dict = PLATFORM_DICT[platform] || PLATFORM_DICT.wechat
  const pickedCases = shuffle(dict.cases, rng).slice(0, count)
  const nodes = shuffle(dict.nodes, rng)

  const baseAnchor = resolveStableAnchorMs(anchorMs)
  // 每条记录使用独立的 3–5 日模糊时间窗口，并按天数严格向历史递退，杜绝精确时分秒暴露且保证倒序唯一
  let offsetDays = rng.int(1, 3)
  const windows = Array.from({ length: count }, () => {
    const endMs = baseAnchor - offsetDays * DAY_MS
    const spanDays = rng.int(2, 4) // 3~5 日跨度窗口
    offsetDays += rng.int(2, 5)
    return { endMs, spanDays }
  })

  return windows.map(({ endMs, spanDays }, i) => {
    const chronoSeq = String(count - i).padStart(3, '0')
    const tail = String(rng.int(1000, 9999))
    const item = pickedCases[i]
    const stableId = `${platform}-${rng.nextU32().toString(36)}-${chronoSeq}`
    const batchCode = formatBatchCode(endMs, rng)
    return {
      id: stableId,
      time: formatFuzzyTimeRange(endMs, spanDays),
      status: STATUS_TAGS[rng.below(STATUS_TAGS.length)],
      account: cleanAccount,
      reporter: makeMaskedReporter(platform, rng),
      type: item.type,
      rule: item.rule,
      reason: item.reason,
      action: item.action,
      node: nodes[i % nodes.length],
      channel: item.channel,
      recordNo: `${dict.prefix}-${batchCode}-${chronoSeq}-${tail}`
    }
  })
}
