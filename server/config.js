// 演示配置。上线前:授权码改存哈希并接员工系统,矩阵号名单从资产表读取
export const employees = [{
  id: 'demo-operator', code: 'DEMO-2026',
  accounts: {
    wechat: ['demo_wechat_01', 'empty_01', 'timeout_01'],
    douyin: ['demo_dy_01', 'empty_01', 'timeout_01'],
    kuaishou: ['demo_ks_0001', 'empty_01', 'timeout_01'],
    xiaohongshu: ['demo_xhs_01', 'empty_01', 'timeout_01']
  }
}]
