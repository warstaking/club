// ============================================================================
// WAR BNB Staking Explorer — BSC WAR 质押生态数据面板
//
// 合约映射（2026-08-17 正式部署, 已用 eth_call + eth_getLogs 双向验证）:
//   BNBStaking     = 0x93930e7e7c4689833f1888252c931f7c64adb0fd (主业务, 押单/复投/推荐/团队/分红/组LP)
//   BNBStakingViewer = 0x1f9f9b62086a0c643637303ca44406f0f84cc462 (只读视图层, 批量查询)
//   DCLToken       = 0x8b4eb0d60b079399c2b2175febdef87b8b49eedf (WAR 代币, 2亿总量)
//   Treasury       = 0xc980d0e23517be01c210b615baecac8eed5f7bc9 (WAR 奖励拉取)
//   SwapEngine     = 0x8c740a191374321290870f14901d276a84f1196a (税收兑换注入质押池)
//
// 业务模型 (与 D:\A1\src 模块化合约严格对齐):
//   5天/轮 5%毛利(1%/天) · 押单制(每钱包单订单, 复投≥前笔全额) · 1%组LP(实际质押99%)
//   0.2-20 BNB 入金 · 3倍出局 · 9代推荐(1代8%/2代5%/3-9代1%) · V1-V8团队奖+额外WAR奖励
//   V4-V8全网分红(2%利息池均分, 0.001 BNB触发领取) · 总拨比200%(用户90+A5+B5+C10+D10+推荐20+团队50+分红10)
//
// 安全架构:
//   [1] RPC 通道白名单 — 官方直连 + 可信第三方, 通过 viem fallback() 自动
//       健康检查 / 延迟排名 / 故障转移, 单通道被污染或被限流不影响整体。
//   [2] viem 本地化 — 依赖打包为 vendor/viem.bundle.js, 零 CDN 运行时请求,
//       彻底消除 CDN 被污染 / 供应链投毒 / 断网不可用的风险。
//   [3] 全量渲染用 textContent / createElement, 杜绝 XSS。
// ============================================================================

import {
  createPublicClient,
  http,
  fallback,
  formatEther,
  isAddress,
  getAddress,
  verifyMessage,   // 本地 ecrecover 验证钱包签名 (EIP-191 personal_sign)
  stringToHex,
  sha256,          // 部署白名单密文校验用 (SHA-256 不可逆哈希)
} from "./vendor/viem.bundle.js";

// ═══ 部署白名单门卫 (密文校验, 非白名单地址一律拒绝运行) ════════════════════
// 白名单地址以 SHA-256 密文(不可逆)形式存储, 代码中不出现明文地址。
// 运行时对当前访问地址「规范化(origin + 原样路径)」计算相同哈希比对。
// 规则: 白名单末尾【必须带斜杠】—— 无尾斜杠的同地址同样拒绝 (严格匹配 /club/)。
// 当前白名单: https://warstaking.github.io/club/  (GitHub Pages 部署地址)
// 目的: 仅授权地址可部署/运行本应用; 其他任何部署地址直接阻止, 防止复制部署/白嫖。
// 说明: 这是"部署环境约束"级防护(防误部署/防白嫖); 纯前端无法阻止技术用户提取逻辑,
//       哈希密文仅保证白名单地址不以明文出现在代码中, 且难以被扫描识别。
// 更换白名单: 见 DEPLOYMENT_SECURITY.md 第6节 (sha256(stringToHex(norm(url)))), norm 保留尾斜杠。
const WL_ALLOWED_HASH = "0x2e61054553dfd9b8adc1307084aed9934a1e7e2b0a08cb99b69ff11d142a95ef";
const wlNormalize = (u) => {
  try {
    const p = new URL(u);
    // 末尾必须带斜杠: 保留 pathname 原样(含尾斜杠), 不做 trim —— 无尾斜杠地址不算白名单
    return (p.origin + p.pathname).toLowerCase();
  } catch { return ""; }
};
if (sha256(stringToHex(wlNormalize(window.location.href))) !== WL_ALLOWED_HASH) {
  // 非白名单地址: 渲染阻止界面并终止整个模块 (不加载任何功能/不发任何请求)
  document.open();
  document.write(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/><title>未授权部署</title>
<style>body{background:#0a0d14;color:#e8eef7;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.box{max-width:480px;text-align:center;padding:40px;border:1px solid #2a3a52;border-radius:12px;background:#131a26}
h1{color:#ff5a5a;font-size:20px;margin:0 0 12px}p{color:#7d8da9;font-size:13px;line-height:1.7;margin:0}</style></head>
<body><div class="box"><h1>⛔ 未授权部署环境</h1><p>当前站点未在本应用的部署白名单中。<br/>该应用仅允许在授权地址运行。</p></div></body></html>`);
  document.close();
  throw new Error("未授权部署环境: 本应用仅允许在授权地址运行");
}

// ── ① BSC RPC 通道白名单（已实测可达性, 按当前网络延迟排序）────────────
// 第一优先: 实测最快通道  第二: 官方直连  第三: 可信第三方镜像
// 全部经过 eth_chainId 实测 (chain=0x38), 多通道并行保证故障转移。
const RPC_WHITELIST = [
  // ── 国内直通合集 (实测可达) ──
  { name: "TokenPocket",     url: "https://bsc.mytokenpocket.vip" },       // 国内钱包直连
  { name: "48Club",          url: "https://rpc-bsc.48.club" },             // 国内节点
  { name: "BNB Chain 官方",   url: "https://bsc-dataseed.bnbchain.org" },   // 官方镜像
  { name: "币安 defibit2",    url: "https://bsc-dataseed2.defibit.io" },
  { name: "币安 defibit3",    url: "https://bsc-dataseed3.defibit.io" },
  { name: "币安 defibit4",    url: "https://bsc-dataseed4.defibit.io" },
  // ── 海外备选 (auto-fallback 兜底) ──
  { name: "1RPC",            url: "https://1rpc.io/bnb" },
  { name: "PublicNode",      url: "https://bsc-rpc.publicnode.com" },
  { name: "BlastAPI",        url: "https://bsc-mainnet.public.blastapi.io" },
  { name: "MeowRPC",         url: "https://bsc.meowrpc.com" },
];

// ── 合约地址 (2026-08-17 正式部署, broadcast/Deploy.s.sol 核验) ──────────
const STAKING  = "0x93930e7e7c4689833f1888252c931f7c64adb0fd";  // BNBStaking (主业务)
const VIEWER   = "0x1f9f9b62086a0c643637303ca44406f0f84cc462";  // BNBStakingViewer (批量只读)
const DCL_TOKEN = "0x8b4eb0d60b079399c2b2175febdef87b8b49eedf"; // WAR 代币 (合约变量名保持 DCL_TOKEN)
const TREASURY = "0xc980d0e23517be01c210b615baecac8eed5f7bc9";   // 国库 (WAR奖励拉取)
const BNI_TOKEN = "0x209E1C94a88318E2eAE570bCE87936589a90FffF";  // 外部 BNI 代币
const MULTISIG  = "0x020570a0d1c1baabbd99b23f97e1e767d93343dc"; // 链上 owner / 多签 (8/17 转移)
const BP_DIV  = 10000n;
const INTEREST_RATE_BP = 500n;  // 5%/轮 (5天) — 需求: 1%/天 × 5天
const LP_INVEST_BP  = 100n;     // 1% 组LP → 实际质押 99%
const EXIT_MULTIPLIER  = 3n;    // 3倍出局: grossEarnings >= maxStake × 3

// ── ③ 事件常量 ──
// 新合约 Staked(address indexed user, uint256 amount, uint256 pressPrincipal)
//   topics[0] = signature, topics[1] = padded user (indexed)
//   data[0] = amount (新押单全额, 含1%组LP), data[1] = pressPrincipal (实际质押本金 = amount × 99%)
//   注意: 事件 pressPrincipal 恒等于当前 maxStake:
//     首押 maxStake = actualPrincipal; 复投 maxStake += extra; 出局重建 maxStake = actualPrincipal
//   → 业绩增量 delta = max(0, pressPrincipal - prevMaxStake), 快照即 pressPrincipal。
// VolumeUpdated(address user, uint256 amount) 为合约 _updateVolume 直接发射的权威业绩增量事件,
//   user 非 indexed, 全在 data 内: data[0] = padded address, data[1] = 业绩增量 delta
const STAKED_TOPIC = "0x1449c6dd7851abc30abf37f57715f492010519147cc2652fbc38202c18a6ee90";
const VOLUME_TOPIC = "0x47f5ca2fd7fcffc3c6cac1f5046d8cb26376d00facd425c02e90eacf1cfc4b39";
const DAY_SECONDS = 86400n;

// 合约部署块 — broadcast/Deploy.s.sol CREATE tx receipt 核验:
//   BNBStaking @ block 0x6f080c6 = 116,555,462 (2026-08-17 15:33 UTC+8 部署)
// 扫描必须从部署块开始, 不能从 head - N 开始 —— 部署前的区块会被部分 RPC
// 返回脏/伪造事件, 导致「昨日」出现本不该有的数据。
const DEPLOY_BLOCK = 116_555_462n;

// ── ② fallback transport: 多通道白名单 + 自动故障转移 ────────────────────
// viem fallback() 周期性对每个 transport 发 eth_chainId 健康探测,
// 按延迟升序排名, 优先走最快通道; 当前通道失败自动切换下一候选。
// 单通道 timeout 3s: 不可达通道快速跳过, 保证整体响应速度。
const transports = RPC_WHITELIST.map(r => http(r.url, {
  timeout: 3000,
  retryCount: 0,
  retryDelay: 200,
}));

const client = createPublicClient({
  chain: { id: 56, name: "BSC" },
  transport: fallback(transports, {
    rank: true,                       // 按延迟排名, 优先快通道
    rankConfig: { interval: 30_000 }, // 每 30s 重测延迟刷新排名
    retryCount: 3,                    // 跨通道最多重试 3 次
  }),
});

// ── DOM helpers ─────────────────────────────────────────────────────────────
const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const fmtTx = (a) => a ? `${a.slice(0,10)}…${a.slice(-6)}` : "--";
const fmtAddr = (a) => a ? `${a.slice(0,6)}…${a.slice(-4)}` : "--";
const fmtE18  = (v) => v == null ? "--" : `${formatEther(BigInt(v))} BNB`;
// fmtUnit: 把"本金/业绩类"字段向上对齐到 0.1 BNB(UNIT_WEI) 整数倍展示。
//   合约 _updateVolume 累加的 maxStake/teamVolume/minVolume 业务上应是 0.1 BNB 整数倍
//   (入金下限 0.2 BNB, 复投 extra 同口径), 但因链上历史数据含非倍数尾数(旧生态/手动档位),
//   前端按业务语义向上对齐: 确保展示值 ≥ 链上真实值, 避免用户误判"业绩不达标"。
//   利息分成类字段(grossEarnings/taxPaid/totalReferralReward 等)由本金×BP 计算产生,
//   天生非 0.1 倍数, 不能用此函数(继续走 fmtE18)。
const UNIT_WEI = 10n ** 17n; // 0.1 BNB — 与业务入金下限(0.2 BNB)的粒度对齐
// fmtUnit: 把"本金/业绩类"字段向上对齐到 0.1^decimals BNB 整数倍展示。
//   decimals=0 (默认): 对齐 0.1 BNB, 供押单本金类字段使用。
//   decimals=2: 对齐 0.01 BNB 并固定显示 2 位小数, 供团队业绩统计类字段使用
//   (团队业绩/小市场/日增业绩/日增流水, 让用户看到更精细的业绩数值)。
const fmtUnit = (v, decimals = 0) => {
  if (v == null) return "--";
  const raw = BigInt(v);
  if (raw === 0n) return "0 BNB";
  // 向上取整到 0.1^decimals BNB: decimals=0 → 10^17 wei; decimals=2 → 10^16 wei
  const step = decimals > 0 ? 10n ** BigInt(18 - decimals) : UNIT_WEI;
  const aligned = ((raw + step - 1n) / step) * step;
  let s = formatEther(aligned);
  if (decimals > 0) {
    const [i, f = ""] = s.split(".");
    s = `${i}.${(f + "0".repeat(decimals)).slice(0, decimals)}`;
  }
  return `${s} BNB`;
};
const rankName = (r) => `V${r}`;

// ── Viewer ABI (与 src/view/BNBStakingViewer.sol 逐字一致) ────────────────
// 新架构: 所有只读查询由 Viewer 集中提供(批量聚合, 2次RPC替代10+次散调用)
const viewerAbi = [
  {
    name: "getContractStats",
    type: "function", stateMutability: "view",
    inputs: [],
    outputs: [
      { name: "_totalUsers", type: "uint256" },
      { name: "_contractBalance", type: "uint256" },
      { name: "_paused", type: "bool" },
    ],
  },
  {
    name: "getUserStakeInfo",
    type: "function", stateMutability: "view",
    inputs: [{ name: "user", type: "address" }],
    outputs: [
      { name: "maxStake", type: "uint256" },
      { name: "pressPrincipal", type: "uint256" },
      { name: "pressStartTime", type: "uint256" },
      { name: "grossEarnings", type: "uint256" },
      { name: "netEarnings", type: "uint256" },
      { name: "taxPaid", type: "uint256" },
      { name: "pendingRewards", type: "uint256" },
      { name: "referrer", type: "address" },
      { name: "level", type: "uint16" },
      { name: "rank", type: "uint8" },
      { name: "pressZeroed", type: "bool" },
      { name: "exitProgressPercent", type: "uint256" },
    ],
  },
  {
    name: "getUserRewardInfo",
    type: "function", stateMutability: "view",
    inputs: [{ name: "user", type: "address" }],
    outputs: [
      { name: "teamVolume", type: "uint256" },
      { name: "minVolume", type: "uint256" },
      { name: "nextStakeRequired", type: "uint256" },
      { name: "timeRemaining", type: "uint256" },
      { name: "totalReferralReward", type: "uint256" },
      { name: "totalTeamReward", type: "uint256" },
      { name: "totalNetworkClaimed", type: "uint256" },
      { name: "pendingNetworkBonus", type: "uint256" },
      { name: "manualRankFloor", type: "uint8" },
    ],
  },
  {
    name: "getDirectReferrals",
    type: "function", stateMutability: "view",
    inputs: [{ name: "user", type: "address" }],
    outputs: [
      { name: "refs", type: "address[]" },
      { name: "count", type: "uint256" },
    ],
  },
  {
    name: "getReferralCount",
    type: "function", stateMutability: "view",
    inputs: [{ name: "user", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    name: "getUserExists",
    type: "function", stateMutability: "view",
    inputs: [{ name: "user", type: "address" }],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    name: "getNetworkMemberCount",
    type: "function", stateMutability: "view",
    inputs: [{ name: "rank", type: "uint8" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    name: "getTotalPendingNetworkBonus",
    type: "function", stateMutability: "view",
    inputs: [{ name: "user", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    name: "getTeamTierInfo",
    type: "function", stateMutability: "view",
    inputs: [{ name: "rank", type: "uint8" }],
    outputs: [
      { name: "threshold", type: "uint256" },
      { name: "bonusBp", type: "uint256" },
      { name: "dclReward", type: "uint256" },
      { name: "dclCap", type: "uint256" },
      { name: "dclPaid", type: "uint256" },
    ],
  },
];

// ── 主合约 ABI (与 src/BNBStaking.sol 的 public getter 对齐) ───────────────
const stakingAbi = [
  { name: "owner", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "paused", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "bool" }] },
  { name: "totalUsers", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "cycle", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "CYCLE", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "INTEREST_RATE_BP", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "LP_INVEST_BP", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "BP_DIV", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "EXIT_MULTIPLIER", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "minStake", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "maxStake", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { name: "TEAM_THRESHOLDS", type: "function", stateMutability: "view", inputs: [{ name: "", type: "uint256" }], outputs: [{ name: "", type: "uint256" }] },
  { name: "TEAM_BONUS_BP", type: "function", stateMutability: "view", inputs: [{ name: "", type: "uint256" }], outputs: [{ name: "", type: "uint256" }] },
  { name: "TEAM_DCL_REWARDS", type: "function", stateMutability: "view", inputs: [{ name: "", type: "uint256" }], outputs: [{ name: "", type: "uint256" }] },
  { name: "TEAM_DCL_CAPS", type: "function", stateMutability: "view", inputs: [{ name: "", type: "uint256" }], outputs: [{ name: "", type: "uint256" }] },
  { name: "dclToken", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "treasury", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "multisigWallet", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "walletA", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "walletB", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "walletC", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { name: "walletD", type: "function", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
];

async function safe(fn, fallbackVal = null) {
  try { return await fn(); }
  catch (e) { console.warn("rpc.warn:", e?.message ?? String(e)); return fallbackVal; }
}

// ── RPC 通道健康检查 ───────────────────────────────────────────────────────
// 并发探测白名单内每个通道的 eth_chainId, 3s 超时, 按可用性+延迟排序展示。
async function probeRpcChannels() {
  const host = $("#rpc-channels");
  if (!host) return;
  host.innerHTML = `<span class="meta">探测中…</span>`;
  const results = await Promise.all(RPC_WHITELIST.map(async (r) => {
    const t0 = performance.now();
    try {
      const c = createPublicClient({
        chain: { id: 56, name: "BSC" },
        transport: http(r.url, { timeout: 3000 }),
      });
      const chainId = await c.getChainId();
      const dt = Math.round(performance.now() - t0);
      return { name: r.name, url: r.url, ok: chainId === 56, ms: dt };
    } catch {
      return { name: r.name, url: r.url, ok: false, ms: null };
    }
  }));
  results.sort((a, b) => (a.ok === b.ok) ? ((a.ms ?? 99999) - (b.ms ?? 99999)) : (a.ok ? -1 : 1));
  host.innerHTML = "";
  const okCount = results.filter(r => r.ok).length;
  results.forEach(r => {
    const chip = document.createElement("span");
    chip.className = "rpc-chip " + (r.ok ? "ok" : "dead");
    chip.textContent = `${r.name} ${r.ok ? `✓ ${r.ms}ms` : "✗"}`;
    chip.title = r.url;
    host.appendChild(chip);
  });
  const label = document.querySelector(".rpc-strip-label");
  if (label) label.textContent = `RPC 通道白名单 (${okCount}/${results.length} 可用, 官方直连+可信第三方, 自动故障转移)`;
}

// ── 全网统计 ───────────────────────────────────────────────────────────────
async function loadGlobalStats() {
  const [stats, owner, paused, cycle, rateBp, lpBp, balance, totalUsers, minStake, maxStake] = await Promise.all([
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getContractStats" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "owner" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "paused" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "cycle" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "INTEREST_RATE_BP" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "LP_INVEST_BP" })),
    safe(() => client.getBalance({ address: STAKING })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "totalUsers" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "minStake" })),
    safe(() => client.readContract({ address: STAKING, abi: stakingAbi, functionName: "maxStake" })),
  ]);

  if (stats) {
    $("#gs-total-users").textContent = String(stats[0]);
    $("#gs-balance").textContent = formatEther(stats[1]) + " BNB";
    $("#gs-paused").textContent = stats[2] ? "⛔ PAUSED" : "✅ Running";
  } else if (totalUsers != null) {
    $("#gs-total-users").textContent = String(totalUsers);
    $("#gs-balance").textContent = balance != null ? formatEther(balance) + " BNB" : "--";
    $("#gs-paused").textContent = paused ? "⛔ PAUSED" : "✅ Running";
  }

  $("#gs-cycle").textContent = cycle != null ? `${(Number(cycle) / 86400).toFixed(2)} 天 (${Number(cycle)}s)` : "--";
  $("#gs-rate").textContent = rateBp != null ? `${Number(rateBp) / 100}% / 轮` : "--";
  $("#gs-lp").textContent = lpBp != null ? `${Number(lpBp) / 100}% 组LP (实际质押99%)` : "--";
  $("#gs-minstake").textContent = (minStake != null && maxStake != null) ? `${formatEther(minStake)} ~ ${formatEther(maxStake)} BNB` : "--";
  $("#gs-owner").textContent = owner ? fmtAddr(getAddress(owner)) : "--";

  // 团队等级门槛 (V1-V8): 阈值 / 团队奖BP / WAR奖励 / 名额 / 已锁名额
  // 达标地址数【不公开】—— 每个 chip 末尾挂 .th-mem 占位, 登录后仅本人已达等级(V1..rank)可见
  const th = $("#gs-thresholds");
  th.innerHTML = "";
  for (let i = 1; i <= 8; i++) {
    const v = await safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getTeamTierInfo", args: [i] }));
    if (!v) break;
    const chip = document.createElement("span");
    chip.className = "th-chip";
    chip.appendChild(document.createTextNode(
      `V${i}: ${formatEther(v[0])} BNB · 团队奖${Number(v[1]) / 100}% · ${Number(v[2]) / 1e18} WAR (${v[3]}名额/已锁${v[4]})`
    ));
    const mem = document.createElement("span");
    mem.className = "th-mem";
    mem.textContent = " · 🔒 达标数登录后可见";
    chip.appendChild(mem);
    th.appendChild(chip);
  }
  if (myAddress) await renderTierMembers();   // 已登录: 刷新达标数 (仅已达等级)

  // 全网今日/昨日新增业绩
  await loadDailyGlobal();
}

// ── ④ 今日/昨日新增业绩（仅前端, Staked + VolumeUpdated 事件双口径）─────────
// 原理: Staked 记录每次质押本金流水; VolumeUpdated 记录合约 teamVolume 增量(权威业绩)。
// 按北京日 (block.timestamp + 8h)/86400 分天 → 今日/昨日分别求和。日切 = 北京时间 00:00 (UTC 前一日 16:00)。
//
// 优化 v2 架构:
//   [A] 边界块二分: 二分定位北京日 00:00(+08) 对应区块, 首次同步只扫「昨日起点 → head」,
//       更早事件与展示无关直接丢弃, 免全历史扫描与逐事件补时间戳; 边界块按日缓存进账本。
//   [B] 增量账本: 日常同步只扫 lastBlock+1 → head (分钟级窗口), 按绝对北京日索引聚合,
//       持久化 localStorage (bscDaily.v2), 刷新/重开页面零重扫; 事件 key 幂等去重防重复计账。
//   [C] 用户级兜底: 账本未命中/同步失败时, 用 indexed topics[1] 过滤直查该用户近两日。
//   [D] 秒回渲染: 有账本时先用持久化数据立即出数, 后台同步完成后刷新视图。
//
// 注意: 公共 RPC 的 eth_getLogs 极不稳定 (限流/范围限制/不支持), 且不同通道
//       行为不一。实测范围上限: TokenPocket 15k+ / 48Club 5k / BNBChain 官方
//       ≤2k / PublicNode 403 拒绝。
//       主切片 2k (BNBChain 上限内, 所有通道都能承载), 降宽 500 兜底;
//       多通道竞速取首成功 (不等慢通道), 规避 RPC 延迟差异导致的批量等待。
const DAILY_RPCS = [
  "https://rpc-bsc.48.club",             // 5k 上限, 稳定
  "https://bsc-dataseed.bnbchain.org",   // 2k 上限, 官方
  "https://bsc.mytokenpocket.vip",       // 15k+ 但易限流
  "https://bsc-rpc.publicnode.com",      // 403 可能拒绝, 兜底
];
const dailyClients = DAILY_RPCS.map(url => createPublicClient({
  chain: { id: 56, name: "BSC" },
  transport: http(url, { timeout: 8000, retryCount: 1, retryDelay: 300 }),
}));

let dailyCache = null;
let dailyCacheAt = 0;
// 内存缓存 10 分钟: 避免同会话反复查询/刷新触发重复同步; 跨北京日切自动失效。
const DAILY_CACHE_TTL = 600_000;
// getLogs 分片宽度: 实测各通道范围上限差异巨大 (TokenPocket 15k+ / 48Club 5k /
// BNBChain 官方 ≤2k / PublicNode 403 拒绝)。
// 主切片 2k: 在所有非拒绝通道的上限内, 首次请求即可成功, 避免降宽兜底的额外往返。
// 降宽 500: 仅在主切片全通道失败时兜底。
const DAILY_GETLOGS_SLICE = 2_000n;
const DAILY_SLICE_MIN = 500n;
const BEIJING_OFFSET = 8n * 3600n;    // 北京时间 UTC+8, 北京日 = (ts + 8h)/86400
const DAILY_STORE_KEY = "bscDaily.v3"; // localStorage 增量账本: v3 双口径 (flow + perf)
// v3 变更: 修复 vendor/viem.bundle.js getLogs 丢失 topics 参数 bug
//   (旧版 topics 恒为空 → 拉到合约全部事件, 把 data 长度 130 的非 Staked 事件
//   误当质押事件入账, 污染 flow/perf 数据)。v3 强制所有客户端重新 backfill 干净账本。
// 合理性校验上限: 单日任何口径累计值 > 1 亿 BNB(1e26 wei) 视为脏数据丢弃。
//   BSC 全网 BNB 总量约 2 亿枚, 单日质押流水/业绩不可能达到 1 亿 BNB。
const DAILY_SANITY_CAP = 100_000_000n * 10n ** 18n; // 1e26 wei
const EMPTY_DAY = {
  flow: { tot: "0", u: {}, k: [] },      // Staked 本金流水口径: amount 全额累加
  perf: { tot: "0", u: {}, k: [] },      // 业绩口径(权威): VolumeUpdated 事件 delta 累加, 对齐合约 teamVolume
  staked: { tot: "0", u: {}, k: [] },    // 保留: Staked 增量模拟业绩(兜底校验, 与 VolumeUpdated 交叉验证)
};
// 个人团队新增业绩 (100 层下级聚合), 对齐合约:
//   MAX_VOLUME_UPDATE_DEPTH = 100  (teamVolume 向上累加上限)
//   getTeamDownline 队列上限 = 256  (BFS 节点护栏)
const TEAM_DEPTH = 100;        // 向下 BFS 最大层级
const TEAM_MAX_NODES = 256;    // BFS 最大访问节点数
const TEAM_CACHE_TTL = 120_000; // 团队成员图缓存 2 分钟, 避免反复查询重复 BFS
let teamGraphCache = new Map(); // addr -> { members: string[], at: number }

// 多通道取 head: 任一通道成功即采信, 避免单通道限流/故障拖垮整体
async function getHead() {
  for (const c of dailyClients) {
    const h = await safe(() => c.getBlockNumber(), null);
    if (h != null) return h;
  }
  return null;
}

// 多通道竞速: 任一通道成功立即返回, 不等慢通道 (公共 RPC 延迟差异可达 10 倍+)
function raceFirst(promises) {
  return new Promise((resolve) => {
    let pending = promises.length;
    const errs = [];
    for (const p of promises) {
      Promise.resolve(p).then(
        (v) => resolve({ ok: true, value: v }),
        (e) => { errs.push(e); if (--pending === 0) resolve({ ok: false, errs }); }
      );
    }
  });
}

// 拉取一段日志: 按 width 细分块段, 每段多通道竞速 (最快成功通道即采信);
// 全通道失败且存在 429 类限流错误时指数退避重试, 非限流错误直接放弃该段。
// topics 可传入 [STAKED_TOPIC] 或 [STAKED_TOPIC, userTopic] (用户级 indexed 过滤)。
async function fetchLogSlice(lo, hi, width, topics = [STAKED_TOPIC]) {
  const acc = [];
  for (let s = lo; s <= hi; s += width) {
    const e = (s + width - 1n < hi) ? s + width - 1n : hi;
    let sub = null;
    for (let attempt = 0; attempt < 3 && !sub; attempt++) {
      const r = await raceFirst(dailyClients.map((c) =>
        c.getLogs({ address: STAKING, topics, fromBlock: s, toBlock: e })
          .then((logs) => ({ logs }))
          .catch((err) => { throw String(err?.message ?? err); })
      ));
      if (r.ok) { sub = r.value.logs; }
      else {
        // 仅纯限流(429)才重试; range exceed / 403 等非限流错误重试无意义直接放弃
        const rateLimited = r.errs.some((m) => /429|rate limit/i.test(m))
                         && !r.errs.some((m) => /range|exceed|too large|403/i.test(m));
        if (!rateLimited || attempt === 2) break;
        await new Promise((r2) => setTimeout(r2, 700 * (attempt + 1)));
      }
    }
    if (!sub) return null;
    acc.push(...sub);
  }
  return acc;
}

// 多通道竞速取单块时间戳 (最快成功通道即采信)
async function blockTs(bn) {
  const r = await raceFirst(dailyClients.map((c) =>
    c.getBlock({ blockNumber: bn }).then((bk) => {
      if (bk && bk.timestamp != null) return bk.timestamp;
      throw new Error("no timestamp");
    })
  ));
  return r.ok ? r.value : null;
}

// [A] 二分定位第一个 timestamp >= targetTs 的区块 (北京日 00:00 边界块)
async function findBoundaryBlock(targetTs, from, to) {
  let lo = from, hi = to;
  while (lo < hi) {
    const mid = (lo + hi) / 2n;
    const t = await blockTs(mid);
    if (t == null) return null;
    if (t < targetTs) lo = mid + 1n; else hi = mid;
  }
  return lo;
}

// [B] 增量账本读写 (localStorage): { v, head, days:{...}, boundaries, userMaxStake }
function loadDailyStore() {
  try {
    const s = JSON.parse(localStorage.getItem(DAILY_STORE_KEY) ?? "null");
    if (s?.v !== 3 || typeof s.head !== "string" || !s.days) return null;
    for (const dk of Object.keys(s.days)) {
      const d = s.days[dk];
      if (!d.flow || !d.perf || !d.staked) return null;
      // 合理性校验: 单日任何口径超过 1 亿 BNB 视为脏数据 (历史 topics bug 污染特征)
      for (const f of ["flow", "perf", "staked"]) {
        const tot = d[f]?.tot;
        if (tot != null && BigInt(tot) > DAILY_SANITY_CAP) {
          console.warn(`[daily] sanity check failed: day=${dk} ${f}.tot=${tot} > cap, dropping store`);
          return null;
        }
      }
    }
    return s;
  } catch { return null; }
}
function saveDailyStore(s) {
  try { localStorage.setItem(DAILY_STORE_KEY, JSON.stringify(s)); return true; }
  catch { return false; }
}

// ── 质押入口函数判定 (TokenPocket / stake / deposit / receive / fallback) ──
// 设计背景: 合约提供 5 个质押入口, 所有入口都 emit 同一个 Staked 事件。
// 事件本身不携带入口信息, 但可通过反查交易 tx.input 判定:
//   ① receive()                  → tx.input.length == 2 ("0x", 空 calldata)
//   ② deposit()                  → tx.input.slice(0,10) == "0xd0e30db0" (keccak256("deposit()").slice(0,10))
//   ③ depositWithReferrer(addr)  → tx.input.slice(0,10) == "0x54e7a3a0" + 32bytes addr
//   ④ stake(uint256,address)     → tx.input.slice(0,10) == "0x9ff1dd9f" + uint256 + address
//   ⑤ fallback() 带 referrer     → 非上述 selector 且 tx.input.length ∈ {42, 134, ...}
//        * 20 bytes 原始地址 (raw)           → 40 hex + "0x" = 42 chars
//        * 66 bytes TokenPocket hex addr     → "0x" + 64 hex 字符 (0x前缀的hex地址再包装)
// 注意: 入口判定不影响 amount 字段正确性 (所有入口最终 _processStake(msg.value,...)),
//       但用于调试 "TokenPocket 走了 fallback, 推荐人是否绑定成功" 的问题。
//       实际对账与业绩统计直接用链上 Staked 事件数据, 与入口无关。
const SELECTORS = {
  DEPOSIT: "0xd0e30db0",
  DEPOSIT_WITH_REF: "0x54e7a3a0",
  STAKE: "0x9ff1dd9f",
};
/**
 * 根据交易 input data 判定质押入口函数 (TokenPocket fallback 识别)
 * @param {string} input 原始 tx.input ("0x" 前缀 hex)
 * @returns {"receive"|"deposit"|"depositWithReferrer"|"stake"|"fallback-20bytes"|"fallback-tokenpocket-66bytes"|"unknown"}
 */
function detectStakeEntry(input = "0x") {
  const s = input.toLowerCase();
  if (s === "0x" || s.length === 2) return "receive";
  if (s.startsWith(SELECTORS.DEPOSIT)) return "deposit";
  if (s.startsWith(SELECTORS.DEPOSIT_WITH_REF)) return "depositWithReferrer";
  if (s.startsWith(SELECTORS.STAKE)) return "stake";
  // fallback: TokenPocket / 钱包转账带 calldata
  if (s.length === 42) return "fallback-20bytes";   // 20 bytes 原始地址 (raw)
  if (s.length >= 134) return "fallback-tokenpocket-66bytes"; // 66 bytes hex (0x+40addr包装)
  return "unknown";
}

// ── Staked 事件入账 (双口径): flow(本金流水全额) + stakedPerf(按合约规则模拟业绩增量) ──
// 新合约 Staked(address indexed user, uint256 amount, uint256 pressPrincipal)
//   data = [amount(uint256), pressPrincipal(uint256)] = 2 × 32 bytes = 128 hex (+ 0x → 130)
//   pressPrincipal = 实际质押本金 (amount × 99%, 1%组LP扣减)
// 用户级 maxStake 状态追踪: 事件 pressPrincipal 恒等于当前 maxStake
//   (首押 maxStake=actualPrincipal; 复投 maxStake+=extra; 出局重建 maxStake=actualPrincipal),
//   因此业绩增量 delta = max(0, pressPrincipal - prevMaxStake), 快照直接取 pressPrincipal。
//   注意: 跨北京日的 maxStake 状态需要从上一个 day 的结尾继承, 存储在 store 层 userMaxStake 中。
function ingestStakedIntoDay(days, day, logs, userMaxStake) {
  for (const l of logs) {
    const d = l.data ?? "0x";
    if (!d || d.length !== 130) continue;  // 2 words × 64 hex = 128 + 0x = 130

    // topics[1] = indexed user: "0x" + 24 zeros (12 bytes) + 20 bytes addr → skip 26 chars (2 + 24)
    const t1 = l.topics[1] ?? ("0x" + "00".repeat(64));
    const user = ("0x" + t1.slice(26)).toLowerCase();

    // 解析 2 个 data words: slice(2,66)=word0, (66,130)=word1
    const amount         = BigInt("0x" + d.slice(2,   66));   // word0: 新押单全额 (含1%组LP)
    const pressPrincipal = BigInt("0x" + d.slice(66, 130));   // word1: 实际质押本金 = 当前 maxStake

    const key = `${l.blockNumber}:${l.logIndex}`;
    days[day] ??= structuredClone(EMPTY_DAY);

    // ── 1. Flow 口径: Staked 本金流水 (amount 全额累加, 与合约 getBalance 交叉验证) ──
    if (!days[day].flow.k.includes(key)) {
      days[day].flow.k.push(key);
      days[day].flow.tot = (BigInt(days[day].flow.tot) + amount).toString();
      days[day].flow.u[user] = (BigInt(days[day].flow.u[user] ?? "0") + amount).toString();
    }

    // ── 2. Staked 增量口径: 按新合约 maxStake 语义模拟业绩增量 ──
    //    只用于与 VolumeUpdated(权威口径) 交叉校验, 不作为主展示。
    //    合约规则 (src/BNBStaking.sol):
    //      _newStake:    maxStake = actualPrincipal;  业绩增量 = max(0, actualPrincipal - prevMaxStake)
    //      _reinvest:    maxStake += extra (extra = max(0, actualPrincipal - popPrincipal));
    //                    押单制(amount>=lastOrderAmount)下 actualPrincipal 单调不减
    //                    → 增量 = max(0, pressPrincipal - prevMaxStake)
    //      exit rebuild: maxStake = actualPrincipal (可低于历史) → 增量 = 0, 快照跟随下降
    const prevMs = BigInt(userMaxStake?.[user] ?? "0");
    const delta = pressPrincipal > prevMs ? pressPrincipal - prevMs : 0n;
    if (delta > 0n) {
      const s = days[day].staked;
      if (!s.k.includes(key)) {
        s.k.push(key);
        s.tot = (BigInt(s.tot) + delta).toString();
        s.u[user] = (BigInt(s.u[user] ?? "0") + delta).toString();
      }
    }
    // maxStake 快照无条件覆盖为事件 pressPrincipal (含出局重建下降场景, 保证后续复投增量对齐合约)
    userMaxStake[user] = pressPrincipal.toString();
  }
}

// ── VolumeUpdated 事件入账 (权威业绩口径, 与合约 teamVolume 完全对齐) ──
// VolumeUpdated(address user, uint256 amount)
//   user 非 indexed → 全在 data 内: data[0] = address padded to 32 bytes, data[1] = uint256 delta
//   data 长度 = (32 + 32) bytes × 2 hex = 128 + "0x" = 130 chars
//   topics = [VOLUME_TOPIC] (只有 signature topic, 无 indexed params)
//   delta 语义: 该用户 teamVolume 的增量 (来自下级 Staked 的 maxStake 新增部分)
function ingestVolumeIntoDay(days, day, logs) {
  for (const l of logs) {
    const d = l.data ?? "0x";
    if (!d || d.length !== 130) continue;  // 2 words × 64 hex = 128 + 0x = 130

    // data word0: padded address → skip 24 zeros (12 bytes = 24 hex) + 20 bytes addr = 40 hex
    //   d.slice(2, 26) = "0x"后前 24 字符零填充, d.slice(26, 66) = 40 字符真实地址
    const user = ("0x" + d.slice(26, 66)).toLowerCase();
    // data word1: 业绩增量 delta
    const delta = BigInt("0x" + d.slice(66, 130));

    const key = `${l.blockNumber}:${l.logIndex}`;
    days[day] ??= structuredClone(EMPTY_DAY);
    const p = days[day].perf;
    if (p.k.includes(key)) continue;  // 幂等去重
    p.k.push(key);
    p.tot = (BigInt(p.tot) + delta).toString();
    p.u[user] = (BigInt(p.u[user] ?? "0") + delta).toString();
  }
}

// 扫描 [lo, hi] 并整体入账到 day (分片多通道 + 降宽兜底)
// 关键容错: 单切片失败不中断, 继续扫后续切片 (RPC限流是局部的)
//   返回 { ok: true/false, lastSuccess: 最大成功扫描块号 }
// mode:
//   "staked"  → 扫 Staked 事件, 入账 flow + staked 增量口径
//   "volume"  → 扫 VolumeUpdated 事件, 入账 perf 权威口径
//   单 topics 过滤(用户级兜底): 仍按 mode 扫, topics 只对 staked 模式生效(VolumeUpdated 无法用户级 indexed 过滤, 需全扫后客户端过滤)
async function scanRange(days, day, lo, hi, modeOrTopics = "staked", userMaxStake = null) {
  let topicList;
  let mode;
  if (Array.isArray(modeOrTopics)) { topicList = modeOrTopics; mode = "staked-user"; }
  else { mode = modeOrTopics; topicList = mode === "volume" ? [VOLUME_TOPIC] : [STAKED_TOPIC]; }
  const logs = [];
  let failCount = 0;
  let lastSuccess = lo - 1n;
  let contiguous = true;   // 连续成功标记: 首个失败后不再推进 lastSuccess (防止 gap 漏扫)
  let successCount = 0;
  for (let s = lo; s <= hi; s += DAILY_GETLOGS_SLICE) {
    const e = (s + DAILY_GETLOGS_SLICE - 1n < hi) ? s + DAILY_GETLOGS_SLICE - 1n : hi;
    let chunk = await fetchLogSlice(s, e, DAILY_GETLOGS_SLICE, topicList);
    if (!chunk && DAILY_GETLOGS_SLICE > DAILY_SLICE_MIN) chunk = await fetchLogSlice(s, e, DAILY_SLICE_MIN, topicList);
    if (!chunk) {
      failCount++;
      contiguous = false;
      console.warn(`daily sync getLogs fail (mode=${mode}): all channels @ ${s}..${e} (fail#${failCount})`);
      continue;  // 单切片失败不中断, 继续下一片
    }
    successCount++;
    if (contiguous) lastSuccess = e;
    logs.push(...chunk);
  }
  if (logs.length) {
    if (mode === "volume") {
      ingestVolumeIntoDay(days, day, logs);
    } else {
      ingestStakedIntoDay(days, day, logs, userMaxStake ?? {});
    }
  }
  // 全失败才算 fail; 部分成功也算 ok (下次从未成功的断点续扫)
  const ok = successCount > 0 || failCount === 0;
  console.log(`[daily] scanRange done mode=${mode} day=${day} ${lo}..${hi} successSlices=${successCount} failSlices=${failCount} gotLogs=${logs.length}`);
  return { ok, lastSuccess, failCount };
}

// 同步增量账本: 增量 (lastBlock+1 → head) 或首次 backfill (昨日边界 → head), 并持久化。
// 核心: 用北京日边界块把扫描窗口切成 昨日段/今日段, 区间内事件直接按已知日入账,
// 彻底免去逐事件补时间戳; 边界块按日缓存进账本, 避免每次重复二分。
// v2: 每段先扫 Staked(flow 本金流水 + staked 增量模拟业绩), 再扫 VolumeUpdated(perf 权威业绩)
// v3: scanRange 单切片失败不中断, 以 lastSuccess 推进扫描头 (RPC限流是局部的)
//     save head 用两段取更小, 防止"部分失败"把断点跳过头, 下次漏扫
async function syncDailyStore() {
  const now = BigInt(Math.floor(Date.now() / 1000));
  const todayDay = (now + BEIJING_OFFSET) / DAY_SECONDS;
  const todayStartTs = todayDay * DAY_SECONDS - BEIJING_OFFSET;          // 今日 00:00(+08)
  const yestStartTs  = (todayDay - 1n) * DAY_SECONDS - BEIJING_OFFSET;   // 昨日 00:00(+08)
  const head = await getHead();
  if (head == null) return null;

  const store = loadDailyStore();
  const days = store?.days ?? {};
  const boundaries = store?.boundaries ?? {};
  const userMaxStake = store?.userMaxStake ?? {};   // 跨天 maxStake 快照继承
  const volComplete = store?.volComplete ?? {};     // 每日本 volume 扫描完整性标记 (权威口径可信性凭证)

  // 缓存 head 与当前 head 差过大 (>10万块, ≈1.5天) 时丢弃 stale 缓存
  //   防止缓存头=部署块前, 中间的增量账本与边界都错位
  let storeHeadOk = true;
  if (store?.head) {
    const diff = head - BigInt(store.head);
    if (diff > 100_000n) {
      console.log(`[daily] stale cache detected: store.head=${store.head} vs head=${head} (diff=${diff}), dropping stale boundaries`);
      storeHeadOk = false;
    }
  }

  // 对一段区间双扫: Staked + VolumeUpdated, 返回两个 mode 中更差的 lastSuccess
  const scanBoth = async (targetDay, lo, hi) => {
    const r1 = await scanRange(days, targetDay, lo, hi, "staked", userMaxStake);
    const r2 = await scanRange(days, targetDay, lo, hi, "volume");
    // 双扫都全失败才当 fail
    const ok = r1.ok || r2.ok;
    const lastSuccess = r1.lastSuccess < r2.lastSuccess ? r1.lastSuccess : r2.lastSuccess;
    // 完整性标记: 该日 volume 必须"全切片成功"才算完整 (权威口径才可信);
    //   增量模式与历史标记合并 —— 历史已完整且本次增量段也完整 → 保持完整
    if (volComplete[targetDay] === undefined) volComplete[targetDay] = r2.failCount === 0;
    else volComplete[targetDay] = volComplete[targetDay] && r2.failCount === 0;
    if (!ok) console.error(`[daily] scanBoth BOTH fail: day=${targetDay} ${lo}..${hi}`);
    return { ok, lastSuccess };
  };

  let from;
  let boundaryToday = null;   // 今日段起点 (跨日时二分求得)
  if (store?.head && storeHeadOk) {
    from = BigInt(store.head) + 1n;
    if (from <= head) {
      const lastTs = await blockTs(BigInt(store.head));
      if (lastTs != null && lastTs < yestStartTs) {
        const cached = boundaries[todayDay - 1n];
        if (cached != null && BigInt(cached) > from) {
          from = BigInt(cached);
        } else {
          const b = await findBoundaryBlock(yestStartTs, from, head);
          if (b != null && b > from) { from = b; boundaries[todayDay - 1n] = b.toString(); }
        }
      }
    }
  } else {
    // 无缓存 or stale: 从昨日边界块开始 backfill
    let b = boundaries[todayDay - 1n] != null && storeHeadOk ? BigInt(boundaries[todayDay - 1n]) : null;
    if (b == null) {
      console.log(`[daily] first backfill: binary search boundary from ${DEPLOY_BLOCK} to ${head}`);
      b = await findBoundaryBlock(yestStartTs, DEPLOY_BLOCK, head);
      if (b == null) { console.error("[daily] findBoundaryBlock failed"); return null; }
      boundaries[todayDay - 1n] = b.toString();
      console.log(`[daily] boundary yesterday = ${b}`);
    }
    from = b;
  }

  let yestLast = from - 1n;    // 昨日段连续成功推进位
  let todayLast = from - 1n;   // 今日段连续成功推进位
  if (from <= head) {
    const fromTs = await blockTs(from);
    console.log(`[daily] scan window: from=${from} (ts=${fromTs}) head=${head}`);
    if (fromTs != null && fromTs >= todayStartTs) {
      // 窗口全部落在今日: 单段扫描
      console.log(`[daily] window all in today, scanning ${from}..${head}`);
      const r = await scanBoth(todayDay, from, head);
      todayLast = r.lastSuccess;
      yestLast = from - 1n;    // 昨日段视为已完成 (无内容)
    } else {
      // 跨日: 昨日段 [from, boundaryToday-1] + 今日段 [boundaryToday, head]
      boundaryToday = (boundaries[todayDay] != null && BigInt(boundaries[todayDay]) >= from) ? BigInt(boundaries[todayDay]) : null;
      if (boundaryToday == null) {
        boundaryToday = await findBoundaryBlock(todayStartTs, from, head);
        if (boundaryToday == null) { console.error("[daily] findBoundaryBlock today failed"); return null; }
        boundaries[todayDay] = boundaryToday.toString();
      }
      console.log(`[daily] split: yest ${from}..${boundaryToday-1n}, today ${boundaryToday}..${head}`);
      if (from <= boundaryToday - 1n) {
        const r = await scanBoth(todayDay - 1n, from, boundaryToday - 1n);
        yestLast = r.lastSuccess;
      } else {
        yestLast = boundaryToday - 1n;  // 无昨日段内容, 视为已完成
      }
      if (boundaryToday <= head) {
        const r = await scanBoth(todayDay, boundaryToday, head);
        todayLast = r.lastSuccess;
      } else {
        todayLast = boundaryToday - 1n;
      }
    }
  } else {
    console.log(`[daily] from=${from} > head=${head}, no new blocks to scan`);
  }

  // 汇报结果
  for (const [dk, dv] of Object.entries(days)) {
    console.log(`[daily] day=${dk} flow.tot=${dv.flow?.tot} perf.tot=${dv.perf?.tot} staked.tot=${dv.staked?.tot}`);
  }

  for (const k of Object.keys(days)) {
    if (BigInt(k) < todayDay - 2n || BigInt(k) > todayDay) delete days[k];
  }
  for (const k of Object.keys(boundaries)) {
    if (BigInt(k) < todayDay - 1n || BigInt(k) > todayDay) delete boundaries[k];
  }
  for (const k of Object.keys(volComplete)) {
    if (BigInt(k) < todayDay - 2n || BigInt(k) > todayDay) delete volComplete[k];
  }

  // v4: safeHead = 跨窗口连续成功推进位
  //   昨日段未完整成功 → 停在昨日段断点; 昨日段完整 → 接今日段推进位 (今日段局部失败不阻断)
  const safeHead = (boundaryToday != null && yestLast < boundaryToday - 1n) ? yestLast : todayLast;
  const next = { v: 3, head: safeHead.toString(), days, boundaries, userMaxStake, volComplete, syncedAt: Date.now() };
  saveDailyStore(next);
  console.log(`[daily] store saved: head=${safeHead} (head was ${head})`);
  return { days, todayDay };
}

// ── 构建日增结果 (双口径: perf 权威业绩 + flow 本金流水) ──
function buildDailyResult(days, todayDay, volComplete = null) {
  const today = days[todayDay] ?? structuredClone(EMPTY_DAY);
  const yest  = days[todayDay - 1n] ?? structuredClone(EMPTY_DAY);
  const prev  = days[todayDay - 2n] ?? structuredClone(EMPTY_DAY);

  // 全局业绩口径: staked 增量模拟 (每订单增量一次, 对齐合约 maxStake 增量)
  //   ⚠️ VolumeUpdated 是层级叠加事件 (_updateVolume 沿 referrer 链每层各 emit 一次),
  //      perf.tot 累加 = 每订单增量 × 上线深度, 重复计数 → 只能用于单用户 teamVolume 日增量
  const globalTodayPerf    = BigInt(today.staked?.tot ?? "0");
  const globalYesterdayPerf = BigInt(yest.staked?.tot ?? "0");
  const globalPrevDayPerf  = BigInt(prev.staked?.tot ?? "0");

  // perUserPerf: 该用户收到的 VolumeUpdated 增量 = 该用户 teamVolume 的日增量
  //   (不累加成员, 避免上级增量被下级重复包含)
  const perUserPerf = new Map();
  for (const [u, a] of Object.entries(yest.perf?.u ?? {})) perUserPerf.set(u, { today: 0n, yesterday: BigInt(a), prevDay: 0n });
  for (const [u, a] of Object.entries(today.perf?.u ?? {})) {
    const acc = perUserPerf.get(u) ?? { today: 0n, yesterday: 0n, prevDay: 0n };
    acc.today = BigInt(a);
    perUserPerf.set(u, acc);
  }

  // perUserStaked: 每个用户自己的质押业绩增量 (staked 增量模拟, 每订单计一次)
  //   VolumeUpdated 扫描缺口时的团队业绩兜底口径: 成员 staked 增量之和 = 该用户 teamVolume 日增量
  const perUserStaked = new Map();
  for (const [u, a] of Object.entries(yest.staked?.u ?? {})) perUserStaked.set(u, { today: 0n, yesterday: BigInt(a), prevDay: 0n });
  for (const [u, a] of Object.entries(today.staked?.u ?? {})) {
    const acc = perUserStaked.get(u) ?? { today: 0n, yesterday: 0n, prevDay: 0n };
    acc.today = BigInt(a);
    perUserStaked.set(u, acc);
  }

  return {
    perUserPerf,        // 单用户 teamVolume 日增量 (VolumeUpdated 收到量, 不可跨成员累加)
    perUserStaked,      // 单用户质押业绩增量 (VolumeUpdated 缺口时的团队业绩兜底)
    volComplete: {      // 该日 volume 扫描完整性: true=权威口径可信 (免疫模拟误差), false=需 staked 兜底
      today: volComplete ? !!volComplete[todayDay] : false,
      yesterday: volComplete ? !!volComplete[todayDay - 1n] : false,
    },
    globalTodayPerf, globalYesterdayPerf, globalPrevDayPerf,
    globalTodayFlow:    BigInt(today.flow.tot ?? "0"),
    globalYesterdayFlow:BigInt(yest.flow.tot ?? "0"),
    globalPrevDayFlow:  BigInt(prev.flow.tot ?? "0"),
    todayDay,
  };
}

// 后台同步完成后的视图刷新 (全局日增 + 正在展示的用户团队日增)
function refreshDailyViews() {
  loadDailyGlobal();
  if (dailyRerenderTarget) {
    loadDailyForUser(dailyRerenderTarget).then((d) => {
      if (d && d.today != null) {
        // 团队新增业绩显示 2 位小数, 0 显示 --
        const uShowOrDash = (v) => v === 0n ? "--" : fmtUnit(v.toString(), 2);
        $("#daily-user-today").textContent = uShowOrDash(d.today);
        $("#daily-user-yesterday").textContent = uShowOrDash(d.yesterday);
      }
    });
  }
}

let dailySyncing = false;          // 后台同步进行中标记, 防并发重复同步
let dailyRerenderTarget = null;    // 由 queryUser 记录当前展示用户, 供后台同步后刷新

async function fetchDailyVolumeEvents() {
  const now = BigInt(Math.floor(Date.now() / 1000));
  const todayDay = (now + BEIJING_OFFSET) / DAY_SECONDS;
  // 内存缓存: 未超 TTL 且未跨北京日切 (跨 08:00 后 todayDay 变化, 必须重同步)
  if (dailyCache && dailyCache.todayDay === todayDay && Date.now() - dailyCacheAt < DAILY_CACHE_TTL) return dailyCache;

  const store = loadDailyStore();
  if (store) {
    // 秒回: 先用持久化账本出数 (昨日立即可信), 后台同步完成后刷新视图
    dailyCache = buildDailyResult(store.days, todayDay, store.volComplete);
    dailyCacheAt = Date.now();
    if (!dailySyncing) {
      dailySyncing = true;
      syncDailyStore().then((s) => {
        if (s) {
          dailyCache = buildDailyResult(s.days, s.todayDay, s.volComplete);
          dailyCacheAt = Date.now();
          refreshDailyViews();
        }
      }).finally(() => { dailySyncing = false; });
    }
    return dailyCache;
  }

  // 首次访问无账本: 等待同步出数
  const sync = await syncDailyStore();
  if (!sync) return dailyCache ?? null;
  dailyCache = buildDailyResult(sync.days, sync.todayDay, sync.volComplete);
  dailyCacheAt = Date.now();
  return dailyCache;
}

async function loadDailyGlobal() {
  const data = await fetchDailyVolumeEvents();
  if (!data) {
    $("#daily-today").textContent = "--";
    $("#daily-yesterday").textContent = "--";
    $("#daily-today-flow").textContent = "--";
    $("#daily-yesterday-flow").textContent = "--";
    return;
  }
  // 业绩口径 (VolumeUpdated 优先, 对齐合约 teamVolume) + 流水口径 — 团队业绩统计, 显示 2 位小数
  // 全 0 时显示 --, 避免"无数据"与"真的是0"混淆 (当前项目只要扫到事件就非0)
  const showOrDash = (v) => v === 0n ? "--" : fmtUnit(v.toString(), 2);
  $("#daily-today").textContent = showOrDash(data.globalTodayPerf);
  $("#daily-yesterday").textContent = showOrDash(data.globalYesterdayPerf);
  $("#daily-today-flow").textContent = showOrDash(data.globalTodayFlow);
  $("#daily-yesterday-flow").textContent = showOrDash(data.globalYesterdayFlow);
}

// 多通道竞速读取 Viewer view 函数 (getDirectReferrals 等, 复用日增通道)
async function readDailyView(fnName, args) {
  const r = await raceFirst(dailyClients.map((c) =>
    c.readContract({ address: VIEWER, abi: viewerAbi, functionName: fnName, args })
      .catch((e) => { throw String(e?.message ?? e); })
  ));
  return r.ok ? r.value : null;
}

// 个人团队 = 向下 BFS 100 层收集全部下级 + 每层人数 (口径对齐合约 teamVolume, 不含本人)
// 新合约无 getTeamDownline, 团队层级统计由 BFS 递归 getDirectReferrals 完成
async function getTeamLevels(root) {
  const addr = root.toLowerCase();
  const hit = teamGraphCache.get(addr);
  if (hit && Date.now() - hit.at < TEAM_CACHE_TTL) return hit;

  const members = [];
  const levels = [];
  const seen = new Set([addr]);
  let frontier = [addr];
  for (let level = 0; frontier.length && level < TEAM_DEPTH && seen.size < TEAM_MAX_NODES; level++) {
    const refsBatch = await Promise.all(frontier.map(async (a) => {
      const r = await readDailyView("getDirectReferrals", [a]);
      return (r?.[0] ?? []);
    }));
    const next = [];
    for (const refs of refsBatch) {
      for (const ref of refs) {
        const k = ref.toLowerCase();
        if (seen.has(k)) continue;   // 去重 (含防止绕回根)
        seen.add(k);
        members.push(k);
        next.push(k);
      }
    }
    levels.push(next.length);
    frontier = next;
  }
  const result = { members, levels, at: Date.now() };
  teamGraphCache.set(addr, result);
  return result;
}

// 仅取扁平成员列表 (团队业绩聚合用, 复用 BFS 缓存)
async function getTeamMembers(root) {
  return (await getTeamLevels(root)).members;
}

// 查询单个用户: 个人团队今日/昨日新增业绩 (100 层下级聚合)
//   双口径决策树 (权威优先, 免疫全部模拟误差):
//     A. 当日 volume 扫描完整 → 直接用该用户收到的 VolumeUpdated (链上真实 teamVolume 增量):
//          免疫 ①快照缺失虚高 ②willZero 出局加仓虚高 ③>256节点截断偏小 ④admin 手动增量遗漏
//     B. 当日 volume 缺口 (RPC 限流, head 推进后不再补扫) → 退回成员 staked 增量之和
//          (每订单增量一次, 快照正常时与权威一致), 并与权威可取部分取大
//          (符合"展示 ≥ 链上真实"原则: 双重缺口时保守偏大而非偏小)
async function loadDailyForUser(user) {
  const data = await fetchDailyVolumeEvents();
  const addr = user.toLowerCase();
  if (data) {
    const rootPerf = data.perUserPerf.get(addr);
    const vc = data.volComplete ?? { today: false, yesterday: false };
    const members = await getTeamMembers(addr);
    let teamToday = 0n, teamYesterday = 0n;
    for (const m of members) {
      const st = data.perUserStaked.get(m);
      if (st) { teamToday += st.today; teamYesterday += st.yesterday; }
    }
    const pick = (auth, sumV, complete) => {
      const a = auth ?? 0n;          // 该用户当日无 VolumeUpdated → 权威=0
      if (complete) return a;        // 权威完整 → 直接用 (0 也是权威结论)
      return a > sumV ? a : sumV;    // 权威缺口 → 与 staked 兜底取大
    };
    return {
      today: pick(rootPerf?.today, teamToday, vc.today),
      yesterday: pick(rootPerf?.yesterday, teamYesterday, vc.yesterday),
    };
  }
  // [C] 兜底: 账本不可用时退回该用户 indexed 直查近两日 (降级口径, 非团队聚合)
  //        兜底只用 Staked (因为 VolumeUpdated 无法按用户 indexed 过滤, 需要全扫成本太高)
  const now = BigInt(Math.floor(Date.now() / 1000));
  const todayDay = (now + BEIJING_OFFSET) / DAY_SECONDS;
  const head = await getHead();
  if (head == null) return { today: null, yesterday: null };
  const boundaryYest = await findBoundaryBlock((todayDay - 1n) * DAY_SECONDS - BEIJING_OFFSET, DEPLOY_BLOCK, head);
  if (boundaryYest == null) return { today: null, yesterday: null };
  const boundaryToday = await findBoundaryBlock(todayDay * DAY_SECONDS - BEIJING_OFFSET, boundaryYest, head);
  if (boundaryToday == null) return { today: null, yesterday: null };
  const userTopic = "0x" + "00".repeat(12) + addr.slice(2);
  const topics = [STAKED_TOPIC, userTopic];
  const days = {};
  const uMaxStake = {};
  if (boundaryYest <= boundaryToday - 1n) await scanRange(days, todayDay - 1n, boundaryYest, boundaryToday - 1n, topics, uMaxStake);
  if (boundaryToday <= head) await scanRange(days, todayDay, boundaryToday, head, topics, uMaxStake);
  // pickPerf: VolumeUpdated 兜底不可用, 直接用 Staked 增量模拟
  const pickPerfFallback = (d) => d?.staked ?? { tot: "0", u: {} };
  return {
    today: BigInt(pickPerfFallback(days[todayDay]).tot ?? "0"),
    yesterday: BigInt(pickPerfFallback(days[todayDay - 1n]).tot ?? "0"),
  };
}

// ── 会员查询权限控制 ───────────────────────────────────────────────────────
// 需求: ① 必须是注册会员 (Viewer.getUserExists=true) 才有查询资格;
//       ② 仅可查询「本人」或「本人伞下成员」(直推递归100层内) 的业绩。
// 伞下成员图: 登录时用 getTeamMembers(本人) BFS 建立, MY_TEAM_TTL 内缓存复用;
//   查询未命中且缓存过期时强制刷新, 保证新加入的下级立即可查。
let myAddress = null;          // 当前登录会员 (checksum 地址)
let myTeamCache = null;        // { members:Set<lowercase>, at:ms }
let myRank = 0;                // 当前登录会员等级 (V1-V8, 0=未达标); 等级达标地址数权限展示用
const MY_TEAM_TTL = 120_000;

// ── 等级达标地址数 (权限展示) ───────────────────────────────────────────────
// 规则: ① 达标地址数不再公开(首屏不展示); ② 仅登录会员「已达等级 V1..myRank」可见;
//       ③ 未达标等级显示"未达标不可查"; ④ 未登录一律"🔒 登录后可见"。
// 说明: 达标数来自 Viewer.getNetworkMemberCount(rank) (链上公开读函数),
//       纯前端只能做显示层权限控制, 无法阻止技术用户直接调用 RPC 查询该值。
async function fetchMyRank(me) {
  const si = await safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getUserStakeInfo", args: [me] }), null);
  return si ? Number(si[9]) : 0;   // rank = getUserStakeInfo 第 10 项
}
async function renderTierMembers() {
  const th = $("#gs-thresholds");
  if (!th) return;
  const chips = th.querySelectorAll(".th-chip");
  for (let i = 1; i <= 8; i++) {
    const chip = chips[i - 1];
    const memEl = chip && chip.querySelector(".th-mem");
    if (!memEl) continue;
    if (!myAddress) { memEl.textContent = " · 🔒 达标数登录后可见"; continue; }
    if (i <= myRank) {
      const n = await safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getNetworkMemberCount", args: [i] }), null);
      memEl.textContent = n != null ? ` · 达标 ${n} 人` : " · 达标 --";
    } else {
      memEl.textContent = " · 未达标不可查";
    }
  }
}

// 登录: 校验地址格式 → 校验会员资格 → 建立伞下成员缓存
let loginSeq = 0;
async function loginMe() {
  const input = $("#addr-me").value.trim();
  const status = $("#me-status");
  const seq = ++loginSeq;

  if (!isAddress(input)) {
    status.textContent = "⚠️ 地址格式无效，请输入 0x 开头的合法 BSC 地址";
    status.className = "query-status error";
    return;
  }
  const me = getAddress(input);
  status.textContent = "🔍 会员校验中…";
  status.className = "query-status loading";

  const exists = await safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getUserExists", args: [me] }), null);
  if (seq !== loginSeq) return;

  if (exists !== true) {
    status.textContent = "⛔ 非注册会员，无查询资格（请先完成押单注册成为会员）";
    status.className = "query-status error";
    return;
  }

  // 建立伞下成员图 (BFS 100 层)
  myAddress = me;
  myRank = await fetchMyRank(me);
  myTeamCache = null;
  const members = await getTeamMembers(me);
  if (seq !== loginSeq) return;
  myTeamCache = { members: new Set(members.map((m) => m.toLowerCase())), at: Date.now() };
  await renderTierMembers();   // 刷新等级达标地址数 (仅本人已达等级可见)

  status.textContent = `✅ 明文登录成功 · ${me}（未验证所有权）`;
  status.className = "query-status ok";
  const meAddr = $("#me-addr");
  meAddr.style.display = "";
  meAddr.textContent = `身份: ${me}（明文模式·未验证地址所有权）· 伞下共 ${members.length} 人（可查询本人及伞下）`;
}

// 钱包签名登录 (EIP-1193): 连接钱包 → 会员校验 → personal_sign 签名 → 本地 ecrecover 验证所有权 → 建伞下
// 相比明文登录, 通过「钱包弹窗授权连接 + 私钥签名」证明地址所有权, 杜绝身份冒用。
async function walletLogin() {
  const status = $("#me-status");
  const seq = ++loginSeq;
  const eth = window.ethereum;
  if (!eth || typeof eth.request !== "function") {
    status.textContent = "⚠️ 未检测到浏览器钱包插件（MetaMask 等）。可使用下方明文地址登录（不验证所有权）";
    status.className = "query-status error";
    return;
  }
  status.textContent = "🔗 请在钱包中确认连接…";
  status.className = "query-status loading";
  try {
    const accounts = await eth.request({ method: "eth_requestAccounts" });
    if (seq !== loginSeq) return;
    const raw = accounts?.[0];
    if (!raw || !isAddress(raw)) throw new Error("未获取到钱包账户");
    const me = getAddress(raw);

    // 会员资格校验 (链上只读)
    status.textContent = "🔍 会员校验中…";
    const exists = await safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getUserExists", args: [me] }), null);
    if (seq !== loginSeq) return;
    if (exists !== true) {
      status.textContent = "⛔ 该钱包非注册会员，无查询资格（请先完成押单注册成为会员）";
      status.className = "query-status error";
      return;
    }

    // 签名在场证明: 对含地址+随机码+时间戳的消息 personal_sign, 本地恢复地址比对
    const nonce = Math.random().toString(36).slice(2, 10);
    const ts = Math.floor(Date.now() / 1000);
    const message = `WAR Staking Explorer 登录验证\n地址: ${me}\n随机码: ${nonce}\n时间: ${ts}`;
    status.textContent = "✍️ 请在钱包中签名确认所有权…";
    const sig = await eth.request({ method: "personal_sign", params: [message, me] });
    if (seq !== loginSeq) return;
    const ok = await verifyMessage({ address: me, message, signature: sig });
    if (!ok) throw new Error("签名验证失败（签名地址与连接地址不一致）");

    // 建立伞下成员图
    myAddress = me;
    myRank = await fetchMyRank(me);
    myTeamCache = null;
    const members = await getTeamMembers(me);
    if (seq !== loginSeq) return;
    myTeamCache = { members: new Set(members.map((m) => m.toLowerCase())), at: Date.now() };
    await renderTierMembers();   // 刷新等级达标地址数 (仅本人已达等级可见)

    status.textContent = `✅ 钱包签名登录成功 · ${me}`;
    status.className = "query-status ok";
    const meAddr = $("#me-addr");
    meAddr.style.display = "";
    meAddr.textContent = `身份: ${me}（钱包签名已验证所有权）· 伞下共 ${members.length} 人（可查询本人及伞下）`;
  } catch (e) {
    if (seq !== loginSeq) return;
    const code = e?.code;
    status.textContent = code === 4001
      ? "❌ 已在钱包中取消连接/签名"
      : `❌ 钱包登录失败: ${String(e?.message ?? e).slice(0, 90)}`;
    status.className = "query-status error";
  }
}

// 权限校验: 目标是否可查 (本人 or 伞下成员)
async function checkPermission(user) {
  if (!myAddress) return { ok: false, reason: "🔐 请先登录会员钱包（登录后方可查询）" };
  const me = myAddress.toLowerCase();
  const target = user.toLowerCase();
  if (target === me) return { ok: true };

  // 伞下缓存: 命中且未过期直接用; 否则强制刷新 (保证新下级可查)
  let members = (myTeamCache && Date.now() - myTeamCache.at < MY_TEAM_TTL) ? myTeamCache.members : null;
  if (!members || !members.has(target)) {
    const ms = await getTeamMembers(myAddress);
    myTeamCache = { members: new Set(ms.map((m) => m.toLowerCase())), at: Date.now() };
    members = myTeamCache.members;
  }
  if (members.has(target)) return { ok: true };
  return { ok: false, reason: `⛔ 无权查询 ${user.slice(0,10)}…（仅可查询本人及伞下成员业绩）` };
}

// ── 用户查询 ───────────────────────────────────────────────────────────────
let querySeq = 0;
async function queryUser() {
  const input = $("#addr-user").value.trim();
  const status = $("#query-status");
  const seq = ++querySeq;

  if (!isAddress(input)) {
    status.textContent = "⚠️ 地址格式无效，请输入 0x 开头的合法 BSC 地址";
    status.className = "query-status error";
    return;
  }
  const user = getAddress(input);

  // 权限校验: 会员 + 本人/伞下
  const perm = await checkPermission(user);
  if (seq !== querySeq) return;
  if (!perm.ok) {
    status.textContent = perm.reason;
    status.className = "query-status error";
    return;
  }

  status.textContent = "🔍 查询中…";
  status.className = "query-status loading";

  // 新架构: Viewer 批量聚合 (getUserStakeInfo + getUserRewardInfo 2次RPC替代旧10+次散调用)
  const [stakeInfo, rewardInfo, refs, refCount, exists, pendingBonus] = await Promise.all([
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getUserStakeInfo", args: [user] })),
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getUserRewardInfo", args: [user] })),
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getDirectReferrals", args: [user] })),
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getReferralCount", args: [user] })),
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getUserExists", args: [user] })),
    safe(() => client.readContract({ address: VIEWER, abi: viewerAbi, functionName: "getTotalPendingNetworkBonus", args: [user] })),
  ]);

  if (seq !== querySeq) return;

  if (!stakeInfo || !rewardInfo) {
    status.textContent = "❌ 查询失败 — 全部 RPC 通道不可达";
    status.className = "query-status error";
    return;
  }

  renderInvest(user, stakeInfo, rewardInfo, exists);
  renderPerformance(user, stakeInfo, rewardInfo, refCount, exists, pendingBonus);
  renderDirectRefs(user, refs);
  const team = await getTeamLevels(user);   // BFS 替代旧 getTeamDownline
  renderTeam(user, team);

  // 用户今日/昨日团队新增业绩 (teamVolume 口径) — 团队业绩统计, 显示 2 位小数
  dailyRerenderTarget = user;
  const daily = await loadDailyForUser(user);
  if (daily && daily.today != null) {
    const uShowOrDash = (v) => v === 0n ? "--" : fmtUnit(v.toString(), 2);
    $("#daily-user-today").textContent = uShowOrDash(daily.today);
    $("#daily-user-yesterday").textContent = uShowOrDash(daily.yesterday);
  }

  status.textContent = `✅ 查询完成 · ${user}`;
  status.className = "query-status ok";
}

// ── 投资信息 (Viewer.getUserStakeInfo + getUserRewardInfo) ─────────────────
// getUserStakeInfo 返回: [maxStake, pressPrincipal, pressStartTime, grossEarnings,
//   netEarnings, taxPaid, pendingRewards, referrer, level, rank, pressZeroed, exitProgressPercent]
// getUserRewardInfo 返回: [teamVolume, minVolume, nextStakeRequired, timeRemaining,
//   totalReferralReward, totalTeamReward, totalNetworkClaimed, pendingNetworkBonus, manualRankFloor]
function renderInvest(user, stakeInfo, rewardInfo, exists) {
  $("#panel-invest").style.display = "";
  $("#inv-user").textContent = user;
  const [
    maxStake, pressPrincipal, pressStartTime, grossEarnings, netEarnings,
    taxPaid, pendingRewards, , , , pressZeroed, exitProgressPercent,
  ] = stakeInfo;
  const [, , nextStakeRequired, timeRemaining] = rewardInfo;

  const show = (id, v) => { $(id).textContent = v; };
  // 本金类(应 0.1 BNB 对齐): pressPrincipal / nextStakeRequired / maxStake
  show("#inv-principal", fmtUnit(pressPrincipal));
  // 利息分成类(保留原精度): pendingRewards / grossEarnings / netEarnings / taxPaid
  show("#inv-interest", fmtE18(pendingRewards));
  show("#inv-next", fmtUnit(nextStakeRequired));

  const ts = Number(pressStartTime) * 1000;
  const d = new Date(ts);
  show("#inv-start", ts > 0 ? d.toLocaleString() : "⚠️ 异常 (startTime=0)");
  show("#inv-remaining", timeRemaining > 0n ? `${Number(timeRemaining)}s (~${(Number(timeRemaining)/86400).toFixed(2)}天)` : "已到期 ✅");
  show("#inv-zeroed", pressZeroed ? "🔴 已出局 (3x归零)" : "🟢 活跃押单");
  show("#inv-maxstake", fmtUnit(maxStake));
  show("#inv-gross", fmtE18(grossEarnings));
  show("#inv-net", fmtE18(netEarnings));
  show("#inv-tax", fmtE18(taxPaid));
  show("#inv-pending", fmtE18(pendingRewards));
  show("#inv-exists", exists == null ? "--" : exists ? "✅ 已注册" : "❌ 未注册");

  const pct = Number(exitProgressPercent);
  const bar = $("#inv-progress");
  const label = $("#inv-progress-label");
  bar.style.width = `${Math.min(100, pct)}%`;
  // 目标 = maxStake × 3, 本金类衍生 → 用 fmtUnit 对齐展示
  label.textContent = `${pct.toFixed(2)}% (目标 ${maxStake ? fmtUnit(maxStake * EXIT_MULTIPLIER) : "0 BNB"})`;
}

// ── 业绩概览 (Viewer.getUserStakeInfo + getUserRewardInfo + 分红待领) ──────
// getUserStakeInfo: [maxStake, pressPrincipal, pressStartTime, grossEarnings,
//   netEarnings, taxPaid, pendingRewards, referrer, level, rank, pressZeroed, exitProgressPercent]
// getUserRewardInfo: [teamVolume, minVolume, nextStakeRequired, timeRemaining,
//   totalReferralReward, totalTeamReward, totalNetworkClaimed, pendingNetworkBonus, manualRankFloor]
function renderPerformance(user, stakeInfo, rewardInfo, refCount, exists, pendingBonus) {
  $("#panel-perf").style.display = "";
  $("#perf-user").textContent = user;
  const [
    , , , , , , , referrer, level, rank, , ,
  ] = stakeInfo;
  const [teamVolume, minVolume, , , totalReferralReward, totalTeamReward, totalNetworkClaimed, , manualRankFloor] = rewardInfo;

  const show = (id, v) => { $(id).textContent = v; };
  show("#perf-rank", rankName(rank));
  show("#perf-level", `L${level}`);
  show("#perf-referrer", referrer !== "0x0000000000000000000000000000000000000000"
    ? `${referrer} (${fmtAddr(referrer)})` : "无 (全网第一人)");
  // 业绩类(团队业绩统计, 显示 2 位小数): teamVolume / minVolume — 链上 _updateVolume 累加字段
  show("#perf-teamvol", fmtUnit(teamVolume, 2));
  show("#perf-minvol", fmtUnit(minVolume, 2));
  // 利息分成类(保留原精度): totalReferralReward / totalTeamReward / totalNetworkClaimed
  show("#perf-refcount", String(refCount ?? "—"));
  show("#perf-totalref", fmtE18(totalReferralReward));
  show("#perf-totalteam", fmtE18(totalTeamReward));
  show("#perf-totalnet", fmtE18(totalNetworkClaimed));
  // 分红待领 (V4-V8 已累积未领取, cap冻结处理见 Viewer._pendingNetworkBonus)
  show("#perf-pending-net", pendingBonus != null ? fmtE18(pendingBonus) : "--");

  const badges = $("#perf-badges");
  badges.innerHTML = "";
  const badge = document.createElement("span");
  badge.className = "rank-badge";
  badge.textContent = `等级 V${rank}`;
  if (rank >= 5) badge.classList.add("rank-high");
  else if (rank >= 1) badge.classList.add("rank-mid");
  else badge.classList.add("rank-low");
  badges.appendChild(badge);

  const existBadge = document.createElement("span");
  existBadge.className = "rank-badge " + (exists ? "rank-mid" : "rank-low");
  existBadge.textContent = exists ? "已注册" : "未注册";
  badges.appendChild(existBadge);

  if (manualRankFloor > 0) {
    const manualBadge = document.createElement("span");
    manualBadge.className = "rank-badge rank-mid";
    manualBadge.textContent = `手动等级下限 V${manualRankFloor}`;
    badges.appendChild(manualBadge);
  }
}

// ── 直推详情 (getDirectReferrals) ──────────────────────────────────────────
function renderDirectRefs(user, refs) {
  $("#panel-refs").style.display = "";
  if (!refs) {
    $("#refs-count").textContent = "查询失败";
    $("#refs-list").innerHTML = "";
    $("#refs-empty").style.display = "";
    return;
  }
  const list = refs[0] ?? [];
  const count = refs[1] ?? list.length;
  $("#refs-count").textContent = `${count} 人`;

  const host = $("#refs-list");
  host.innerHTML = "";
  $("#refs-empty").style.display = list.length === 0 ? "" : "none";

  list.forEach((ref, i) => {
    const row = document.createElement("div");
    row.className = "ref-row";

    const idx = document.createElement("span");
    idx.className = "ref-idx";
    idx.textContent = `#${i+1}`;

    const addr = document.createElement("span");
    addr.className = "ref-addr";
    addr.textContent = ref;

    const link = document.createElement("a");
    link.className = "ref-link";
    link.href = `https://bscscan.com/address/${ref}`;
    link.target = "_blank";
    link.rel = "noopener";
    link.textContent = "BscScan ↗";

    row.appendChild(idx);
    row.appendChild(addr);
    row.appendChild(link);
    host.appendChild(row);
  });
}

// ── 团队详情 (BFS 层级统计, 替代旧 getTeamDownline) ─────────────────────────
// team = { members: string[], levels: number[], at } 由 getTeamLevels 返回
function renderTeam(user, team) {
  $("#panel-team").style.display = "";
  if (!team) {
    $("#team-total").textContent = "查询失败";
    $("#team-levels").innerHTML = "";
    return;
  }
  const total = team.members.length;
  const levels = team.levels ?? [];
  $("#team-total").textContent = `共 ${total} 人 (BFS 递归最深100层, 不含本人)`;

  const host = $("#team-levels");
  host.innerHTML = "";
  const colors = ["#27d18f","#5b8cff","#b06bff","#ff8a3b","#ff5a5a","#f0b90b","#5be0c8","#e8d86a","#ff7ac0"];
  let maxCnt = Math.max(1, ...levels.map(Number));
  levels.forEach((cnt, i) => {
    if (Number(cnt) === 0) return;
    const row = document.createElement("div");
    row.className = "team-row";
    const label = document.createElement("span");
    label.className = "team-label";
    label.textContent = `L${i+1}`;
    const barWrap = document.createElement("div");
    barWrap.className = "team-bar-wrap";
    const bar = document.createElement("div");
    bar.className = "team-bar";
    bar.style.width = `${(Number(cnt) / maxCnt * 100).toFixed(1)}%`;
    bar.style.background = colors[i % colors.length];
    barWrap.appendChild(bar);
    const cntSpan = document.createElement("span");
    cntSpan.className = "team-cnt";
    cntSpan.textContent = `${cnt} 人`;
    row.appendChild(label);
    row.appendChild(barWrap);
    row.appendChild(cntSpan);
    host.appendChild(row);
  });
  if (host.children.length === 0) {
    host.innerHTML = `<div class="empty">该地址暂无团队成员</div>`;
  }
}

// ── Boot ───────────────────────────────────────────────────────────────────
async function boot() {
  await Promise.all([pingRpc(), loadBlock(), loadGlobalStats(), probeRpcChannels()]);
}

async function pingRpc() {
  const t0 = performance.now();
  await safe(() => client.getChainId());
  $("#rpc-ping").textContent = `RPC: ${Math.round(performance.now() - t0)}ms (fallback 多通道)`;
}

async function loadBlock() {
  const n = await safe(() => client.getBlockNumber());
  if (n != null) $("#blk-now").textContent = `Block: ${n.toString()}`;
}

// ── 交互 ───────────────────────────────────────────────────────────────────
$("#refresh").addEventListener("click", () => { loadGlobalStats(); pingRpc(); loadBlock(); probeRpcChannels(); });
$("#btn-login").addEventListener("click", loginMe);
$("#addr-me").addEventListener("keydown", (e) => { if (e.key === "Enter") loginMe(); });
$("#btn-wallet").addEventListener("click", walletLogin);
$("#btn-query").addEventListener("click", queryUser);
$("#addr-user").addEventListener("keydown", (e) => { if (e.key === "Enter") queryUser(); });
$$("[data-copy-for]").forEach(btn => {
  btn.addEventListener("click", () => {
    const target = document.getElementById(btn.getAttribute("data-copy-for"));
    if (!target) return;
    navigator.clipboard.writeText(target.value).then(() => {
      btn.textContent = "copied";
      setTimeout(() => btn.textContent = "copy", 1200);
    });
  });
});
let blkTimer = setInterval(loadBlock, 12000);
window.addEventListener("beforeunload", () => clearInterval(blkTimer));

boot();
