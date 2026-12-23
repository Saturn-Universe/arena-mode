<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ctf-mode-bit-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/ctf-mode-bit-light.png">
    <img src="assets/ctf-mode-bit-light.png" width="128" height="128" alt="">
  </picture>
</p>

# Saturn Arena Mode 0.1.0

面向安全竞赛、靶场评估与综合攻防的通用编排 Mode。协调器负责拆解题目、调度隔离容器 Worker 并维护看板与证据账本，平台接入则通过可插拔适配器完成，打完一场删掉比赛目录即可。

> **指令**　扫描当前目录，把所有题目并行派下去；有动态容器的先做离线分析，验到 Flag 后先让我确认再提交。
>
> **状态**　`arena_scan_workspace` 已登记 6 道题并打开实时看板；每个 Worker 在独立 Docker 容器内执行，已验证事实实时写入分题账本。
>
> **看板**　输入 `/arena-status` 查看当前进度、已验证发现与目标达成情况。

下面用本地目录走一遍基础流程。需要接入一次性比赛平台？直接跳到[接入新比赛平台](#接入新比赛平台赛完即删)。

## 从一个比赛目录开始

### 1. 安装

在系统终端运行一次。需要 [Saturn](https://github.com/Saturn-Universe/Saturn)（`>= 0.1.5-dev.5`）、Docker 以及一个已连接的模型。

```bash
saturn mode install https://github.com/Saturn-Universe/arena-mode
```

并构建默认离线分析沙箱镜像（如需工控 / PCAP 取证工具，再叠加 `docker/ics`）：

```bash
docker build -t polaris/saturn-sandbox-re:latest docker/reverse
```

### 2. 准备目录

新建一个比赛工作区，把本地题目或附件按题分目录放好（支持嵌套分类目录，如 `Pwn/baby/`、`Web/login/`）。

```text
my-event/
├── Pwn/
│   └── baby/
│       └── chall
└── Web/
    └── login/
        └── README.md
```

### 3. 启动并开始调度

在 `my-event/` 目录打开终端，启动 `arena@1`。

```bash
saturn --mode arena@1
```

进入 Saturn 后，发送这条消息：

> 扫描当前工作区并初始化看板，把看板地址告诉我。按题并行派 Worker 在独立容器内解题；拿到候选答案后先向我确认再提交。

等 Saturn 给出本地看板地址。你可以在浏览器里实时看到每题状态与攻击图谱，也可以随时在终端输入 `/arena-status` 查看摘要。

### 4. 连接标准平台（可选）

如果比赛使用 **CTFd**、**GZCTF** 或 **CTF Plus**，把平台地址和登录凭据交给主会话即可：

> 连接 GZCTF 平台 `https://ctf.example/`（`gameId=1`），同步题目列表并下载附件，先不要自动提交答案。

`arena_platform_connect` 会返回当前平台的能力声明（`capabilities`），后续只调用该平台实际支持的接口。

## 日常使用

| 我想做什么 | 在 Saturn 里输入 | 接着告诉它 |
| --- | --- | --- |
| 跑本地 CTF / 二进制 / 逆向题 | `/mode arena@1` | 扫描当前目录并开看板，按题派 Worker 解题。 |
| 跑授权靶场 / 多层内网评估 | `/mode arena@1` | 按我给出的 `scope` 初始化账本和目标，分波次推进。 |
| 查看当前进度与已验证发现 | `/arena-status` | 零模型开销直接读取本地看板、控制权与目标状态。 |
| 浏览或整理历史会话 | `/arena-archive` | 选择历史会话 ID 后再让主会话导出脱敏 Writeup。 |
| 沉淀可复用技巧到知识库 | `/mode arena@1` | 对已解出题目调用 `arena_export_writeup` 导出脱敏素材。 |

平时记住 **`arena@1`** 这一个入口就够了。`main` 只负责分流、派单、账本审核与提交，所有执行工具、靶机操作与 `gdb_*` 调试都隔离在 Worker 容器里。

## 接入新比赛平台（赛完即删）

Arena Mode 不在主仓库堆放一次性赛事适配器。遇到非标准平台时，只需把配置文件或单文件适配器放在**当前比赛工作区**里：

| 层级 | 文件位置 | 适用场景 | 生命周期 |
| --- | --- | --- | --- |
| **内置标准平台** | 插件自带 `ctfd` / `gzctf` / `ctfplus` | 常见开源或标准赛事平台 | 长期保留 |
| **声明式 JSON** | `.saturn/platform.json` | 多数带 Cookie / Token 的 REST 平台 | 随比赛目录删除 |
| **单文件 `.mjs`** | `.saturn/adapters/<race>.mjs` | 需要加密登录、签名或自定义解析的平台 | 随比赛目录删除 |

### 10 分钟接入三步走

1. 复制模板到比赛目录（不要修改 `arena-mode` 主仓库）：
   - 简单 REST 平台：复制 `templates/platform-generic.example.json` 为 `.saturn/platform.json`
   - 复杂平台：复制 `templates/adapter-template.mjs` 为 `.saturn/adapters/<race>.mjs`
   - 也可以在 Saturn 里直接让 Agent 按内置 `platform-adapt` Skill 根据只读接口样例生成。
2. 用内置离线脚本校验契约（检查 `capabilities`、`connect`、`list`、四态提交分类与凭据脱敏）：
   ```bash
   node scripts/test-adapter.mjs .saturn/platform.json --generic
   ```
3. 在 Saturn 里用 `platform: "generic"`（传 `configPath`）或 `platform: "custom"`（传 `adapterPath`）连接。

> [!NOTE]
> 自定义 `.mjs` 适配器只允许 `main` 角色加载，路径必须位于 `<workspace>/.saturn/adapters/` 或 `~/.saturn/adapters/` 内，重连时会校验文件 SHA-256，防止赛中被悄悄篡改。

<details>
<summary>遇到问题？常见问题排查</summary>

- **找不到 `/arena-status` 或 `/arena-archive`**：请在支持插件命令的 Saturn（`>= 0.1.5-dev.5`）本地全屏终端空闲主会话中使用。
- **异步容器团队提示 `SANDBOX_CONFIG_INVALID`（缺 `workSubpath`）**：所有 Worker 必须绑定已注册的非空 `workSubpath`；先运行 `arena_scan_workspace`、`arena_platform_sync` 或 `arena_board_register`。
- **多人并发触发靶标限速 / 封出口 IP**：共享 NAT 出口下请限制并发并避免多个 Worker 同时全端口高速扫描。
- **人工提供的 Flag 如何区分**：调用 `arena_platform_submit` 时传入 `source: "human"`，看板会单独记录 `flagSource`，避免误归功给 Worker。

</details>

<details>
<summary>从源码安装、工控镜像与进阶参考</summary>

在仓库根目录运行：

```bash
saturn mode check .
saturn mode install . --force
node --test test/*.test.mjs
```

如需工控 / PCAP 取证工具层，在基础镜像上构建叠加镜像并在 `mode.toml` 中切换 `image`：

```bash
docker build -t polaris/saturn-sandbox-ics:latest docker/ics
```

[进阶参考](REFERENCE.md) 包含工具清单、适配器 Contract v1 说明、沙箱配置项、内置工具链（GDB-MCP / `kenv.py`）、本地扩展 Skill 安装与 Knowledge Wiki 联动说明。

</details>
