# Arena Mode 0.1.0 进阶参考

本文档收录 `arena@1` 的工具清单、配置参数、沙箱镜像层次、平台适配器契约与测试方法。日常上手请看 [README.md](README.md)。

## 目录结构

```text
arena-mode/
├── mode.toml                   # Mode Bundle v1 清单 ([bundle] + [modes."arena@1"])
├── prompts/                    # 全局纪律 / Coordinator / Worker 提示词
├── plugin/
│   ├── index.mjs               # 编排、账本、攻击图谱、平台工具、TUI 命令、GDB 工具
│   └── src/
│       ├── board.mjs           # 看板状态机与本地目录扫描 (支持 skipEmpty)
│       ├── ledger.mjs          # 分题事实与假设账本
│       ├── engagement.mjs      # 攻击图谱、防注入围栏与派单守卫
│       ├── writeup.mjs         # 脱敏 Markdown 导出与事件名归一化
│       ├── gdb/                # 内嵌 GDB-MCP 服务与 libc 自动对齐
│       └── platform/           # ctfd / gzctf / ctfplus / generic / custom 加载器
├── templates/                  # 声明式 JSON 与 Contract v1 .mjs 模板
├── scripts/
│   ├── test-adapter.mjs        # 一次性适配器离线契约校验脚本
│   ├── prepare-wiki-corpus.mjs # 离线语料清洗分片脚本
│   └── install-skills.mjs      # 可选本地扩展 Skill 安装脚本
├── docker/
│   ├── reverse/                # 基础层：polaris/saturn-sandbox-re:latest
│   └── ics/                    # 叠加层：polaris/saturn-sandbox-ics:latest
├── assets/                     # kenv.py、MCP 配置模板、Wiki Schema 与图标
├── skills/                     # 仅内置核心公共 Skills（gdb-mcp-debugging、platform-adapt）
└── test/                       # 单元与回归测试套件
```

## 核心工具一览

| 分类 | 工具 | 角色范围 |
| --- | --- | --- |
| 看板与扫描 | `arena_scan_workspace`、`arena_board_init`、`arena_board_register`、`arena_board_update`、`arena_board_status` | `main`（`status` 只读共用） |
| 账本与图谱 | `arena_query_ledger`、`arena_record_fact`、`arena_record_hypothesis`、`arena_record_finding`、`arena_add_asset`、`arena_add_edge`、`arena_add_access`、`arena_add_credential`（仅存路径引用）、`arena_bind_c2`、`arena_set_objective` | 共用（受范围与证据校验约束） |
| 报告与知识库 | `arena_report_export`、`arena_export_writeup`（支持 `sourceSessionId` 与 `EMPTY_WRITEUP` 防护） | `main` |
| 平台联动 | `arena_platform_connect`、`arena_platform_sync`、`arena_platform_state`、`arena_platform_writeup`、`arena_platform_instance`、`arena_platform_submit`（支持 `source: "worker" \| "human"`） | `connect`/`sync`/`state`/`writeup` 仅 `main` |
| 调试与内核 | `gdb_snapshot`、`gdb_open`、`gdb_break`、`gdb_exec`、`gdb_inspect`、`gdb_eval`、`gdb_close`、`arena_kernel_bootstrap` | `gdb_*` 仅 `worker` |

## 平台适配器 Contract v1

`arena_platform_connect` 支持：
- 内置：`ctfd`、`gzctf`、`ctfplus`
- 声明式配置：`generic`（`configPath` 指向 `.saturn/platform.json` 或 `.saturn/adapters/*.json`）
- 自定义模块：`custom`（`adapterPath` 指向 `.saturn/adapters/*.mjs` 或 `~/.saturn/adapters/*.mjs`）

### 必需导出与方法

```js
export default function createAdapter({ transport, baseUrl, auth, gameId, insecureTls, registerSecret, fetcher }) {
  return {
    id: 'my-event',
    capabilities: { auth: ['cookie'], hasContainer: false, liveState: false, writeup: false, websocket: false },
    async connect(signal) {},
    async list(signal, opts) {},
    async submit(remoteId, answer, signal) {
      return { submitted: true, correct: true, status: 'correct' }; // incorrect | already_solved | rate_limited | unknown
    },
    // 可选：metadata, download, state, instance, writeupUpload
  };
}
```

### 安全边界
- 仅 `main` 角色允许连接平台或加载外部适配器。
- 外部路径通过 `realpath` 严格限定在 `<workspace>/.saturn/adapters/`（`generic` 额外允许 `<workspace>/.saturn/platform.json`）或 `~/.saturn/adapters/`。
- 连接时记录并锁定 `adapterSha256`；文件变化后重连返回 `PLATFORM_ADAPTER_CHANGED`，需显式重新 `connect`。
- `insecureTls: true` 仅用于内网/自签名比赛环境；短 Cookie 值（`< 6` 字符）不会加入脱敏表以免误伤普通数字。

## 沙箱镜像与工具链

- **基础层（默认）**：`polaris/saturn-sandbox-re:latest`（`docker/reverse`）— `re-triage`、`ghidra-decomp`、`jadx-decomp`、`unidbg-new`/`unidbg-run`、`ilspycmd`、`pyc-decomp`、`GoReSym`、`angr`/`z3`/`capstone`/`unicorn`。
- **工控叠加层（按需）**：`polaris/saturn-sandbox-ics:latest`（`docker/ics`）— `tshark`、`tcpdump`、`foremost`、`sqlite3`、`can-utils`、`mosquitto-clients` 与 Python 工控协议栈（`pymodbus`、`snap7`、`asyncua`、`pycomm3`、`c104`、`bacpypes3` 等）。
- **Linux 内核工具**：`arena_kernel_bootstrap` + `assets/kernel/kenv.py`（支持 `cpio` / 无特权 `ext4`、KVM/TCG 自动切换）。
- **私有 Skills 本地加载**：公共仓库不包含任何渗透/漏洞挖掘类 Skills；如需加载个人本地 Skills，使用 `node scripts/install-skills.mjs --from <你的本地目录>`。

## 关键配置默认值 (`mode.toml`)

- `default_concurrency = 6`、`max_concurrency = 16`、`max_active_depth1 = 16`、`max_active_challenges = 6`、`max_helpers_per_challenge = 2`
- `auto_submit = false`、`auto_stop_on_solve = true`、`submit_min_interval_ms = 5000`
- `wiki_raw_dir = ".saturn-wiki/raw/arena"`、`share_wiki_artifacts = false`（配合独立 `knowledge-wiki` 开启跨工作区导入）
- `envelope_tool_results = true`、`guard_dispatch = true`
- `snapshot_exclude = [".saturn-gdb-cache", ".saturn-re", "debs", "glibc223", "libcdir", "env", "run", "__pycache__"]`

## 本地开发与验证

```bash
node --test test/*.test.mjs
saturn mode check .
saturn mode install . --force
```

协作规范见 [CONTRIBUTING.md](CONTRIBUTING.md)。
