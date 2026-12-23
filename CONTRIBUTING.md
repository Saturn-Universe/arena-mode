# 协作规范

## 分支

- `main` 只接受发布合并，**任何人不得直接 push 到 main**。
- 集成分支：`pentest-mode`。
- 个人分支：`pentest-mode/<名字>-<主题>`，例如 `pentest-mode/ethan-ledger`。
- 一个分支只做一件事；不要在一个分支里同时改 ctf 和 pentest。

## 提交

- 提交前本地跑：
  ```bash
  node pentest-mode/test/smoke.mjs
  node pentest-mode/test/injection.test.mjs
  node pentest-mode/test/prompt-lint.mjs
  saturn mode check pentest-mode
  ```
- 提交信息：`<scope>: <做了什么>`，例如 `pentest: add dispatch injection guard`。
- 不提交 `node_modules`、`__pycache__`、`.saturn-pentest`、本地账本、真实目标数据。

## 红线

- 不提交任何真实目标数据、凭据、token、cookie、私钥、flag。
- 不把第三方技能整包 vendor 进仓库，走 `skills.manifest.json`。
- 不改 `prompts/*.md` 的结构性约束（untrusted 声明、静态化）而不说明理由。

## 防误推 main

本地钩子（每人执行一次）：

```bash
printf '#!/bin/sh\nbranch=$(git rev-parse --abbrev-ref HEAD)\n[ "$branch" = "main" ] && { echo "refuse: direct push to main"; exit 1; }\nexit 0\n' > .git/hooks/pre-push
chmod +x .git/hooks/pre-push
```
