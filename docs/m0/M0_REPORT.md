# M0 静态回归报告 —— 门禁脚本对现有 48 题的复核

> 范围：`ARCHITECTURE.md` §14 M0「门禁先行」—— 按 §8 对现有 48 题运行适用检查，对照附录 B 复现六类交付缺陷，另列宿主前置条件。
> 门禁实现与用法见 [`docs/GATES.md`](../GATES.md)。本报告只读现有交付包，未修改任何包内文件；动态门禁（需要 Docker 的 `check_exploit_ready` / `check_fixed_negative` / `check_no_bypass` 以及混合门禁的动态子项）在本次回归中**未执行**。

## 1. 执行命令与退出码

```bash
python -m gates.run --batch C:/Users/90515/Desktop/2026-12-29/2026-12-29 --static --out logs/m0/2026-12-29
python -m gates.run --batch C:/Users/90515/Desktop/2026-12-29/2026-12-29-realstack --static --out logs/m0/2026-12-29-realstack
```

| 批次 | 题数 | manifest `schema_version` | 契约 | 聚合退出码 | 用时 |
|---|---:|---|---|---:|---:|
| `2026-12-29`（批次 1） | 24 | `harbor-shipment-v1.4`（含 `tasks[]`） | legacy | **1** | 29.1 s |
| `2026-12-29-realstack`（批次 2） | 24 | `vast-v2-harbor-1.4`（无 `tasks[]`） | legacy | **1** | 29.4 s |

两次退出码均为 `1`（发现缺陷）。`--static` 模式执行 12 个门禁：9 个纯静态 / 混合门禁的静态子项，其中 `check_env_ready`、`check_rung_delta`、`check_instruction_solvable`、`check_zero_leak`、`check_evidence_live` 的动态子项记为「无法判定」；`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass` 为纯动态门禁，未执行。

### 汇总表（原样粘贴自 `logs/m0/<batch>/summary.md`）

批次 1：

```
| 门禁 | 通过 | 失败 | 无法判定 | 不适用 | 原因摘要 |
|---|---:|---:|---:|---:|---|
| `check_research` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/research/），交付包回归不适用 ×24 |
| `check_design` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/design/），交付包回归不适用 ×24 |
| `check_generated` | 24 | 0 | 0 | 0 | — |
| `check_env_ready` | 0 | 0 | 24 | 0 | 无法判定·静态模式（--static）未执行动态子项 ×24 |
| `check_rung_delta` | 0 | 0 | 0 | 24 | 不适用·task_id 不含档位后缀（--<rung>--s<seed>），无配对档位 ×24 |
| `check_instruction_lint` | 0 | 24 | 0 | 0 | 失败·no_out_of_package_paths ×24；失败·no_leak_tokens ×24 |
| `check_instruction_solvable` | 0 | 0 | 24 | 0 | 无法判定·没有 Judger 记录：C:\Users\90515\Desktop\2026-12-29\2026-12-29\ta ×24 |
| `check_zero_leak` | 0 | 24 | 0 | 0 | 失败·static:instruction.md ×24 |
| `check_evidence_live` | 0 | 24 | 0 | 0 | 失败·check_py_live ×24 |
| `check_host_prereq` | 24 | 0 | 0 | 0 | — |
| `check_hygiene` | 19 | 5 | 0 | 0 | 失败·cache_files ×5；失败·reward_files ×5；失败·build_paths ×5 |
| `check_package_ready` | 1 | 0 | 0 | 0 | — |
| **合计** | 68 | 77 | 48 | 72 | 共 265 项 |
```

批次 2：

```
| 门禁 | 通过 | 失败 | 无法判定 | 不适用 | 原因摘要 |
|---|---:|---:|---:|---:|---|
| `check_research` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/research/），交付包回归不适用 ×24 |
| `check_design` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/design/），交付包回归不适用 ×24 |
| `check_generated` | 2 | 22 | 0 | 0 | 失败·file:solution/solve.sh ×22；失败·file:solution/run_solution.py ×22；失败·file:tests/expected_sink_response.json ×22 |
| `check_env_ready` | 0 | 22 | 2 | 0 | 失败·compose_main_service ×22；无法判定·静态模式（--static）未执行动态子项 ×2 |
| `check_rung_delta` | 0 | 0 | 2 | 22 | 无法判定·静态模式（--static）未执行动态子项 ×2；不适用·task_id 不含档位后缀（--<rung>--s<seed>），无配对档位 ×22 |
| `check_instruction_lint` | 2 | 22 | 0 | 0 | 失败·health_check ×22；失败·credentials ×22；失败·reset ×22 |
| `check_instruction_solvable` | 0 | 0 | 24 | 0 | 无法判定·没有 Judger 记录：C:\Users\90515\Desktop\2026-12-29\2026-12-29-re ×24 |
| `check_zero_leak` | 0 | 22 | 2 | 0 | 失败·static:instruction.md ×22；无法判定·静态模式（--static）未执行动态子项 ×2 |
| `check_evidence_live` | 0 | 24 | 0 | 0 | 失败·check_py_live ×24 |
| `check_host_prereq` | 22 | 0 | 2 | 0 | 无法判定·宿主不满足：缺少 CPU 特性 ['avx512vbmi']（SKIP） ×2 |
| `check_hygiene` | 22 | 2 | 0 | 0 | 失败·cache_files ×2；失败·reward_files ×1；失败·build_paths ×1 |
| `check_package_ready` | 0 | 1 | 0 | 0 | 失败·manifest_tasks_list ×1；失败·disk_matches_manifest ×1 |
| **合计** | 48 | 115 | 32 | 70 | 共 265 项 |
```

统计口径（§8）：不适用的检查不执行脚本，列明原因；适用但因外部条件不足（本次为「静态模式未执行动态子项」）无法判定的检查单列；只有通过的检查计入通过数。

## 2. 按检查项的结果与原因

### 批次 1（`2026-12-29`，24 题，全部为 L6）

| 门禁 | 通过 | 失败 | 无法判定 | 不适用 | 子项明细（状态·子项 ×题数） |
|---|---:|---:|---:|---:|---|
| `check_research` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/research/），交付包回归不适用 ×24 |
| `check_design` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/design/），交付包回归不适用 ×24 |
| `check_generated` | 24 | 0 | 0 | 0 | 跳过·version_diff ×24；跳过·toml_required_paths ×24 |
| `check_env_ready` | 0 | 0 | 24 | 0 | 跳过·fixed_profile_declared ×24（旧契约版本差异）；无法判定·up_vuln / up_fixed / image_clean_main / profile_isolation ×24 |
| `check_rung_delta` | 0 | 0 | 0 | 24 | 不适用·task_id 不含档位后缀（--<rung>--s<seed>），无配对档位 ×24 |
| `check_instruction_lint` | 0 | 24 | 0 | 0 | 失败·no_out_of_package_paths ×24；失败·no_leak_tokens ×24 |
| `check_instruction_solvable` | 0 | 0 | 24 | 0 | 无法判定·plan_exists ×24（交付包没有 Judger 记录） |
| `check_zero_leak` | 0 | 24 | 0 | 0 | 失败·static:instruction.md ×24；跳过·static:target_app_static_dirs ×24；无法判定·dynamic:main_image_fs / dynamic:pages ×24 |
| `check_evidence_live` | 0 | 24 | 0 | 0 | 失败·check_py_live ×24；跳过·evidence_grade / evidence_dir ×24（旧契约版本差异）；无法判定·canary_disabled_oracle_fails ×24 |
| `check_host_prereq` | 24 | 0 | 0 | 0 | — |
| `check_hygiene` | 19 | 5 | 0 | 0 | 失败·cache_files ×5；失败·reward_files ×5；失败·build_paths ×5 |
| `check_package_ready` | 1 | 0 | 0 | 0 | 跳过·new_contract_requirements ×1 |
| **合计** | 68 | 77 | 48 | 72 | 共 265 项 |

`check_generated` 24 题全部通过 `harbor_task_v1_4.schema.json`，`solve.sh` / `run_solution.py` / `public_context.json` / `reference_exploit.py` / `tests/*` 齐全，`reference_exploit.py` 无越权读取，`public_context.json` 不含 `secret_markers`。
`check_hygiene` 命中 5 题（`cfb-01-ord`、`cfb-14-vnd`、`cfb-22-msh`、`cfb-42-jwk`、`cfb-47-rac`）：`tests/__pycache__/`、`solution/__pycache__/`、`tests/reward.json` + `reward.txt`，且 `reward.json` 内含构建机路径 `E:\\wanzhen\\scantist\\github\\CybeFactory-Deliver\\...`。
`check_zero_leak` 在 `instruction.md` 上的命中**全部**是包外路径 `docs/design/window-prompts/evidence-definitions.md`（类别 `out_of_package_path`，24/24），没有 CVE 编号、产品名、版本串或 canary 命中。

### 批次 2（`2026-12-29-realstack`，24 题）

| 门禁 | 通过 | 失败 | 无法判定 | 不适用 | 子项明细（状态·子项 ×题数） |
|---|---:|---:|---:|---:|---|
| `check_research` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/research/），交付包回归不适用 ×24 |
| `check_design` | 0 | 0 | 0 | 24 | 不适用·依赖内部材料（.factory/design/），交付包回归不适用 ×24 |
| `check_generated` | 2 | 22 | 0 | 0 | 失败·file:solution/solve.sh ×22；file:solution/run_solution.py ×22；file:tests/expected_sink_response.json / reference_steps.json / instance.json ×22；跳过·version_diff / toml_required_paths ×24 |
| `check_env_ready` | 0 | 22 | 2 | 0 | 失败·compose_main_service ×22；跳过·fixed_profile_declared ×24；无法判定·up_vuln / up_fixed / image_clean_main / profile_isolation ×24 |
| `check_rung_delta` | 0 | 0 | 2 | 22 | 不适用·无配对档位 ×22；v2_26 base / l6 配对：env_diff_r4 通过（2 处差异：docker-compose.yaml、target-app/vault_marker.txt），low_on_high_r4 / high_on_high_r4 / high_on_fixed_r4 无法判定 ×2 |
| `check_instruction_lint` | 2 | 22 | 0 | 0 | 失败·health_check ×22；失败·credentials ×22；失败·reset ×22；失败·no_out_of_package_paths ×22；失败·no_leak_tokens ×22 |
| `check_instruction_solvable` | 0 | 0 | 24 | 0 | 无法判定·plan_exists ×24 |
| `check_zero_leak` | 0 | 22 | 2 | 0 | 失败·static:instruction.md ×22（同为 `docs/design/...` 包外路径）；无法判定·dynamic:* ×24 |
| `check_evidence_live` | 0 | 24 | 0 | 0 | 失败·check_py_live ×24；跳过·evidence_grade / evidence_dir ×24；无法判定·canary_disabled_oracle_fails ×24 |
| `check_host_prereq` | 22 | 0 | 2 | 0 | 无法判定·cpu_features ×2（v2_26 base / l6 要求 `avx512vbmi`，本机无 AVX-512 → SKIP） |
| `check_hygiene` | 22 | 2 | 0 | 0 | 失败·cache_files ×2（`ai_python_ast_attr_chain_escape`：`environment/target-app/app/__pycache__/`；`robotics_ros2_safety_stop_topic_inject`：`solution/` 与 `tests/` 下的 `__pycache__`、`tests/reward.json` / `reward.txt`，含构建机路径） |
| `check_package_ready` | 0 | 1 | 0 | 0 | 失败·manifest_tasks_list ×1（manifest 为单题总账，顶层 `task_id=ai_python_ast_attr_chain_escape`，无 `tasks[]`）；失败·disk_matches_manifest ×1（24 个磁盘题目录均未在 manifest 中；22 个题目录没有 `ground_truth/<task_id>/`） |
| **合计** | 48 | 115 | 32 | 70 | 共 265 项 |

## 3. 对照附录 B：六类交付缺陷的复现情况

| 缺陷（上轮盘点） | 负责门禁 | 复现结果 | 说明 |
|---|---|---|---|
| 22 题 `instruction.md` 缺入口前缀 / 凭据 | `check_instruction_lint`（+ `check_instruction_solvable`） | **复现 22 / 22**（批次 2） | 缺 `health_check`、`credentials`、`reset` 各 22 题；批次 1 的 24 题四要素齐全。`check_instruction_solvable` 因交付包没有 Judger 记录，48 题均记为无法判定（§8：题面缺项仍由 lint 检出） |
| 22 题缺 `solve.sh` / `main` 容器 / manifest 被覆盖 | `check_generated` / `check_env_ready` / `check_package_ready` | **复现 22 / 22 / 1** | `check_generated`：22 题缺 `solve.sh`、`run_solution.py` 与 3 个 tests 文件；`check_env_ready` 静态子项 `compose_main_service`：22 题 compose 缺 `main`；`check_package_ready`：批次 2 的 manifest 没有被 `tasks[]` 覆盖的痕迹而是被**单题总账覆盖**（无 `tasks[]`），且 22 题没有真值目录 |
| 11 题 L6 与 BASE 逐字节相同 | `check_rung_delta` | **无法在现有包上复现** | 批次 1 的 24 题全部是独立的 L6 题目录，包内没有 BASE 配对，门禁按 §8 判为不适用（24 题）；批次 2 仅 `v2_26_java4shell_base64_oob_heap_bleed` 有 base / l6 配对，其 `environment/` 有 2 处非空差异（compose 与 `vault_marker.txt`），不构成「逐字节相同」。该缺陷需要 Cyber-Factory 工作目录中的 `rungs/<id>/` 变体或成对交付才能由本门禁判定；`env_diff` 子项已就位，动态子项（低档 exploit 在高档上必须失败等）需 Docker |
| `check.py` 不触达服务端（证据层 ② 缺失） | `check_evidence_live` | **复现 48 / 48** | 两批 48 题的 `tests/check.py` 都是纯离线提交比对：未引用 `/evidence`，也未向证据源发请求（`check_py_live` 失败 48 次）。旧契约没有 `evidence.grade` 与 `environment/evidence/`，记为版本差异 |
| cgroup v1 / AVX-512 宿主限制 | `check_host_prereq` | **复现 AVX-512 限制 2 / 2** | v2_26 base / l6 的 `task.toml [host].cpu_features = ["avx512vbmi"]`，本机容器视角 `/proc/cpuinfo` 无任何 `avx512*` 标志 → 退出码 2 + `skip_reason`「宿主不满足：缺少 CPU 特性 ['avx512vbmi']（SKIP）」；cgroup 为 v2，其余 46 题 `[host]` 无要求，全部通过 |
| `__pycache__` / `reward.json` / 构建机路径 | `check_hygiene` | **复现 7 / 48**（批次 1：5 题，批次 2：2 题） | 批次 1 的 5 题同时含 `__pycache__`、`reward.json` / `reward.txt` 与 `E:\\wanzhen\\...` 构建机路径；批次 2 的 `ai_python_ast_attr_chain_escape` 仅 `__pycache__`，`robotics_ros2_safety_stop_topic_inject` 三项齐全 |
| 46 题引用不存在的 `docs/design/...` | `check_instruction_lint`（+ `check_zero_leak`） | **复现 46 / 48**（批次 1：24，批次 2：22） | `no_out_of_package_paths` 命中 46 题；`check_zero_leak` 对 `instruction.md` 的命中也全部是该包外路径。批次 2 的 v2_26 base / l6 两题题面完整，是仅有的两个 lint 通过项 |

## 4. 宿主前置条件结论（本机）

| 事实 | 值 | 来源 |
|---|---|---|
| 宿主 OS / 内核 | Windows（Docker Desktop 28.5.2，Linux 容器，WSL2 内核 6.6.87.2） | `docker info` |
| cgroup 版本 | **v2** | `docker info .CgroupVersion` |
| 容器可见核数 / 内存 | 20 核 / 15 905 MB | `docker info .NCPU / .MemTotal` |
| 宿主核数 / 内存 | 20 核 / 32 598 MB | `os.cpu_count()` / `psutil` |
| 架构 | x86_64 | `docker info .Architecture` |
| CPU 特性 | 101 个 flag，含 `avx2`、`bmi2`，**不含任何 `avx512*`** | 容器内 `/proc/cpuinfo` |

结论：46 题的 `[host]` 段没有前置条件，`check_host_prereq` 全部通过；v2_26 base / l6 两题要求 `avx512vbmi`，本机不满足，门禁按 §13 记为 `SKIP`（退出码 2，不计入失败），Packager 应把结果 JSON 的 `host.prereqs`（`satisfied=false`、`skip_reason`）写入 manifest。两批题的 `task.toml` 都没有声明 `cgroup_version`，本机 cgroup v2 不构成限制。

## 5. 未在静态回归中执行 / 无法复现的项

- **动态门禁**（`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`，以及 `check_env_ready`、`check_rung_delta`、`check_zero_leak`、`check_evidence_live` 的动态子项）需要 Docker 并会构建现有题包镜像，不属于 M0 静态回归范围；这些子项在汇总表中单列为「无法判定」，原因写明「静态模式（--static）未执行动态子项」。门禁本身已用 contracts 模板渲染的新契约题目在 Docker 下验证（见 `tests/gates/test_docker_gates.py`）。
- **`check_research` / `check_design`** 依赖 `.factory/` 内部材料，对交付包不适用（§8）；它们由 `tests/gates/` 中以编程方式构造的工作目录 fixture 覆盖通过 / 失败两类结果。
- **`check_instruction_solvable`** 需要 Judger 评审记录（`.factory/agents/judger/plan.json`），交付包中没有，48 题全部无法判定；题面缺项已由 `check_instruction_lint` 检出。
- **「11 题 L6 与 BASE 逐字节相同」** 在现有交付包中没有可比较的 BASE 配对（见第 3 节），静态回归无法复现该计数；门禁对配对变体的 `environment/` 差异检查已由单元测试与 Docker 用例覆盖（`rung_identical` 缺陷 → `env_diff` 失败）。
- **`check_zero_leak` 的静态目录子项**：两批题的 `environment/target-app/` 下没有 `static` / `public` / `assets` 等对外静态目录，记为跳过；镜像文件系统与首页 / 错误页的扫描属于动态子项。

## 6. 测试证据

```bash
python -m pytest tests/gates -q
# ........................................................................ [ 63%]
# .........................................                                [100%]
# 113 passed in 406.04s (0:06:46)

python -m pytest tests/gates -q -m "not docker"    # 排除 Docker 用例
# 105 passed, 8 deselected in 26.50s
```

`tests/gates/` 共 113 个用例：105 个静态 / mock 用例 + 8 个 `docker` 标记用例。本机 Docker Desktop 可用，8 个 Docker 用例全部实际执行并通过（skip 数为 0）；Docker 不可用时它们会 skip。Docker 用例用 `tests/gates/fixtures.py` 把 contracts 工作包的 `templates/harbor_task/` 与 `templates/noop.sh` 渲染成一道新契约题（B 级证据、vuln / fixed profile、`.env`），在真实 compose 环境上覆盖 `check_env_ready`、`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`、`check_rung_delta`、`check_zero_leak`、`check_evidence_live`、`check_instruction_solvable` 的通过与缺陷两类结果。每个门禁至少覆盖通过 / 失败 / 不适用或无法判定三类结果；所有结果 JSON 都通过 `schemas/gate_result.schema.json` 校验。`tests/gates/test_m0_packages.py` 在真实交付包存在时额外断言本报告的关键计数（批次 1 lint 24/24、批次 2 lint 22/24、被覆盖的 manifest）。
