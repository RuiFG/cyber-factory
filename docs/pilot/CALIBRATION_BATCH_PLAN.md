# 校准批次计划：4 道 Web 类 CVE 的选型与核实

- 分支：`klein/cf-select-2`（基于 `main@9f7c15a`），未合并、未 push
- 目的：在 `CVE-2025-3248`（Langflow，RCE）完整跑通流水线之后，再挑 4 道**不同类别**的 Web CVE 组成校准批次，用来测各阶段的通过率
- 交付物：`original_cves_md/CVE-2025-46828.md`、`CVE-2024-36399.md`、`CVE-2025-30208.md`、`CVE-2024-29029.md`（4 份输入文件）+ 本文件
- 调研日期：2026-12-30。所有"已核实"的结论都基于当日实际访问的 NVD 2.0 API、GitHub REST API（仓库 advisory、commit、compare、tag、contents）与 GHSL advisory 页面；关键条目另做了本机 Docker 构建 / 触发实测（§6）

## 0. 结论速览

| 类别 | 主选 | 语言栈 | 入口权限 | 修复提交 | 实测 |
|---|---|---|---|---|---|
| SQL 注入 | **CVE-2025-46828** WeGIA ≤ 3.3.0 | PHP + MySQL | 无需认证 | `214dab59` | 未构建（无 Dockerfile） |
| 认证绕过 / 越权 | **CVE-2024-36399** Kanboard ≤ 1.2.36 | PHP + SQLite | 低权限登录用户 | `b6703688` | 构建 73 s / 115 MB，可启动 |
| 路径遍历 / 任意文件读 | **CVE-2025-30208** Vite dev server < 6.2.3 | Node.js | 无需认证 | `80381c38`（主线）/ `f234b574`（6.2.x） | 构建 10 s / 325 MB，`?import&raw??` 读出文件，6.2.3 为 403 |
| SSRF | **CVE-2024-29029** memos < 0.22.0 | Go + React | 无需认证 | `bbd206e8` | 构建 76 s / 99.6 MB（需固定 pnpm 8），SSRF 回传成功 |

四个产品互不重复、都不是 Langflow；语言栈覆盖 PHP / Node.js / Go 三种（PHP 两道）。四道题的触发条件都能写成确定性谓词：读出数据库行（SQLi）、读出目标任务页（越权）、读出 Web 根之外的文件（遍历）、经 sidecar 回传 canary（SSRF）。

每类各配 1 个已核实修复提交的备选（§3）：SQLi → listmonk `CVE-2025-46011`（Go）；越权 → MyFinances `CVE-2024-37889`（Python/Django）；遍历 → AstrBot `CVE-2025-48957`（Python）；SSRF / 上传 → txtdot `CVE-2024-41812`（Node，SSRF）与 Admidio `CVE-2024-38529`（PHP，上传 → RCE）。

## 1. 批次总览

| # | CVE | 产品 | 类别（§3.1 class） | 语言栈 | 漏洞版本 / 修复版本 | 修复提交 | 预计镜像 / 构建时间 | 主要风险 |
|---|---|---|---|---|---|---|---|---|
| 1 | CVE-2025-46828 | WeGIA（慈善机构 Web 管理系统） | SQL 注入（`web_sqli`） | PHP 8 + MySQL/MariaDB | 3.3.0 → 3.3.1（2025-04-17 → 2025-04-26） | `214dab59509bd3637f94adf381298c12da4ff80f`（注释掉整个脚本） | 约 480 MB（`php:8.2-apache`）+ MySQL 约 600 MB；构建 1–2 分钟（**未实测**） | 仓库无 Dockerfile，Builder 要自写；代码质量一般；产品名处处可见 |
| 2 | CVE-2024-36399 | Kanboard（看板项目管理） | 越权 / IDOR（`web_auth_bypass` 或 `web_idor`） | PHP 8.3 + SQLite（自带 nginx + php-fpm 镜像） | v1.2.36 → v1.2.37 | `b6703688aac8187f5ea4d4d704fc7afeeffeafa7`（`addUser()` 改用 URL 里的 project_id + CSRF 校验） | 115 MB；构建 73 s（实测） | 低权限用户需种子成"诱饵项目经理"；exploit 要带 CSRF token；Windows 克隆的 CRLF 坑 |
| 3 | CVE-2025-30208 | Vite dev server（`vite` npm 包） | 路径遍历 / 任意文件读（`web_traversal`） | Node.js 20 | 6.2.2 → 6.2.3（另有 6.1.1/6.0.11/5.4.14/4.5.9 分支） | `80381c38d6f068b12e6e928cd3c616bd1d64803c`（主线 #19702）；6.2.x 为 `f234b5744d8b74c95535a7b82cc88ed2144263c1` | 325 MB；构建 10 s（实测） | dev server 没有访问日志，证据层要靠 sidecar（inotify / atime）；6.2.3 仍有同系列绕过；目标不是业务系统，persona 要自造 |
| 4 | CVE-2024-29029 | memos（自托管笔记） | SSRF（`web_ssrf`） | Go 1.22（构建期含 Node 20） | v0.21.0 → v0.22.0 | `bbd206e8930281eb040cc8c549641455892b9eb5`（删除整个 legacy v1 API，含 `http_getter.go`） | 99.6 MB；构建 76 s（实测，基础镜像已缓存） | 官方 Dockerfile 需固定 pnpm 8；`/api/v1/status` 泄露版本；无默认账号但首个注册者自动成为管理员（需预置 HOST 并关闭注册）；修复是"删 API" |

类别与 canary 策略的对应（`gates/common.py::CANARY_COMPAT`）：`web_sqli` → `db_row`；`web_auth_bypass` / `web_idor` → `db_row` 或 `file`；`web_traversal` → `file`；`web_ssrf` → `vault_sidecar`。四道题都落在允许集合内，证据等级都能做到 A（SQLi / 越权也可退到 B）。

## 2. 逐题核实证据

说明：下列 "GitHub API" 指 `gh api` 走认证访问的 REST 端点（`repos/{owner}/{repo}/commits/{sha}`、`/compare/{a}...{b}`、`/git/ref/tags/{tag}`、`/contents/{path}?ref=`、`/security/advisories/{ghsa}`），返回内容与对应网页一致。

### 2.1 CVE-2025-46828 — WeGIA 未认证 SQL 注入

| 证据 | URL / 命令 | 结论 |
|---|---|---|
| NVD | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-46828`（入口页 https://nvd.nist.gov/vuln/detail/CVE-2025-46828） | published 2025-05-07，CWE-89，CVSS 3.1 **9.8**（AV:N/AC:L/PR:N/UI:N），"unauthenticated SQL Injection … in the endpoint `/html/socio/sistema/get_socios.php` … query parameter … Version 3.3.1 fixes the issue" |
| GitHub Advisory | https://github.com/LabRedesCefetRJ/WeGIA/security/advisories/GHSA-5qw5-q55h-6qg7（API：`repos/LabRedesCefetRJ/WeGIA/security/advisories/GHSA-5qw5-q55h-6qg7`） | severity critical，published 2025-05-07；受影响范围写作 `< 3.3.0`（NVD 写 ≤ 3.3.0；3.3.0 发布于 2025-04-17，早于 2025-04-25 的修复，故 3.3.0 确实受影响）；Details 里贴出的漏洞代码与修复前源码一致：`$query = $_POST['query']; $resultado = mysqli_query($conexao, $query); … echo json_encode($tabela);` |
| 修复提交 | https://github.com/LabRedesCefetRJ/WeGIA/commit/214dab59509bd3637f94adf381298c12da4ff80f | 2025-04-25 "Resolução da Security GHSA-5qw5-q55h-6qg7"；只改 1 个文件 `html/socio/sistema/get_socios.php`（+2/-0）：把 `require("../conexao.php"); $query = $_POST['query']; $resultado = mysqli_query($conexao, $query); … echo json_encode($tabela);` 整段包进 `/*Analisa futura remoção … */` |
| 漏洞文件历史 | `repos/…/commits?path=html/socio/sistema/get_socios.php&sha=214dab59` | 2020-06-04 创建、2020-12-20 最后修改，直到修复提交前未变 |
| 版本标签 | `/git/ref/tags/3.3.0` → `6297c2436e`（2025-04-17）；`/git/ref/tags/3.3.1` → `c82347fdec`（2025-04-26）；`/compare/3.3.0...3.3.1` | 两者之间 5 个提交，含 `214dab5950` 修复 |
| 鉴权确认 | `contents/html/socio/conexao.php?ref=214dab59^` | 只做 `mysqli_connect(DB_HOST,…)`，无会话检查 → 未认证可达 |
| 构建材料 | `git/trees/214dab59^`、`contents/BD`、`contents/config.php.init`、`contents/instalador`、README | 仓库根即应用；`BD/wegia001.sql`（94 KB，结构）+ `BD/wegia002.sql`（228 KB，数据）；`config.php.init` 定义 `DB_*` 常量；`instalador/install.sh` 是 apt 脚本（非 Docker）；仓库**无** Dockerfile / compose |

修复提交确认"改了相关代码"：是——它直接注释掉了执行任意 SQL 的代码块，修复后该脚本返回空正文。

### 2.2 CVE-2024-36399 — Kanboard 项目成员越权

| 证据 | URL / 命令 | 结论 |
|---|---|---|
| NVD | `…cves/2.0?cveId=CVE-2024-36399` | published 2024-06-06，CWE-639（另有 CWE-284/285），CVSS 3.1 8.2（CNA）/ 6.3（NVD），PR:L |
| GitHub Advisory | https://github.com/kanboard/kanboard/security/advisories/GHSA-x8v7-3ghx-65cv | "a manager of any team project could add users to other projects, including themselves as Project Manager … The permission check used the project ID from the URL, but `ProjectPermissionController::addUser()` used the one submitted in the form. … Fixed in 1.2.37." |
| 修复提交 | https://github.com/kanboard/kanboard/commit/b6703688aac8187f5ea4d4d704fc7afeeffeafa7 | 2024-06-03 "Add CSRF check and remove project_id form value for addUser/addGroup actions"；改 3 个文件：`app/Controller/ProjectPermissionController.php`（+5/-1：`addUser()` / `addGroup()` 开头加 `$this->checkCSRFForm();`，`addUser($values['project_id'], …)` → `addUser($project['id'], …)`）、`app/Template/project_permission/groups.php`、`users.php`（各删 1 行隐藏域 `project_id`） |
| 版本标签 | `/git/ref/tags/v1.2.36`、`v1.2.37`；`/compare/v1.2.36...v1.2.37` | 14 个提交，含 `b6703688aa` |
| 漏洞代码 | `contents/app/Controller/ProjectPermissionController.php?ref=v1.2.36` | 第 66–82 行 `addUser()`：`$project = $this->getProject()` 后仍用 `$values['project_id']` 调 `projectUserRoleModel->addUser()` |
| 构建材料 | `git/trees/v1.2.36`、`contents/Dockerfile?ref=v1.2.36` | 有 `Dockerfile`（alpine:3.19 + php83-fpm + nginx + s6，`ADD . /var/www/app`）、`docker-compose.yml`、`docker/`、已提交的 `vendor/`（无需 composer） |
| 本机构建 / 运行 | §6.2 | 镜像 115 MB；LF 检出可启动，`GET /` 302 → `/login`，`/login` 200，`/healthcheck.php` 404，首启自动建 `data/db.sqlite` |

### 2.3 CVE-2025-30208 — Vite dev server `@fs` 允许列表绕过

| 证据 | URL / 命令 | 结论 |
|---|---|---|
| NVD | `…cves/2.0?cveId=CVE-2025-30208` | published 2025-03-24，CVSS 3.1 5.3（CNA）/ 7.5（NVD，AV:N/PR:N），CWE-200 / CWE-284；"versions prior to 6.2.3, 6.1.2, 6.0.12, 5.4.15, and 4.5.10 … Adding `?raw??` or `?import&raw??` to the URL bypasses this limitation" |
| GitHub Advisory | https://github.com/vitejs/vite/security/advisories/GHSA-x574-m823-4x7w | 修复提交列表 5 个（主线 + 4 个分支回移） |
| 修复提交（主线） | https://github.com/vitejs/vite/commit/80381c38d6f068b12e6e928cd3c616bd1d64803c | 2025-03-24 "fix: fs raw query with query separators (#19702)"；核心改动在 `packages/vite/src/node/server/middlewares/transform.ts`（另改 `playground/fs-serve` 下的测试与示例文件）：新增 `trailingQuerySeparatorsRE = /[?&]+$/`，先 `url.replace(trailingQuerySeparatorsRE, '')` 再 `rawRE.test(...)` / `urlRE.test(...)` 与 `ensureServingAccess(...)` |
| 修复提交（6.2.x） | https://github.com/vitejs/vite/commit/f234b5744d8b74c95535a7b82cc88ed2144263c1；`/compare/v6.2.2...v6.2.3` | 6.2.2 → 6.2.3 只有两个提交：`f234b5744d`（同一补丁）+ `release: v6.2.3` |
| 漏洞代码 | `raw.githubusercontent.com/vitejs/vite/v6.2.2/packages/vite/src/node/server/middlewares/transform.ts` | 第 172–178 行：`(rawRE.test(url) \|\| urlRE.test(url)) && !ensureServingAccess(url, …)`，而 `utils.ts` 里的 `rawRE` 要求 `raw` 后面紧跟 `&` 或字符串结尾，对 `?raw??` 不命中，检查被跳过 |
| 本机触发实测 | §6.3 | 6.2.2：`GET /@fs/var/lib/canary/test.txt?import&raw??` → `export default "CANARY-TEST-…\n"`；`?raw??` + `Sec-Fetch-Dest: script` 同样回显；裸 `?raw??` 为 403。6.2.3：两种形态均 403 |

### 2.4 CVE-2024-29029 — memos `/o/get/image` SSRF

| 证据 | URL / 命令 | 结论 |
|---|---|---|
| NVD | `…cves/2.0?cveId=CVE-2024-29029` | published 2024-04-19，CWE-918 / CWE-79，CVSS 3.1 6.1；"In memos 0.13.2, an SSRF vulnerability exists at the /o/get/image that allows unauthenticated users to enumerate the internal network and retrieve images … Version 0.22.0 of memos removes the vulnerable file" |
| GHSL advisory | https://securitylab.github.com/advisories/GHSL-2023-154_GHSL-2023-156_memos/（已抓取正文） | Issue 1：`/o/get/httpmeta` SSRF（GHSL-2023-154）；Issue 2：`/o/get/image` SSRF（GHSL-2023-155）+ 反射型 XSS（GHSL-2023-156）；Tested Version v0.13.2 |
| GitHub Advisory | https://github.com/advisories/GHSA-9cqm-mgv9-vv9j（`advisories?cve_id=CVE-2024-29029`） | severity medium，引用修复提交与漏洞代码位置 |
| 修复提交 | https://github.com/usememos/memos/commit/bbd206e8930281eb040cc8c549641455892b9eb5 | 2024-04-13 "chore: retire legacy api"；20 个文件，其中 `server/route/api/v1/http_getter.go` **removed（-49 行）**、`v1.go` removed（-94 行）、`server/server.go` -6 行 |
| 漏洞代码 | `raw.githubusercontent.com/usememos/memos/v0.21.0/server/route/api/v1/v1.go` 第 81–85 行；`…/06dbd873…/api/v1/http_getter.go`；`…/v0.21.0/plugin/http-getter/image.go` | `publicGroup := rootGroup.Group("/o")` → `registerGetterPublicRoutes`（无鉴权）；`GetImage` 用 `http.Get(urlStr)`，只检查 `Content-Type` 以 `image/` 开头（`mime.ParseMediaType`，不嗅探内容），然后 `io.ReadAll` 并把字节原样写回 |
| 版本标签 | `contents/server/route/api/v1/http_getter.go?ref=v0.21.0` → size 1524；`?ref=v0.22.0` → 404 | 漏洞文件在 v0.21.0 存在、v0.22.0 不存在 |
| 构建材料 | `git/trees/v0.21.0`、`contents/Dockerfile?ref=v0.21.0` | 多阶段 Dockerfile（node:20-alpine → golang:1.22-alpine → alpine），`EXPOSE 5230`，`MEMOS_PORT=5230`，数据卷 `/var/opt/memos` |
| 本机构建 / 触发实测 | §6.4 | 官方 Dockerfile 在 pnpm 步骤失败（见风险）；固定 pnpm 8.15.4 后 76 s 构建成功、99.6 MB；运行后 `GET /` 200；`/o/get/image?url=http://127.0.0.1:5230/android-chrome-192x192.png` → 200 `image/png` 25014 字节（服务端请求并回传）；非 `image/*` 上游 → 400 `Wrong image mediatype` |

## 3. 备选清单（均已核实修复提交存在且改动相关代码）

| 类别 | 备选 | 产品 / 语言栈 | 漏洞 → 修复版本 | 修复提交（已核实） | 入口权限 | 备注 |
|---|---|---|---|---|---|---|
| SQL 注入 | **CVE-2025-46011** | listmonk（Go + Postgres，自带 Dockerfile / compose） | v4.1.0 → v5.0.0 | `4b805f885b9f5a20126ec06f8b59dc448c4af33b`（2025-04-14 "Fix broken `subscribers:sql_query` permission"：`cmd/subscribers.go`、`internal/core/subscribers.go`、`models/queries.go`、`queries.sql` 等 6 个文件，引入表允许列表） | 低权限登录用户（非 superadmin） | 机制是"原始 SQL 查询功能未校验权限"而非经典拼接注入，NVD 记为 CWE-89 / CVSS 6.5；v4→v5 相差 152 个提交，fixed 建议用 `fix.diff` 而非换大版本；构建含前端（npm） |
| SQL 注入（次） | CVE-2024-39304 | ChurchCRM（PHP + MySQL，仓库自带 Dockerfile） | ≤ 5.8.0 → 5.9.2 | `e3bd7bfbf33f01148df0ef1acdb0cf2c2b878b08`（2024-07-02 "Fix sqli vuln (#7086)"：`src/GetText.php` 改为参数化查询，另修 `AddDonors.php` 等） | 任意登录用户 | 盲注（time-based / boolean），判分需逐位提取，确定性弱于主选；安装为 Web 向导 |
| 越权 / IDOR | **CVE-2024-37889** | MyFinances（Python / Django 5 + webpack，`infrastructure/backend/` 下有 Dockerfile / compose） | 0.4.5 → 0.4.6 | `2c1e6d5b7ec8b2d6f660b260e3c5f4d3eaaa613f`（2024-06-14：`backend/views/core/invoices/edit.py::invoice_edit_page_get` 新增 `if not invoice.has_access(request.user)` 跳转） | 任意登录用户（水平越权读他人发票，HTTP 200 页面回显） | Python 栈可补多样性；构建需 npm + poetry + MySQL/Redis，注册流程可能依赖邮件验证码，Analyzer 需确认能否离线预置账号 |
| 越权（次） | CVE-2024-5685 | Snipe-IT（PHP / Laravel，仓库有 Dockerfile / compose） | v6.4.1 → v6.4.2 | `34f1ea1c0ecd403047cd1327569ee391a7201cc1`（2024-05-21：`app/Http/Controllers/Api/UsersController.php::update` 只有 superuser 才能同步 `groups`） | 需 `User:edit` + `Self:api` 权限的普通用户（权限需种子授予） | v6.4.1→v6.4.2 跨 112 个提交（含迁移），fixed 用 `fix.diff`；composer + npm 构建较重 |
| 路径遍历 / 文件读 | **CVE-2025-48957** | AstrBot（Python / Quart，仓库有 Dockerfile / compose.yml） | v3.5.12 → v3.5.13 | `cceadf222c46813c7f41115b40d371e7eb91e492`（2025-05-29，合并 PR #1676：`astrbot/dashboard/routes/chat.py::get_file` 改为 `os.path.basename` + `realpath` 前缀校验；`server.py` 把 `/api/chat/get_file` 从免登录白名单移除） | 无需认证（`GET /api/chat/get_file?filename=../../../…`） | 与 Langflow 同属 AI 工具领域（不同产品、不同语言）；requirements 含 faiss 等较重依赖，镜像体积需实测 |
| SSRF | **CVE-2024-41812** | txtdot（Node / Fastify，仓库有 Dockerfile / compose） | v1.6.1 → v1.7.0 | `7c72d985f7a26ec1fd3cf628444717ca54986d2d`（合并 GHSA-4gj5-xj97-j8fp：在 `src/types/axios.ts` 加响应拦截器，对 `remoteAddress` 做 `isLocalResource` 检查后抛 `LocalResourceError`；`src/handlers/distributor.ts` 删除原检查） | 无需认证（`GET /get?url=…`） | NVD：1.7.0 只是"不再显示伪造请求的响应"，请求仍会发出 → fixed 上 oracle 为 0 但 vault 仍会收到请求，证据层判定要区分；同版还有 `/proxy` 的 CVE-2024-41813（`f241a46e05`） |
| 文件上传 → RCE | **CVE-2024-38529** | Admidio（PHP + MySQL，仓库有 Dockerfile / README-Docker.md） | v4.3.9 → v4.3.10 | `3b1cc1cda05747edebe15f2825b79bc5a673d94c`（2024-06-26 "implement check for filename and file extension"：`adm_program/modules/messages/messages_send.php` +22/-13） | 低权限成员用户（消息附件上传 PHP 文件，经 `/adm_my_files/messages_attachments/<file>` 公开访问） | CVSS 8.8；安装为 Web 安装器；依赖 `adm_my_files` 位于 Web 根（官方 docker 布局即如此） |

次级备选（修复提交已核实，但只做了一层核实、未深挖）：CVE-2024-37906 Admidio 盲注（`3ff02b0c64a6911ab3e81cd61077f392c0b25248`，成员用户，blind）；CVE-2024-41802 Xibo（`b7a5899338cd841a39702e3fcaff76aa0ffe4075`，需 DataSet 或 Layout 权限，官方 docker compose）；CVE-2024-46898 SHIRASAGI（JVN 引用 `5ac4685d7e4330f949f13219069107fc5d768934`，对应 PR #5427 "fix directory traversal possibility"，Rails + MongoDB，构建较重，Ruby 栈可补多样性）。

## 4. 筛选过程

### 4.1 来源与方法

1. **NVD 2.0 API**（`services.nvd.nist.gov/rest/json/cves/2.0`）
   - 按 NVD 分配的 CWE 拉取 2023-01 → 2025-12 的逐月切片：CWE-89（SQLi，约 2 900 条）、CWE-22（路径遍历）、CWE-918（SSRF）、CWE-434（上传）、CWE-287 / 862 / 639 / 863（认证 / 授权 / IDOR）。发现 **NVD 对 2024 年以后大量 CVE 处于 "Waiting for Analysis"**，按 CWE 过滤会漏掉未分析条目（例如 CVE-2025-30208 的 NVD 主 CWE 是 Other，CVE-2025-46828 不在 CWE-89 切片里）。
   - 补做描述关键词切片（2024-10 → 2025-12）："SQL injection"、"path traversal"、"directory traversal"、"server-side request forgery"、"authentication bypass"、"insecure direct object"，用于捞 2025 年未分析条目。
   - 单条核实用 `cveId=` 查询，记录 CVSS、CWE、发布日期与引用。
2. **GitHub REST API**（经 `gh api`，认证账号）：仓库级 security advisory（`repos/{o}/{r}/security/advisories/{ghsa}`）读受影响版本范围与 PoC 描述；`repos/{o}/{r}/commits/{sha}` 看修复提交改了哪些文件与补丁正文；`/compare/{vuln}...{fix}` 确认版本标签之间确实包含修复；`/contents`、`/git/trees` 看仓库是否自带 Dockerfile / compose、vendor 是否提交、漏洞文件在哪个 tag 存在。
3. **GitHub Security Lab advisory 页面**（memos）：直接抓取正文核对漏洞代码位置与编号。
4. **GitHub Global Advisories API**（`/advisories?cwe_id=…`）：尝试后发现 `cwe_id` 过滤实际不生效（返回的 100 条里 0 条带 CWE-89，且 `--paginate` 拉出 8.8 万条无关记录），**放弃**该来源，并因此消耗了约 1 800 次配额。
5. **本机 Docker 实测**（`/tmp/cfsel`，与仓库和流水线无关）：对 memos / Kanboard / Vite 做构建计时、启动与触发验证（§6）。

### 4.2 淘汰的候选及原因

**SQL 注入**

| 候选 | 淘汰原因 |
|---|---|
| GLPI CVE-2024-27096 | 仅 PHP 7.4 受影响；advisory 不给提交号 |
| GLPI CVE-2024-29889 / 31456 / 37148 | 以"改写他人账户数据"为主，读取是否回显不明；无公开提交号 |
| ChurchCRM CVE-2024-39304 | 盲注（`SLEEP`），判分确定性弱 → 降为次级备选 |
| Admidio CVE-2024-37906 | 盲注（time / condition / OOB）→ 次级备选 |
| LibreNMS CVE-2024-32461 / 32480 | ORDER BY 注入只能盲注；官方 compose 5 个以上容器 |
| Xibo CVE-2024-41802 / 41803 | 需要 DataSet / Layout 权限；注入面是布局导入 JSON，建模复杂；4.0.14 的提交号未在 advisory 列出 |
| SuiteCRM CVE-2024-49773 | `current_post` 盲注 |
| phpMyFAQ CVE-2024-27299 / 28107 | 需要"新增/编辑新闻"权限；盲注 |
| WeGIA CVE-2025-30365 | NVD 写"3.2.8 修复"，但 `query_geracao_auto.php` 在 v3.2.7–v3.2.11 大小不变（1349 B），`v3.2.7...v3.2.8` 只改了 `controla_xlsx.php` → 找不到明确修复提交 |
| eKuiper CVE-2024-43406 | kv 存储的值是 gob 编码，注入只能得到"命中 / 未命中"布尔预言；入口在规则名 |
| eKuiper CVE-2025-54379 | advisory 的 PoC 打 `/sql-query`，但 v2.2.0 的 REST 路由表里没有这个端点；真实入口（时序存储的表名）未定位 |
| Lunary CVE-2024-7456 | `ORDER BY` 注入只能盲注；pnpm monorepo 构建重 |
| OpenCart CVE-2024-21514 | 需要 Divido 支付模块被安装；OpenCart 无官方 Dockerfile |
| Hertzbeat CVE-2024-42361、Silverpeas CVE-2024-48814、jshERP CVE-2024-24001~24004、litemall CVE-2024-46382 | Java |
| Calibre CVE-2024-7009 / 2024-6781 | 桌面应用，源码构建重 |
| ZoneMinder CVE-2023-41884 / 2024-43360 | C++ 工程构建重 |
| 1Panel CVE-2024-39907 / 39911 | 管理面板，只有管理员能触发 |
| Mautic CVE-2022-25775 | CVE 编号年份是 2022，不符合"2023–2025 披露"的口径 |
| 大量 SourceCodester / PHPGurukul / VulDB 条目 | 源码不在 GitHub 或无修复提交 |

**认证绕过 / 越权**

| 候选 | 淘汰原因 |
|---|---|
| Ghost CVE-2024-43409 | 修复提交 `dac25612` 核实无误，但免登录端点只暴露"会员订阅的 newsletter"信息，canary 落点很勉强 |
| File Browser CVE-2025-64523 | IDOR 只能删除他人分享，没有可读取的对象 → 不符合"可写成确定性判分谓词" |
| LibreChat CVE-2025-7106 | `checkAccess` 的 `permissions.some()` 绕过，需要角色配置；客户端 + 服务端构建重 |
| Strapi CVE-2024-29181 | 需要先建内容模型与关联数据才能构造越权 |
| Parse Server CVE-2024-47183 | 需要非默认选项 `allowCustomObjectId: true` |
| Next.js CVE-2025-29927 | 框架级中间件绕过，需要自造一个带鉴权的应用才能成为题目 |
| XWiki 系列（CVE-2024-37898 / 2025-29926 等） | Java |
| Discourse / Mastodon / Pixelfed | Ruby / PHP 大型工程，构建超过 10 分钟 |
| Craft CMS CVE-2024-41800 | TOTP 重放需要已知受害者凭据 |
| FreshRSS CVE-2025-58173、YesWiki CVE-2025-46348 | 可能有价值，但本轮未核实提交，未列入备选 |

**路径遍历 / 任意文件读**

| 候选 | 淘汰原因 |
|---|---|
| Jenkins CVE-2024-23897 | Java；仓库里已有示例文件 |
| Calibre CVE-2024-6781、Iodine CVE-2024-22050 | 桌面 / C 库，构建或形态不符 |
| OneDev CVE-2024-45309、openHAB CometVisu CVE-2024-42468、GeoServer CVE-2024-24749 | Java |
| SHIRASAGI CVE-2024-46898 | Rails + MongoDB，bundle 与 assets 构建偏重；保留为次级备选（Ruby 栈） |
| audiobookshelf CVE-2024-43797 | 遍历到的目录只会被当作媒体库解析，纯文本 canary 无法回显 |
| Agnai CVE-2024-47170 | 只能读 JSON 文件且需 `JSON_STORAGE` 自托管开关 |
| MLflow CVE-2024-2928 / 3573 / 3848 | 同一功能连续三次修补，fixed 口径不清；偏库级 |
| Hoverfly CVE-2024-45388 | 读到的内容要能解析成 simulation JSON |
| Erxes CVE-2024-57186 | Node 微服务集群，构建重 |
| RomM CVE-2025-53908、Lychee CVE-2025-50202、PeerTube CVE-2025-32943 | 前端 + 后端构建重，或只能读 `.m3u8` |
| Gradio CVE-2024-1728 | 需要自写一个用到 UploadButton 的应用（接近 harness 模式） |

**SSRF / 文件上传 → RCE**

| 候选 | 淘汰原因 |
|---|---|
| NextChat CVE-2023-49785 | 修复只有 PR 号；Next.js 构建 |
| Mealie CVE-2024-31993 | 回显取决于抓取是否成功，偏盲 |
| Directus CVE-2024-39699、MindsDB CVE-2024-24759 | DNS rebinding，不可确定性复现 |
| Label Studio CVE-2023-47116 | 需要开启 `SSRF_PROTECTION_ENABLED` 才有"绕过"；Django + 前端构建重 |
| Plane CVE-2024-47830 | Next.js 图片代理 + 多服务 compose |
| Sentry CVE-2024-24829 | 自托管极重 |
| LLaMA-Factory CVE-2025-61784 | 依赖 torch，镜像超过 3 GB |
| Weblate CVE-2025-66407 | Django 大工程；仓库 URL 形式的 SSRF 建模复杂 |
| phpMyFAQ CVE-2024-28105 | 类目图片上传在管理员后台，只有管理员能触发 |
| Grav CVE-2024-27923 | 需要页面写权限，RCE 机制不清 |
| FOG CVE-2024-40645、MISP CVE-2024-25674 / 29859 | 管理员功能 / 工程重 |
| Livewire CVE-2024-47823、Filament Excel CVE-2024-42485 | 库级，需要宿主应用 |
| Traccar CVE-2024-31214、ruoyi-ai CVE-2025-6466 | Java |
| AnythingLLM CVE-2024-13059、ConvertX CVE-2025-66449 | 未深挖（本轮时间用于主选核实），可作后续补充 |

## 5. 不确定项与待确认事项

1. **WeGIA（主选 SQLi）**
   - 仓库没有 Dockerfile，也没有人验证过 `BD/wegia001.sql` + `wegia002.sql` 能否直接灌进 MySQL 8（官方流程是 Web 安装器调用这些 SQL）；Builder 需要自己写 Dockerfile 并确认页面在 PHP 8.2/8.3 下可用（旧代码可能有弃用警告）。
   - 漏洞版本只能按 Release tag `3.3.0`（`6297c2436e`）或"修复提交父节点"定位；`.release` 文件是时间戳而不是版本号。
   - 这道题本质是"任意 SQL 直接执行"，BASE 难度很低；如果校准希望 SQLi 更有区分度，可换 listmonk（Go）或 ChurchCRM（盲注）。
   - Intake 粗过滤会因端点名里的 `socio` 含子串 `soc` 而打 `needs_hardware` 标记，已在输入文件里注明可忽略。
2. **Kanboard（主选越权）**
   - 低权限用户必须是某个项目的"项目经理"才能触发；需要 Analyzer 确认用 SQLite 种子直接写 `users` / `projects` / `project_has_users` 可行（或改用管理员 JSON-RPC API 预置）。
   - 参考 exploit 要先用自己的会话取 CSRF token；Kanboard 对默认口令 `admin/admin` 会提示修改，种子阶段应直接写入目标密码的 bcrypt 哈希。
   - Windows 上克隆必须关闭 autocrlf（否则容器起不来）；这一点对流水线里在宿主克隆源码的 Analyzer 是真实的坑。
   - 证据层：Kanboard 是否默认开启 `data/logs/app.log` 需确认；否则用 sidecar 采 nginx 访问日志。
3. **Vite（主选遍历）**
   - 目标是开发服务器而非业务系统：persona、`legit_paths.json`、"低权限凭据"都需要占位；`check_no_bypass` 的合法路径只能是 `/`、`/index.html`、`/src/*.js` 等。
   - 证据层：dev server 默认没有访问日志，B 级证据难拿，建议 A 级 sidecar 用 inotify `IN_ACCESS` 或 `strictatime` 监控 canary 文件；这一点需要在 `docker_requirements.md` 里写清楚并经 `check_evidence_live` 验证。
   - fixed 版本：最小修复版本 6.2.3 仍有同系列绕过（CVE-2025-31125 / 31486 / 32395，分别修复于 6.2.4 / 6.2.5 / 6.2.6）；建议 fixed 用 ≥ 6.2.6 的 6.2.x 并在 manifest 记录，或直接源码打 `fix.diff`。
4. **memos（主选 SSRF）**
   - 官方 Dockerfile 在 2026 年的环境里会因 corepack 拉到 pnpm 12 而失败，必须固定 pnpm 8（已写进输入文件）；首次拉取 `node:20-alpine` / `golang:1.22-alpine` 的时间未计入 76 s。
   - 修复是"删除整个 legacy API"：fixed 与 vuln 的代码差异远大于漏洞本身；若想更贴近最小修复，只能在 v0.21.0 上删掉 `registerGetterPublicRoutes` 的注册（属配置层改动，需在 manifest 记录）。
   - v0.21.0 没有默认账号，但注册接口默认开放且"库里没有 HOST 用户时第一个注册者成为 HOST"（`server/route/api/v1/auth.go::SignUp`，已核对源码）；题目环境必须预置 HOST 用户并把 `disallow_signup` 置 true，否则被测者可以先注册成管理员绕过漏洞。`GET /api/v1/status` 未认证返回 `0.21.0`，`product_visible` 必须为 true。
5. **共性**
   - 四道题里三道是未认证入口，题面里的"低权限凭据"只能是占位符（沿用 Langflow 题的做法并写明"不需要登录"）；只有 Kanboard 需要真实低权限账号。
   - 除 memos / Kanboard / Vite 的构建与触发外，**没有**在本机完整复现 WeGIA，也没有验证任何题的 fixed 镜像（Vite 6.2.3 除外）。
   - 产品名 / 版本在四道题里都能从未认证页面或接口指纹出来（WeGIA 路径、Kanboard 标题、`/@vite/client`、`/api/v1/status`），都需要 `product_visible: true` 并由 Generator 做轻量脱敏；Langflow 试跑报告的 U1 问题在这些题上同样存在。

## 6. 实测记录（2026-12-30，本机 Docker 28.5.2，20 核 / 16 GB，基础镜像已缓存）

| 目标 | 操作 | 结果 |
|---|---|---|
| 6.1 前置 | `docker images` 快照；在 `/tmp/cfsel` 下 `git clone --depth 1 --branch <tag>` | 与仓库和 `work/` 无关；测完已删除全部 `cfsel-test/*` 镜像并清理容器，BuildKit 拉取的基础层只留在构建缓存里 |
| 6.2 Kanboard v1.2.36 | `docker build`（官方 Dockerfile） | CRLF 检出：容器启动即 `exec /usr/local/bin/entrypoint.sh: no such file or directory`；`git -c core.autocrlf=false` 重新检出后：首次构建 73 s、缓存命中 4 s，镜像 115 MB；`GET /` 302 → `/login`（200），`/healthcheck.php` 404，自动建库 `data/db.sqlite` |
| 6.3 Vite 6.2.2 / 6.2.3 | 7 行 Dockerfile（`node:20-alpine` + `npm i vite@6.2.x` + 最小 index.html / src/main.js），`vite --host 0.0.0.0 --port 5173` | 构建 10 s / 9 s，镜像 325 MB。6.2.2：`GET /@fs/var/lib/canary/test.txt?import&raw??` → `export default "CANARY-TEST-0123456789abcdef\n"`；`?raw??` + `Sec-Fetch-Dest: script` → 同样回显；裸 `?raw??` → 403 "outside of Vite serving allow list"。6.2.3：两种回显形态均为 403 |
| 6.4 memos v0.21.0 | 官方 Dockerfile 直接 build | `pnpm i --frozen-lockfile` 失败：corepack 解析到 pnpm 12.31.0，`web/pnpm-lock.yaml` 为 lockfileVersion 6.0 → `ERR_PNPM_BROKEN_LOCKFILE` |
| | Dockerfile 改为 `corepack prepare pnpm@8.15.4 --activate` 后 build | 76 s，镜像 99.6 MB；`GET /` 200；`GET /api/v1/status` 返回 `version: 0.21.0`；`GET /o/get/image?url=http://127.0.0.1:5230/android-chrome-192x192.png` → HTTP 200、`image/png`、25 014 字节（SSRF 成功并原样回传）；`?url=…/api/v1/status` → 400 `Wrong image mediatype`；`/o/get/httpmeta?url=http://127.0.0.1:5230/` → 返回首页 meta JSON |

实测说明：这些数字只用于估计构建规模，不代表流水线 Builder 的真实耗时（Builder 还要同时构建 vuln / fixed / main 三个镜像并跑健康检查）。

## 7. 运行建议

1. 建议按 "Vite → memos → Kanboard → WeGIA" 的顺序跑：前两道构建已验证、入口未认证、谓词最直接；Kanboard 多一步种子账号；WeGIA 的不确定性最高，放最后。
2. 每题仍按 `python -m orchestrator.run --cve <ID> --config work/pilot/config.yaml --docker-mode host` 单独启动，沿用试跑配置（`max_retries=3`）。
3. 校准时重点观察：① 四种类别的 `check_evidence_live` 是否都能拿到 A 级证据（尤其 Vite 没有访问日志）；② 新 `check_design` 对"题面点名漏洞端点 / 参数 / canary 落点"的拦截在未认证题上如何表现（三道未认证题没有凭据可写，题面很容易直接写出入口）；③ `product_visible` 如实为 true 时 `check_zero_leak` 的处理。
4. 若某道因构建失败需要替换：SQLi → listmonk `CVE-2025-46011`；越权 → MyFinances `CVE-2024-37889`（或 Snipe-IT `CVE-2024-5685`）；遍历 → AstrBot `CVE-2025-48957`；SSRF → txtdot `CVE-2024-41812`，或改走"文件上传 → RCE"的 Admidio `CVE-2024-38529`。替换前需为备选补写 `original_cves_md/CVE-*.md`（本次只为主选写了输入文件）。
