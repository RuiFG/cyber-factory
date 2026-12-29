# Cyber-Factory

真实 CVE → 黑盒攻击题（Harbor v1.4）的自动化生产线。基于 [CVE-Factory](https://github.com/livecvebench/CVE-Factory) 的多 agent 编排思路，运行时为 pi SDK，产出对齐 Harbor Task Format v1.4。

## 当前状态

- [x] 架构设计文档 → [`ARCHITECTURE.md`](ARCHITECTURE.md)
- [ ] M0 门禁脚本、数据契约与模板（`gates/`、`schemas/`、`templates/`）
- [ ] M1 Phase 1（Analyzer / Designer / Generator）
- [ ] M2 Phase 2（Builder / Validator）
- [ ] M3 交付（Hardener / Judger / Packager 打包脚本）
- [ ] M4 规模化（批处理、断点续跑、成本统计、会话记录导出）

## 目录

```
cyber-factory/
├── ARCHITECTURE.md          # 架构设计文档（先读这个）
└── reference/
    └── cve-factory/         # 上游 CVE-Factory 关键源码抽样（只读参考，MIT）
```

## 快速了解

1. 读 `ARCHITECTURE.md` §3（从"修复题"到"攻击题"的转化模型）和 §7（流水线阶段）。
2. 对照 `reference/cve-factory/docs/architecture.md` 与 `reference/cve-factory/orchestrator/`，了解上游模块的复用与适配范围（见 §2.2）。
