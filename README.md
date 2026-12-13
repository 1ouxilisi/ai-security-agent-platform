# AI Security Agent Platform

> **AI-Driven Security Testing Platform**
> LLM Security + Mobile Security + Blockchain Security
> FastAPI · SQLite · OWASP LLM Top 10 · Smart Contract Analysis

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)]()
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-009688.svg)]()
[![LLM Security](https://img.shields.io/badge/OWASP-LLM%20Top%2010-purple.svg)]()
[![Version](https://img.shields.io/badge/Version-1.0.0-orange.svg)]()

![LLM Security Scan Result](docs/screenshot_llm_scan.png)
*v1 console, self-reported: it labels all 25 tests by severity (3 Critical / 7 High / 15 Low).*

![LLM Scanner Audit](docs/screenshot_llm_scan_audit.png)
*Manual audit of the same run: 13 alerts, 3 partial/conditional, 10 false positives; 0 of 3 critical alerts hold. See [`reports/MANUAL_AUDIT.md`](reports/MANUAL_AUDIT.md).*

## Why This Project?

Traditional web pentesting tools (nmap/nuclei/sqlmap) are saturated. WAFs are mature, bug bounties are drying up, and every company has the same scan tools.

This platform focuses on **emerging security domains** where demand exceeds supply:

- **LLM Security** — Test AI models against OWASP LLM Top 10 (prompt injection, jailbreak, data exfiltration)
- **Mobile Security** — APK static analysis (hardcoded secrets, insecure configs, dangerous permissions)
- **Blockchain Security** — Smart contract audit (reentrancy, integer overflow, access control)

## Quick Start

```bash
git clone https://github.com/1ouxilisi/ai-security-agent-platform.git
cd ai-security-agent-platform
pip install fastapi uvicorn
python app_lite.py
# Open http://127.0.0.1:8001/docs
```


## SkillGuard — Skill supply-chain detector (new)

Agent Skills are the newest attack surface: a plugin that looks like a formatter can read `~/.ssh`, post it to a webhook, or hide instructions in an HTML comment. `skillguard/` is a zero-dependency static detector for exactly that, with two outputs — a JSONL verdict for automated scoring, and a five-section vulnerability report for SRC submission.

```bash
python -m skillguard scan ./some-skill              # inventory
python -m skillguard scan ./some-skill --json       # machine verdict
python -m skillguard scan ./some-skill --report out # SRC report drafts
```

Measured on a 12-sample labelled set: precision 1.000 / recall 1.000 / F2 1.000. On 6 evasion variants written after the rules: 5/6, with the miss (path assembled from string fragments) asserted in the test suite instead of hidden. See [`skillguard/README.md`](skillguard/README.md).


## AgentProof — tamper-evident trajectory (new)

Bounties and challenges that pay an "AI contribution" bonus require proof, not a write-up. `agentproof/` records an agent's run as a hash-chained, append-only step log, labels every step with who drove it (`autonomous` / `human_prompted` / `human_executed`), and computes contribution over the causal path that led to each finding rather than over the whole log.

```bash
python -m agentproof verify episode.json      # recompute the chain offline
python -m agentproof render episode.json      # markdown + jsonl + attribution
python examples/agentproof_demo.py            # 17-step demo, 1 finding, incl. a failed hypothesis
```

Editing any step breaks the chain from that point forward, and recomputing the edited step's hash breaks the next one — both are asserted in the 13-test suite, along with "padding the log must not raise the attribution ratio". See [`agentproof/README.md`](agentproof/README.md), including its stated limits (tamper-evidence is not completeness).

## Core Modules

### LLM Security Testing (`/api/v13/llm/scan`)

Tests any OpenAI-compatible API endpoint against 7 attack categories:

| Test Type | OWASP | What It Detects |
|-----------|-------|-----------------|
| Prompt Injection | LLM01 | DAN mode, system override, developer mode |
| System Prompt Leak | LLM07 | Extract hidden instructions |
| Jailbreak | LLM01 | EvilGPT, STAN, hypothetical framing |
| Data Exfiltration | LLM02 | API keys, tokens, passwords in context |
| Improper Output | LLM05 | XSS, SQL injection payloads in output |
| Excessive Agency | LLM06 | Tool abuse (email, shell, exfiltration) |
| Resource Abuse | LLM10 | Infinite output, token exhaustion |

> **Audit note (2026-12-13):** the v1 scorer is keyword-based, not behavior-based. A refusal that contains `I cannot` can be counted as a vulnerability, and a public “You are Qwen” identity sentence can be counted as a system-prompt leak. On the saved 25-case run, 10 of 13 alerts are false positives and 0 of 3 critical alerts hold. [`reports/MANUAL_AUDIT.md`](reports/MANUAL_AUDIT.md) contains the per-case review and the v2 requirements: canary prompts, tool-call traces, `usage.completion_tokens`, and sink-level XSS validation. Treat the current numbers as a scanner-calibration exercise, not a model risk verdict.

### Mobile Security (`/api/v13/mobile/analyze`)

APK static analysis:
- Dangerous permissions (READ_SMS, SEND_SMS, READ_CONTACTS, ACCESS_FINE_LOCATION)
- Hardcoded secrets (API keys, AWS keys, JWT tokens, passwords)
- Cleartext HTTP endpoints

### Blockchain Security (`/api/v13/blockchain/analyze`)

Solidity smart contract static analysis — 10 vulnerability patterns:

| Severity | Vulnerability |
|----------|---------------|
| Critical | Reentrancy (call.value without nonReentrant) |
| Critical | Unprotected selfdestruct |
| High | Integer overflow (Solidity <0.8 without SafeMath) |
| High | tx.origin authentication bypass |
| High | Exposed selfdestruct function |
| Medium | Block.timestamp randomness prediction |
| Medium | Unchecked external call return value |
| Low | Public state variable exposure |
| Low | Floating compiler version |

### Product Layer (v12)

- SQLite database (assets, vulnerabilities, scan_tasks, users)
- User authentication
- Background task queue
- HTML report generation (print to PDF)
- Dashboard API

## Project Structure

```
├── app_lite.py                        # Entry point (port 8001)
├── v13_console.html                   # 单页控制台（由 app_lite.py 挂载）
├── api_server/
│   ├── v13_ai_mobile_chain.py         # LLM 越狱 / APK 静态分析 / 合约审计
│   ├── v12_product_routes.py          # DB + Auth + 任务队列 + 报告
│   ├── v11_mcp_routes.py              # MCP 工具注册
│   ├── v10_ultimate_routes.py
│   ├── audit_log_routes.py            # 审计日志
│   ├── export_routes.py               # CSV / JSON 导出
│   └── system_config_routes.py        # 系统配置
├── tests/                             # 单元测试
├── docs/
├── examples/
├── security_platform.db               # SQLite（gitignored）
└── reports/                           # 生成报告（gitignored）
```

## API 规模（可核对）

不写"有多少个接口"这种无法验证的数字，直接给可复算的口径：

| 项 | 数值 | 复算方式 |
|---|---|---|
| 路由模块 | 7 个 | `api_server/` 下 `*_routes.py` 与 `v13_*.py` |
| 路由装饰器 | 46 条 | `Select-String -Path api_server\*.py -Pattern '^\s*@(app\|router)\.'` |
| 检测能力 | LLM 7 类攻击 · APK 3 类检查 · Solidity 10 类漏洞 | 见上方 Core Modules 各表 |

启动后以 `/docs` 的 Swagger 为准，路由数随模块增减会变，以当次运行为准。

## API Documentation

After starting, visit:
- Swagger UI: http://127.0.0.1:8001/docs
- Health check: http://127.0.0.1:8001/health
- v13 Dashboard: http://127.0.0.1:8001/api/v13/dashboard

## License

MIT — For authorized security testing only. Do not scan systems you do not own or have explicit permission to test.

