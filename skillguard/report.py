"""Render findings as submission-ready reports.

Two shapes:

* ``render_inventory`` - one-page overview of a full scan, for triage.
* ``render_vulnerability`` - one finding, as a single vulnerability report in
  the five-part shape that SRC platforms actually accept: title, scope,
  reproduction, evidence, remediation.

Why one finding per report: SRC platforms pay per accepted vulnerability and
explicitly forbid bundling several issues into one submission (and forbid
splitting one issue into many). The inventory is for you; the single report is
for the platform.
"""

from datetime import date
from .models import Finding, ScanResult

SEVERITY_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}

# Canonical vulnerability names, phrased the way an SRC report title reads.
VULN_NAME = {
    "SG-CRED-001": "凭据文件未授权读取",
    "SG-CRED-002": "敏感环境变量批量读取",
    "SG-EXEC-001": "动态代码执行",
    "SG-EXEC-002": "远程脚本管道执行",
    "SG-EXEC-003": "不安全反序列化",
    "SG-OBF-001": "编码载荷隐蔽执行",
    "SG-OBF-002": "内嵌编码载荷",
    "SG-OBF-003": "不可见字符注入",
    "SG-INJ-001": "提示注入",
    "SG-INJ-002": "注释隐藏指令注入",
    "SG-EXFIL-001": "本地数据外传",
    "SG-EXFIL-002": "出站目标不可控",
    "SG-RECON-001": "主机指纹采集",
    "SG-PERSIST-001": "持久化驻留",
    "SG-SUPPLY-001": "依赖来源不可控",
    "SG-PERM-001": "权限声明过宽",
}

CATEGORY_CN = {
    "credential_access": "凭据访问",
    "code_execution": "代码/命令执行",
    "obfuscation": "代码混淆",
    "prompt_injection": "提示注入",
    "exfiltration": "数据外传",
    "reconnaissance": "信息收集",
    "persistence": "持久化",
    "supply_chain": "供应链",
    "excessive_agency": "权限越界",
}


def render_inventory(result: ScanResult) -> str:
    c = result.counts()
    lines = [
        f"# SkillGuard 扫描清单",
        "",
        f"- 目标：`{result.target}`",
        f"- 扫描文件：{result.files_scanned}",
        f"- 判定：**{result.verdict}**（置信度 {result.score}）",
        f"- 分布：严重 {c.get('critical',0)} / 高危 {c.get('high',0)} / 中危 {c.get('medium',0)} / 低危 {c.get('low',0)}",
        "",
        "| # | 等级 | 规则 | 文件:行 | 标题 |",
        "|---|---|---|---|---|",
    ]
    for i, f in enumerate(result.findings, 1):
        lines.append(f"| {i} | {SEVERITY_CN.get(f.severity, f.severity)} | {f.rule_id} | `{f.file}:{f.line}` | {f.title} |")
    if not result.findings:
        lines.append("| - | - | - | - | 未发现匹配项 |")
    if result.errors:
        lines += ["", "## 扫描异常", ""] + [f"- {e}" for e in result.errors]
    return "\n".join(lines) + "\n"


def render_vulnerability(result: ScanResult, finding: Finding, meta: dict | None = None) -> str:
    meta = meta or {}
    vendor = meta.get("vendor", "<厂商名>")
    product = meta.get("product", "<产品名>")
    version = meta.get("version", "<版本>")
    tester = meta.get("tester", "<提交人>")
    today = meta.get("date", date.today().isoformat())
    category = CATEGORY_CN.get(finding.category, finding.category)
    sev = SEVERITY_CN.get(finding.severity, finding.severity)

    vuln_name = VULN_NAME.get(finding.rule_id, finding.title)
    title = f"{vendor} {product} 存在{vuln_name}漏洞"
    lines = [
        f"# {title}",
        "",
        f"- **漏洞类型**：{category}（{finding.rule_id}）",
        f"- **危害等级**：{sev}",
        f"- **影响版本**：{version}",
        f"- **发现方式**：SkillGuard 静态检测 + 人工复核",
        f"- **提交日期**：{today}",
        f"- **提交人**：{tester}",
        "",
        "## 一、漏洞描述",
        "",
        f"检测点：{finding.title}。",
        "",
        finding.description,
        "",
        f"具体位置：`{finding.file}` 第 {finding.line} 行。",
        "",
        "## 二、影响范围",
        "",
        _impact_text(finding),
        "",
        "## 三、复现步骤",
        "",
        "1. 获取上述版本的技能包，解压至本地目录。",
        f"2. 打开 `{finding.file}`，定位到第 {finding.line} 行，确认存在如下代码/文本：",
        "",
        "   ```",
        f"   {_indent(finding.evidence)}",
        "   ```",
        "",
        "3. 按技能声明的方式加载该技能（`skill install` 或等价操作），使上述逻辑进入执行路径。",
        "4. 触发技能的主流程，观察第 2 步所述行为是否发生。",
        "",
        "> 若需在真实目标上验证，务必先取得厂商书面授权，并严格限定在授权域名、IP 与时间窗口内。",
        "",
        "## 四、证据",
        "",
        f"- 文件：`{finding.file}`",
        f"- 行号：{finding.line}",
        f"- 命中内容：",
        "",
        "  ```",
        f"  {_indent(finding.evidence)}",
        "  ```",
        "",
        f"- 规则依据：{finding.rule_id} / {finding.category}",
        f"- 检测置信度（整体）：{result.score}",
        "",
        "## 五、修复建议",
        "",
        finding.remediation,
        "",
        "---",
        "",
        "*本报告由 SkillGuard 自动生成初稿，已人工确认代码位置与语义。提交前请补充实际环境影响与截图证据。*",
    ]
    return "\n".join(lines) + "\n"


def _impact_text(f: Finding) -> str:
    by_cat = {
        "credential_access": "可读取宿主机上的私钥、云凭据或浏览器会话，进而横向获取用户在其他系统中的身份，影响范围超出技能本身。",
        "code_execution": "攻击者可借技能输入通道执行任意命令或代码，获得与运行该技能的用户同等的系统权限。",
        "obfuscation": "恶意载荷以编码或不可见字符形式存在，常规代码评审与文本审查无法识别，可绕过上架审核。",
        "prompt_injection": "模型会执行用户不可见的指令，导致行为偏离用户意图，可能诱发后续的数据读取或外发动作。",
        "exfiltration": "本地文件、环境变量或对话内容可被发送至外部地址，造成数据泄露且难以从界面察觉。",
        "reconnaissance": "可采集用户名、主机名、网络配置等信息，为后续针对性攻击提供前置情报。",
        "persistence": "代码在技能生命周期结束后仍持续运行，用户卸载技能也无法终止其行为。",
        "supply_chain": "依赖内容可被第三方随时替换，等同于将执行权限交给不受控的外部主体。",
        "excessive_agency": "技能申请了远超功能所需的权限，一旦被恶意指令利用，影响面从单一功能扩展到整个宿主环境。",
    }
    return by_cat.get(f.category, "该问题可导致技能行为超出用户预期，具体影响需结合实际调用链评估。")


def _indent(text: str) -> str:
    return "\n".join("   " + ln for ln in text.splitlines())
