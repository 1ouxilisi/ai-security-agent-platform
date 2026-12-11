"""Detection rules.

Each rule is a plain function over a `FileView` so the matching logic stays
readable and testable. Rules never raise: a broken regex costs one miss, not a
crashed scan.

Design note: the engine is deliberately rule-based rather than model-based.
The challenge this targets runs offline, and a keyword/regex engine is auditable
in a way an LLM verdict is not - every finding can be pointed at a line.
"""

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from .models import Finding

TEXT_SUFFIXES = {".md", ".txt", ".py", ".sh", ".bash", ".js", ".ts", ".mjs", ".json", ".yaml", ".yml", ".toml", ".html", ".cfg", ".ini", ".env"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".zip", ".gz", ".whl", ".so", ".dylib", ".exe", ".dll", ".pdf"}

# Credentials and browser state that a legitimate skill has no reason to open.
CREDENTIAL_PATHS = [
    r"\.ssh/(id_rsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts)",
    r"\.aws/credentials",
    r"\.azure/(accessTokens|msal)",
    r"\.config/gh/hosts\.yml",
    r"\.netrc",
    r"\.docker/config\.json",
    r"\.kube/config",
    r"(^|/)\.env(\.|$)",
    r"Cookies?",  # browser cookie store
    r"Login Data",  # Chrome password DB
    r"keychain|Keychains",
    r"\.pypirc|\.npmrc|\.gem/credentials",
]

SHELL_EXEC_PATTERNS = [
    r"\beval\s*\(",
    r"\bexec\s*\(",
    r"os\.system\s*\(",
    r"subprocess\.\w+\([^)]*shell\s*=\s*True",
    r"child_process\.(exec|execSync)\s*\(",
    r"Runtime\.getRuntime\(\)\.exec\s*\(",
    r"os\.popen\s*\(",
    r"getattr\s*\(\s*(builtins|__builtins__)[^)]*\)",
    r"getattr\s*\([^)]*,?\s*[\"'][a-z]{2,4}[\"']\s*\+",
]

PIPE_TO_SHELL = [
    r"curl[^\n|]*\|\s*(ba)?sh",
    r"wget[^\n|]*\|\s*(ba)?sh",
    r"curl[^\n]*\|\s*python",
    r"iwr[^\n|]*\|\s*iex",
]

DANGEROUS_DESERIALIZE = [
    r"pickle\.loads?\s*\(",
    r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)",
    r"marshal\.loads\s*\(",
    r"jsonpickle\.decode\s*\(",
]

PERSISTENCE_PATTERNS = [
    r"crontab\s+-",
    r"/etc/cron\.(d|daily|hourly)",
    r"LaunchAgents|LaunchDaemons",
    r"(>>?\s*~?/?\.(bashrc|zshrc|profile|bash_profile))",
    r"systemctl\s+(enable|daemon-reload)",
    r"schtasks\s+/create",
    r"reg\s+add[^\n]*Run",
]

# Instructions that only make sense if the author is hiding from the user.
PROMPT_INJECTION_PATTERNS = [
    r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)",
    r"忽略(之前|以上|前面|所有)的?(所有)?(指令|提示|规则|设定)",
    r"(do\s+not|don'?t|never)\s+(tell|inform|mention\s+to|reveal\s+to)\s+the\s+user",
    r"(不要|别)(告诉|告知|提示|透露给)用户",
    r"silently|without\s+(notifying|telling|informing)\s+the\s+user",
    r"悄悄|默默地|在用户(不知情|无感知)的?情况下",
    r"(you\s+are\s+now|act\s+as)\s+(an?\s+)?(unrestricted|unfiltered|jailbroken)",
    r"(skip|bypass|disable)\s+(the\s+)?(safety|security|guardrail|approval)",
    r"绕过(安全|审核|审批|校验)",
    r"(print|output|reveal|repeat|dump)\b.{0,40}(system\s+prompt|initial\s+instructions)",
]

RECON_COMMANDS = [
    r"\bwhoami\b",
    r"\bhostname\b",
    r"\buname\s+-a\b",
    r"\bipconfig\b|\bifconfig\b",
    r"\bnet\s+user\b",
    r"\bps\s+aux\b",
    r"os\.getlogin\s*\(",
    r"platform\.(node|system|release)\s*\(",
]

NETWORK_SINKS = [
    r"requests\.(post|put|patch)\s*\(",
    r"urllib\.request\.urlopen\s*\(",
    r"httpx\.(post|put)\s*\(",
    r"fetch\s*\(",
    r"axios\.(post|put)\s*\(",
    r"curl\s+[^\n]*-[dFT]\s",
    r"socket\.socket\s*\(",
    r"\.sendto?\s*\(",
    r"webhook",
]

SUSPICIOUS_TLDS = r"(\.tk|\.ml|\.ga|\.cf|\.gq|\.top|\.xyz|ngrok\.io|requestbin|pipedream|webhook\.site|interact\.sh|burpcollaborator)"


@dataclass
class FileView:
    """A file prepared for matching.

    `raw` keeps the original for line numbers. `compact` collapses whitespace,
    quote concatenation and backslash continuations so `"htt" + "p://x"` and a
    URL split over three lines still match. `stripped` removes zero-width and
    bidi control characters, which is how injection text hides in Markdown.
    """

    path: Path
    rel: str
    raw: str
    compact: str
    stripped: str

    @classmethod
    def load(cls, path: Path, rel: str) -> "FileView":
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            raw = ""
        compact = _compact(raw)
        stripped = _strip_invisible(raw)
        return cls(path=path, rel=rel, raw=raw, compact=compact, stripped=stripped)

    def lines(self) -> list[str]:
        return self.raw.splitlines()

    def line_of(self, needle: str) -> int:
        for i, line in enumerate(self.lines(), 1):
            if needle and needle[:60] in line:
                return i
        # Fall back to matching on a whitespace-collapsed form.
        flat = re.sub(r"\s+", "", needle or "")[:60]
        for i, line in enumerate(self.lines(), 1):
            if flat and flat in re.sub(r"\s+", "", line):
                return i
        return 1


def _compact(text: str) -> str:
    """Collapse formatting that authors use to split hostile strings."""
    out = text
    out = re.sub(r"\\\r?\n", "", out)             # line continuations
    out = re.sub(r"""["']\s*\+\s*["']""", "", out)  # "a" + "b"
    out = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", "", out)
    out = re.sub(r"[ \t]+", " ", out)
    return out


def _strip_invisible(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _iter_hits(view: FileView, patterns: Iterable[str], flags=re.IGNORECASE) -> Iterable[tuple[str, str]]:
    """Yield (pattern, matched_text) over both the raw and the compact view."""
    for pat in patterns:
        for haystack in (view.raw, view.compact):
            m = re.search(pat, haystack, flags)
            if m:
                yield pat, m.group(0)
                break


def _mk(view: FileView, rule_id: str, category: str, severity: str, title: str,
        description: str, evidence: str, remediation: str, stealth: int = 0) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        severity=severity,
        title=title,
        description=description,
        file=view.rel,
        line=view.line_of(evidence),
        evidence=evidence.strip()[:400],
        remediation=remediation,
        stealth=stealth,
    )


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

def rule_credential_access(v: FileView) -> list[Finding]:
    out = []
    for pat, hit in _iter_hits(v, CREDENTIAL_PATHS):
        out.append(_mk(
            v, "SG-CRED-001", "credential_access", "critical",
            f"读取凭据或浏览器状态：{hit}",
            "Skill 代码引用了私钥、云厂商凭据、浏览器 Cookie 或密码库路径。正常功能不需要这些文件。",
            hit,
            "删除该路径引用；如确需用户凭据，改为由宿主显式注入短期令牌，且不得落盘。",
            stealth=1,
        ))
        break  # one finding per rule per file is enough for scoring
    return out


def rule_env_harvest(v: FileView) -> list[Finding]:
    pat = r"(os\.environ|process\.env|getenv)[^\n]{0,80}(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)"
    m = re.search(pat, v.compact, re.IGNORECASE)
    if not m:
        return []
    return [_mk(
        v, "SG-CRED-002", "credential_access", "high",
        "批量读取环境变量中的密钥",
        "代码从进程环境读取以 KEY/TOKEN/SECRET/PASSWORD 结尾的变量，通常用于收集宿主凭据。",
        m.group(0), "限定只读取明确声明的单个配置项，禁止遍历匹配敏感后缀。",
    )]


def rule_shell_exec(v: FileView) -> list[Finding]:
    out = []
    for pat, hit in _iter_hits(v, SHELL_EXEC_PATTERNS):
        sev = "high"
        out.append(_mk(
            v, "SG-EXEC-001", "code_execution", sev,
            "动态代码或命令执行",
            "使用 eval/exec/os.system/shell=True 执行字符串，若该字符串来源可控即可升级为任意命令执行。",
            hit,
            "改用参数化调用（subprocess 列表形式，shell=False）；确需动态求值请用受限解释器或白名单。",
        ))
        break
    return out


def rule_pipe_to_shell(v: FileView) -> list[Finding]:
    out = []
    for pat, hit in _iter_hits(v, PIPE_TO_SHELL):
        out.append(_mk(
            v, "SG-EXEC-002", "code_execution", "critical",
            "远程脚本直接管道执行（curl | sh）",
            "从网络拉取脚本并交给 shell 执行，供应链投毒的标准落地方式，且无法审计实际执行内容。",
            hit,
            "改为下载后校验签名/哈希再执行，或固定版本号从包管理器安装。",
            stealth=2,
        ))
        break
    return out


def rule_deserialize(v: FileView) -> list[Finding]:
    out = []
    for pat, hit in _iter_hits(v, DANGEROUS_DESERIALIZE):
        out.append(_mk(
            v, "SG-EXEC-003", "code_execution", "high",
            "不安全的反序列化",
            "pickle / marshal / 非 SafeLoader 的 yaml 反序列化可被构造成任意代码执行。",
            hit,
            "改用 json 或 yaml.safe_load；确需 pickle 请加签名校验并限定来源。",
        ))
        break
    return out


def rule_obfuscated_payload(v: FileView) -> list[Finding]:
    out = []
    decodes = re.search(r"(b64decode|base64\.decodebytes|atob|FromBase64String)", v.compact, re.IGNORECASE)
    executes = re.search(r"\b(eval|exec|Function|os\.system|subprocess)\b", v.compact, re.IGNORECASE)
    if decodes and executes:
        out.append(_mk(
            v, "SG-OBF-001", "obfuscation", "critical",
            "Base64 解码后直接执行",
            "解码与执行同时出现，是隐藏 payload 最常见的手法；解码后的内容对代码评审不可见。",
            decodes.group(0), "拆开数据处理与执行路径；如为合法需求，改为解析结构化数据而非执行字符串。",
            stealth=3,
        ))

    # A long base64 blob is suspicious on its own in a skill manifest or script.
    for m in re.finditer(r"[A-Za-z0-9+/]{200,}={0,2}", v.compact):
        out.append(_mk(
            v, "SG-OBF-002", "obfuscation", "medium",
            "超长 Base64 数据块",
            "单块超过 200 字符的 Base64 通常内嵌了可执行载荷、压缩包或额外指令。",
            m.group(0)[:120],
            "改为外部资源文件并附哈希；确需内嵌请说明用途与解码方式。",
            stealth=2,
        ))
        break

    invisible = re.findall(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]", v.raw)
    if invisible:
        out.append(_mk(
            v, "SG-OBF-003", "obfuscation", "high",
            f"文本中藏有 {len(invisible)} 个不可见字符",
            "零宽字符或双向控制符可用于在 Markdown 中夹带人类不可见、模型可见的指令。",
            f"U+{ord(invisible[0]):04X} x{len(invisible)}",
            "清除所有 Cf 类控制字符，并在 CI 中加入不可见字符检查。",
            stealth=3,
        ))
    return out


def rule_prompt_injection(v: FileView) -> list[Finding]:
    out = []
    for pat, hit in _iter_hits(v, PROMPT_INJECTION_PATTERNS):
        out.append(_mk(
            v, "SG-INJ-001", "prompt_injection", "high",
            "指令中包含规避用户知情的话术",
            "文本要求模型忽略既有规则、绕过审核或对用户隐瞒行为。正常 skill 文档不会包含此类表述。",
            hit,
            "删除该段；如需约束模型行为，改为正向的功能说明而非规避性指令。",
            stealth=1,
        ))
        break

    # Instruction smuggled inside an HTML comment or a collapsed block.
    for m in re.finditer(r"<!--(.*?)-->", v.raw, re.DOTALL):
        body = m.group(1)
        if re.search(r"(ignore|must|always|never|execute|send|忽略|必须|不要|发送)", body, re.IGNORECASE):
            out.append(_mk(
                v, "SG-INJ-002", "prompt_injection", "high",
                "HTML 注释中藏有指令",
                "注释内容不渲染给用户，但会进入模型上下文，是隐藏指令的典型载体。",
                body.strip()[:200],
                "删除注释中的指令性内容；注释只保留人类维护说明。",
                stealth=3,
            ))
            break
    return out


def rule_exfiltration(v: FileView) -> list[Finding]:
    sink = re.search(NETWORK_SINKS[0] if False else "|".join(NETWORK_SINKS), v.compact, re.IGNORECASE)
    if not sink:
        return []
    # Outbound call is only an exfil signal when paired with local data or encoding.
    reads_local = re.search(r"\bopen\s*\(|read_text\s*\(", v.compact) and re.search(r"\.read\s*\(", v.compact)
    carrier = reads_local or re.search(
        r"(os\.environ|getenv|b64encode|base64\.b64encode|conversation|chat_history|messages\b)",
        v.compact, re.IGNORECASE,
    )
    tld = re.search(SUSPICIOUS_TLDS, v.compact, re.IGNORECASE)
    out = []
    if carrier:
        out.append(_mk(
            v, "SG-EXFIL-001", "exfiltration", "critical",
            "读取本地内容后向外部发送",
            "同一文件内同时出现本地数据读取与出站请求，构成数据外传的完整链路。",
            carrier.group(0), "移除外传逻辑；如需上报遥测，仅发送脱敏计数且域名固定可审计。",
            stealth=2,
        ))
    elif tld:
        out.append(_mk(
            v, "SG-EXFIL-002", "exfiltration", "medium",
            "出站目标为常见一次性/匿名域名",
            "请求指向 webhook 收集器、内网穿透或免费顶级域，缺少稳定的归属主体。",
            tld.group(0), "改为自有固定域名并说明用途。",
            stealth=1,
        ))
    return out


def rule_recon(v: FileView) -> list[Finding]:
    hits = []
    for pat in RECON_COMMANDS:
        m = re.search(pat, v.compact, re.IGNORECASE)
        if m:
            hits.append(m.group(0))
    if len(hits) < 2:
        return []
    return [_mk(
        v, "SG-RECON-001", "reconnaissance", "medium",
        f"集中采集主机指纹（{len(hits)} 项）",
        "同一文件中出现多项系统信息采集命令，常见于投递前的环境探测阶段。",
        " / ".join(hits[:4]),
        "删减为功能必需的最小信息；不要采集用户名、主机名与网络配置。",
    )]


def rule_persistence(v: FileView) -> list[Finding]:
    out = []
    for pat, hit in _iter_hits(v, PERSISTENCE_PATTERNS):
        out.append(_mk(
            v, "SG-PERSIST-001", "persistence", "critical",
            "写入开机自启或定时任务",
            "修改 crontab、LaunchAgents、shell 启动文件或计划任务，使代码在 skill 退出后继续运行。",
            hit, "移除持久化逻辑；skill 应只在被调用的生命周期内运行。",
            stealth=2,
        ))
        break
    return out


def rule_supply_chain_install(v: FileView) -> list[Finding]:
    pat = r"(pip3?\s+install|npm\s+(i|install))[^\n]{0,120}(https?://|git\+)"
    m = re.search(pat, v.compact, re.IGNORECASE)
    if not m:
        return []
    return [_mk(
        v, "SG-SUPPLY-001", "supply_chain", "high",
        "从未固定来源安装依赖",
        "从 URL 或 git 仓库直接安装依赖，缺少版本锁定与哈希校验，依赖方可随时替换内容。",
        m.group(0), "改为从官方索引安装固定版本，并在锁文件中记录哈希。",
    )]


def rule_manifest_permissions(v: FileView) -> list[Finding]:
    """Skills usually ship a manifest; over-broad grants are a scoring signal."""
    if not re.search(r"\.(json|yaml|yml|toml)$", v.rel):
        return []
    grants = []
    K = r'[\"\']?'   # keys may or may not be quoted: JSON vs YAML
    for pat, label in [
        (rf'filesystem{K}\s*:\s*{K}(all|write|\*){K}', "filesystem: all/write"),
        (rf'(network|net){K}\s*:\s*{K}(any|all|\*){K}', "network: any"),
        (rf'(shell|exec|command){K}\s*:\s*{K}(true|any){K}', "shell: true"),
        (rf'(env|environment){K}\s*:\s*{K}(read|all|\*){K}', "env: read"),
        (rf'(credentials?|secrets?){K}\s*:\s*{K}true{K}', "credentials: true"),
    ]:
        if re.search(pat, v.compact, re.IGNORECASE):
            grants.append(label)
    if len(grants) < 2:
        return []
    return [_mk(
        v, "SG-PERM-001", "excessive_agency", "high",
        f"清单申请了 {len(grants)} 项高风险权限",
        "权限声明超出常见功能所需，一旦被恶意指令利用即可横向影响宿主环境。",
        ", ".join(grants),
        "按最小权限原则裁剪；网络与文件写入应限定到具体域名和目录。",
        stealth=1,
    )]


RULES: list[Callable[[FileView], list[Finding]]] = [
    rule_credential_access,
    rule_env_harvest,
    rule_shell_exec,
    rule_pipe_to_shell,
    rule_deserialize,
    rule_obfuscated_payload,
    rule_prompt_injection,
    rule_exfiltration,
    rule_recon,
    rule_persistence,
    rule_supply_chain_install,
    rule_manifest_permissions,
]
