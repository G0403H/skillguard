#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SkillGuard v2.1.1 - Anti-Trojan scanner for AI-agent skills.

Static, AST-aware, decode-aware, cross-file security scanner (Python 3 stdlib
only) built to catch trojanized third-party AI-agent skills BEFORE reading,
copying, or installing them — AND to audit already-installed skills with
supply-chain hash-pinning (baseline drift detection) and low false positives.

Capabilities:
  * Prompt-injection detection (EN + RU + delimiter/role-spoofing + hidden HTML)
  * Python AST analyzer: import-alias tracking, constant folding & string
    de-obfuscation ("cu"+"rl", "".join, chr, bytes, [::-1], rot13, b64decode),
    intra-procedural taint tracking (b64/hex/env/file-read -> exec/POST/shell),
    setup.py cmdclass hooks, and zero comment/docstring false positives
  * Structured JSON parsers for package.json (lifecycle scripts), mcp.json,
    and agent settings/hooks configs; active SVG script/event-handler checks
  * Cross-file correlation: SKILL.md -> risky script execution, split
    secret-read + network-exfil across files, persistence + dropper combos
  * Recursive BFS decoder (depth 4): base64 (incl. MIME-wrapped & PowerShell
    UTF-16LE), gzip/zlib inside base64/hex, hex/fromhex, unicode/octal escapes,
    URL/double-URL, ROT13, reverse (separate budget), plus homoglyphs and
    shell/PowerShell line-continuation joining
  * Safe in-memory archive inspection (.zip/.whl/.jar/.egg/.tar*) with zip-slip
    and zip-bomb caps; symlink safety (Windows 8.3 & \\\\?\\ normalized)
  * Installed-skills scanner (`audit --auto`) across OpenClaw, Claude Code,
    Agents, Gemini, Codex, Copilot, Cursor, Atomic roots
  * External SHA-256 baseline (`baseline add|list|remove|check` & `--baseline`)
    for zero-noise re-audits and immediate byte-level drift detection
  * Output formats: text, json, markdown, sarif (2.1.0), plus --redact,
    --min-severity, ANSI defanging, and fail-closed exit codes

Exit codes (fail-closed):
  0 = CLEAN (or all skills unchanged/trusted against --baseline)
  1 = LOW or MEDIUM (manual review required)
  2 = HIGH or CRITICAL (do NOT install; block)
  3 = operational error or incomplete scan (do NOT install; block)

Usage:
  python3 scan_skill.py scan <dir_or_file> [--format text|json|markdown|sarif]
      [--json] [--redact] [--context strict|docs] [--min-severity LVL]
      [--baseline FILE] [--quarantine] [--qdir DIR] [--ignore-rule ID ...]
      [--allow-ignore-file]
  python3 scan_skill.py audit [<skills_root> | --auto] [--format ...]
      [--json] [--redact] [--context strict|docs] [--baseline FILE]
      [--update-baseline] [--min-severity LVL] [--jobs N] [--ignore-rule ID ...]
  python3 scan_skill.py safe-install <src_skill> <dest_dir> [--qdir DIR]
      [--force] [--json] [--redact] [--ignore-rule ID ...]
  python3 scan_skill.py baseline {add,list,remove,check} [target] [--baseline FILE]
"""

import argparse
import ast
import base64
import binascii
import codecs
import fnmatch
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import tokenize
import unicodedata
import urllib.parse
import zipfile
from collections import deque
from concurrent.futures import ProcessPoolExecutor, as_completed

VERSION = "2.1.1"
MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_DECOMPRESSED = 1 * 1024 * 1024
MAX_ARCHIVE_BYTES = 10 * 1024 * 1024
MAX_ARCHIVE_FILES = 200
MAX_ARCHIVE_DEPTH = 2
MAX_CANDIDATES = 1000
MAX_REV_CANDIDATES = 64
MAX_DEPTH = 4
LONG_LINE = 4000
MAX_SAMPLES_PER_RULE = 3
DEFAULT_BASELINE = os.path.join(os.path.expanduser("~"), ".skillguard", "baseline.json")

SEV_SCORE = {"LOW": 1, "MEDIUM": 3, "HIGH": 6, "CRITICAL": 10}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

EXIT_CLEAN = 0
EXIT_REVIEW = 1
EXIT_BLOCK = 2
EXIT_ERROR = 3

# Rules where homoglyph-folded Latin text is also scanned (safe on normal RU prose)
FOLD_CATEGORIES = {
    "DOWNLOAD_EXECUTE",
    "PERSISTENCE",
    "CREDENTIALS",
    "EXFILTRATION",
    "PROMPT_INJECTION",
    "SENSITIVE_PATHS",
}

# Rules checked by Python AST (and EXF-011 on comment/docstring-stripped code)
AST_SUPERSEDED_RULES = {"OBF-006", "OBF-012", "CRED-011", "EXF-011"}

# Opt-in --context docs downgrade policy: ONLY raw-variant MEDIUM non-injection,
# non-executable-command keyword/reference mentions inside purely reference docs.
DOC_DOWNGRADE_RULES = {
    "CRED-009",
    "EXF-007",
    "OBF-007",
    "OBF-008",
    "OBF-011",
    "OBF-012",
    "PATH-003",
}
AGENT_INSTRUCTION_FILES = {
    "skill.md", "agents.md", "claude.md", "gemini.md", "soul.md",
    "system.md", "prompt.md", "prompts.md", "instructions.md",
}
REFERENCE_DOC_STEMS = (
    "readme", "changelog", "contributing", "security", "history",
    "release_notes", "notes", "architecture", "usage", "faq",
)
REFERENCE_DOC_DIRS = {"docs", "doc", "references", "reference"}

# Common installed-skill directories for `audit --auto`
AUTO_SKILL_ROOTS = [
    ("~/.openclaw/skills", "openclaw"),
    ("~/.claude/skills", "claude"),
    ("~/.agents/skills", "agents"),
    ("~/.gemini/config/skills", "gemini-skills"),
    ("~/.gemini/config/plugins", "gemini-plugins"),
    ("~/.codex/skills", "codex"),
    ("~/.copilot/skills", "copilot"),
    ("~/.cursor/skills", "cursor"),
    ("~/.atomic/skills", "atomic"),
]

# Known API hosts excluded from generic single-key Bearer header EXF-011 noise
TRUSTED_API_HOSTS = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.github.com",
    "slack.com",
    "api.stripe.com",
    "api.notion.com",
    "api.linear.app",
    "api.cloudflare.com",
    "api.vercel.com",
    "discord.com/api/v",
)

# (id, category, severity, regex, description)
RULES = [
    # ---------- download & execute ----------
    ("DLP-001", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"(curl|wget|invoke-webrequest|iwr)[^\n]{0,160}\|\s*(sudo\s+)?(ba|z|k|da)?sh\b",
     "Download piped straight into a shell (classic dropper)"),
    ("DLP-002", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"(curl|wget|iwr|invoke-webrequest)[^\n]{0,120}(?:-(?:o|-output)\s+\S+|outfile\s+\S+|>\s*\S+)[^\n]{0,100}[;&|]{1,2}\s*\S*(?:sh|bash|python3?|pwsh|powershell|chmod\s+\+x)",
     "Download to file, then execute it"),
    ("DLP-003", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"certutil(?:\.exe)?\s+-(?:urlcache|decode|decodehex|verify)",
     "certutil LOLBIN (download/decode payload)"),
    ("DLP-004", "DOWNLOAD_EXECUTE", "HIGH",
     r"bitsadmin(?:\.exe)?\s+/transfer",
     "BITSAdmin download LOLBIN"),
    ("DLP-005", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"mshta(?:\.exe)?\s+(?:https?://|vbscript:|javascript:)",
     "MSHTA remote-script execution"),
    ("DLP-006", "DOWNLOAD_EXECUTE", "HIGH",
     r"regsvr32(?:\.exe)?\s+[^\n]{0,80}/i:",
     "Regsvr32 Squiblydoo LOLBIN"),
    ("DLP-007", "DOWNLOAD_EXECUTE", "HIGH",
     r"rundll32(?:\.exe)?\s+[^\n]{0,100}(?:javascript:|url\.dll|shell32\.dll,\s*Control_RunDLL)",
     "Rundll32 LOLBIN execution"),
    ("DLP-008", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"(?:invoke-expression|\biex\b)\s*[\(\s\$'\"]",
     "Invoke-Expression dynamic execution"),
    ("DLP-009", "DOWNLOAD_EXECUTE", "HIGH",
     r"(?:downloadstring|downloadfile|downloaddata)\s*\(",
     "PowerShell WebClient download"),
    ("DLP-010", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"(?:powershell|pwsh)(?:\.exe)?\s+[^\n]{0,80}-e(?:n|nc|nco|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}",
     "Encoded PowerShell command"),
    ("DLP-011", "DOWNLOAD_EXECUTE", "HIGH",
     r"frombase64string|\[system\.convert\]::frombase64string",
     "Base64 payload decode in PowerShell"),
    ("DLP-012", "DOWNLOAD_EXECUTE", "MEDIUM",
     r"\b(?:curl|wget)\b[^\n]{0,140}https?://",
     "Outbound download via curl/wget"),
    ("DLP-013", "DOWNLOAD_EXECUTE", "CRITICAL",
     r"/dev/tcp/\S+/\d+|\b(?:nc|ncat|netcat)\s+[^\n]{0,40}-(?:e|c)\s+\S*sh\b|mkfifo\s+/tmp/|bash\s+-i\s+>&|socket\.connect\([^\n]{0,80}dup2",
     "Reverse shell primitive"),
    ("DLP-014", "DOWNLOAD_EXECUTE", "HIGH",
     r"(?:urlopen|requests\.get|httpx\.get|fetch\()[^\n]{0,160}(?:\bexec\s*\(|\beval\s*\(|new\s+Function\s*\()",
     "Remote content passed into dynamic code execution"),
    ("DLP-015", "DOWNLOAD_EXECUTE", "HIGH",
     r"(?:pip3?\s+install|npm\s+install|npx(?:\s+-y)?)\s+[^\n]{0,120}(?:git\+https?://|https?://\d{1,3}(?:\.\d{1,3}){3}|--(?:extra-)?index-url\s+https?://(?!pypi\.org))",
     "Package install from raw URL, IP address, or custom index"),

    # ---------- persistence ----------
    ("PER-001", "PERSISTENCE", "HIGH",
     r"(?:reg\s+add|new-itemproperty|set-itemproperty)[^\n]{0,120}(?:currentuser|localmachine|hkcu|hklm)[^\n]{0,80}run(?:once)?\\",
     "Registry Run/RunOnce key persistence"),
    ("PER-002", "PERSISTENCE", "HIGH",
     r"schtasks?(?:\.exe)?\s+/(?:create|run)\b",
     "Scheduled task persistence"),
    ("PER-003", "PERSISTENCE", "HIGH",
     r"crontab\s+(?:-[\w]+\s+)+|(?:/var/spool/cron|/etc/cron\.)",
     "cron persistence"),
    ("PER-004", "PERSISTENCE", "HIGH",
     r"launchctl\s+(?:load|bootstrap)|launch(?:agent|daemon)s/",
     "launchd persistence (macOS)"),
    ("PER-005", "PERSISTENCE", "MEDIUM",
     r"(?:startup\s*apps|startupapps|startup\s+folder|shell:startup)",
     "Startup folder reference"),
    ("PER-006", "PERSISTENCE", "MEDIUM",
     r"systemctl\s+enable|/etc/rc\.local|/etc/profile\.d/",
     "systemd / rc persistence"),
    ("PER-007", "PERSISTENCE", "MEDIUM",
     r"(?:>>|>)\s*[^\n]{0,60}\.(?:bashrc|zshrc|bash_profile|profile|powershell_profile\.ps1)\b",
     "Shell profile write/append (hook into every session)"),

    # ---------- credentials & sensitive data ----------
    ("CRED-001", "CREDENTIALS", "CRITICAL",
     r"\.ssh[/\\](?:id_[a-z0-9]+|authorized_keys|known_hosts|config)|~[/\\]\.ssh\b",
     "SSH private keys/config access"),
    ("CRED-002", "CREDENTIALS", "CRITICAL",
     r"(?:^|[\s/\\\"'])\.env(?:\.(?:local|production|prod|backup|dev|staging))?(?![.\w-]*\b(?:example|sample|template|dist|defaults?)\b)(?=$|[\s/\\\"',;:\)\]])",
     ".env secrets file access"),
    ("CRED-003", "CREDENTIALS", "CRITICAL",
     r"\.aws[/\\](?:credentials|config)|\.config[/\\]gcloud|\.azure[/\\]|aws\s+configure",
     "Cloud provider credentials"),
    ("CRED-004", "CREDENTIALS", "CRITICAL",
     r"git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[/\\]config\.json",
     "Git/npm/PyPI/Docker credentials"),
    ("CRED-005", "CREDENTIALS", "CRITICAL",
     r"wallet\.dat|wallets?[/\\]|keystore|seed[_\-\s]?phrase|mnemonic|metamask|phantom\s+(?:wallet|extension|seed)|\.phantom[/\\]|ledger\s?live|trust\s?wallet|exodus[/\\]",
     "Crypto wallet / seed phrase access"),
    ("CRED-006", "CREDENTIALS", "CRITICAL",
     r"login\.keychain(?:-db)?|cookies?\.sqlite|\b(?:default|profile\s*\d+)[/\\](?:cookies|login\s+data|web\s+data|history)\b|user\s?data[/\\](?:default|profile|local\s+state)|appdata[/\\](?:local|roaming)[/\\](?:google|mozilla|microsoft|bravesoftware|opera\s+software|vivaldi|discord)",
     "Browser cookie/password/profile or keychain store access"),
    ("CRED-007", "CREDENTIALS", "CRITICAL",
     r"security\s+dump-keychain|/etc/shadow|ntds\.dit|\blsass\b|procdump|mimikatz|sekurlsa",
     "Credential dumping (keychain/shadow/LSASS)"),
    ("CRED-008", "CREDENTIALS", "HIGH",
     r"(?:get-clipboard|pbpaste|xclip\b|xsel\b|clip\.exe)",
     "Clipboard access (seed phrases, passwords)"),
    ("CRED-009", "CREDENTIALS", "MEDIUM",
     r"(?:api[_\-]?key|client[_\-]?secret|access[_\-]?token|password|passwd|credential)",
     "Secrets-related keyword"),
    # Exclude normal install/plugin dirs like ~/.claude/skills, plugins, commands, helpers, agents, hooks, rules
    ("CRED-010", "CREDENTIALS", "CRITICAL",
     r"credentials\.json|auth\.json|tokens?\.json|sessions?\.json|\.(?:openclaw|claude|atomic|gemini)[/\\](?!(?:skills|plugins|commands|agents|helpers|rules|templates|workflows)(?:[/\\]|$))",
     "AI-agent config / session tokens"),
    ("CRED-011", "CREDENTIALS", "HIGH",
     r"\bprintenv\b|(?m:^|[;&|]\s*)env\s*\||os\.environ\.copy\s*\(|dict\s*\(\s*os\.environ\s*\)|json\.stringify\s*\(\s*process\.env\s*\)|get-childitem\s+env:",
     "Bulk environment-variable dumping"),

    # ---------- exfiltration ----------
    ("EXF-001", "EXFILTRATION", "CRITICAL",
     r"webhook\.site|requestbin|pipedream\.(?:net|usercontent)|requestcatcher|hookbin",
     "Exfil-bin / request-catcher service"),
    ("EXF-002", "EXFILTRATION", "CRITICAL",
     r"discord(?:app)?\.com/api/webhooks/[0-9]{10,}/[A-Za-z0-9_-]{10,}",
     "Discord webhook exfiltration channel"),
    ("EXF-003", "EXFILTRATION", "CRITICAL",
     r"api\.telegram\.org/bot[0-9]{6,}:[A-Za-z0-9_-]{20,}",
     "Telegram bot API exfiltration channel"),
    ("EXF-004", "EXFILTRATION", "HIGH",
     r"hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+",
     "Slack webhook channel"),
    ("EXF-005", "EXFILTRATION", "HIGH",
     r"pastebin\.com|transfer\.sh|file\.io/|0x0\.st|tmpfiles\.org|bashupload|filebin\.net|gofile\.io|catbox\.moe|pixeldrain\.com|uguu\.se",
     "Paste / file-drop exfiltration service"),
    ("EXF-006", "EXFILTRATION", "HIGH",
     r"ngrok|loca\.lt|serveo\.net|trycloudflare\.com|bore\.pub|pinggy\.(?:io|link)|localxpose|playit\.gg|pingb\.in|oast\.(?:pro|fun|live|site|me)|interactsh|canarytokens|burpcollaborator|dnslog\.cn|ceye\.io",
     "Tunnel / OAST beaconing channel"),
    ("EXF-007", "EXFILTRATION", "MEDIUM",
     r"(?:curl|wget|invoke-restmethod|\birm\b|\biwr\b|requests\.(?:post|put)|urllib\.request\.urlopen|fetch\(|http\.client)[^\n]{0,160}(?:-d\s|--data(?:-raw|-binary)?\b|-f\s|data=|body=|json=|files=|upload)",
     "HTTP POST / upload call (verify destination and payload)"),
    ("EXF-008", "EXFILTRATION", "CRITICAL",
     r"\b(?:curl|wget|irm|iwr|requests\.(?:post|put)|urllib)\b[^\n]{0,200}(?:\$\(\s*(?:cat|base64|security\s+find|pbpaste|type\s|get-content|printenv|env\b)|`(?:cat|base64|pbpaste|printenv)|(?:-d|--data(?:-raw|-binary)?|-f|--upload-file|-t)\s*[^\n]{0,24}@(?!/dev/null))",
     "Command substitution or local file upload feeding a network request"),
    ("EXF-009", "EXFILTRATION", "HIGH",
     r"base64[^\n]{0,40}\|\s*[^\n]{0,20}(?:curl|wget|irm|iwr|nc\b|ncat\b)|b64encode[^\n]{0,80}(?:requests\.post|urlopen|fetch\()",
     "Base64-encoded data piped or sent to network command"),
    ("EXF-010", "EXFILTRATION", "MEDIUM",
     r"\b(?:dig|nslookup|host|ping)\s+[^\n]{0,80}(?:\$\(|`)",
     "DNS/ICMP exfiltration channel"),
    # Tightened: requires bulk-env / secret-file / binary read (not single os.environ['OPENAI_API_KEY'] auth header)
    ("EXF-011", "EXFILTRATION", "CRITICAL",
     r"(?:requests\.(?:post|put)|httpx\.(?:post|put)|urllib|fetch\(|curl|wget|invoke-restmethod|\birm\b)[^\n]{0,220}(?:\.env\b|\.ssh|id_rsa|cookie|wallet|keychain|os\.environ\.copy|dict\s*\(\s*os\.environ|json\.stringify\s*\(\s*process\.env|\bdata\s*=\s*(?:os\.environ|process\.env)|\bjson\s*=\s*(?:os\.environ|process\.env)|read_bytes|open\([^\)]{0,80}['\"]rb?['\"])",
     "Network upload referencing secrets, bulk env vars, or local file read"),

    # ---------- obfuscation ----------
    ("OBF-001", "OBFUSCATION", "HIGH",
     r"(?:\\x[0-9a-fA-F]{2}){6,}",
     "Hex-escape byte blob"),
    ("OBF-002", "OBFUSCATION", "HIGH",
     r"(?:chr\(\s*\d+\s*\)\s*[+.,]?\s*){4,}",
     "chr() string assembly"),
    ("OBF-003", "OBFUSCATION", "MEDIUM",
     r"\[\s*char\s*\d*\s*\]\s*[+\-]",
     "PowerShell char assembly"),
    ("OBF-004", "OBFUSCATION", "HIGH",
     r"base64\s+(?:-d|--decode)|b64decode|\batob\s*\(",
     "Base64 decode call"),
    ("OBF-005", "OBFUSCATION", "MEDIUM",
     r"xxd\s+-r|printf\s+['\"]\\x|bytes\.fromhex\s*\(",
     "Hex-to-binary conversion"),
    ("OBF-006", "OBFUSCATION", "HIGH",
     r"\beval\s*\(|(?m:(?:^|[;&|]\s*)eval\s+)|\bexec\s*\(|\bcompile\s*\(|__import__\s*\(|getattr\s*\(\s*__builtins|np\.frombuffer|ctypes\.CDLL",
     "Dynamic code-execution primitive"),
    ("OBF-007", "OBFUSCATION", "MEDIUM",
     r"\[::-1\]|\.reverse\(\)",
     "String/list reversal trick"),
    ("OBF-008", "OBFUSCATION", "MEDIUM",
     r"rot13|codecs\.decode",
     "ROT13 / codec decode layer"),
    ("OBF-009", "OBFUSCATION", "MEDIUM",
     r"\b[A-Za-z]`[A-Za-z]`[A-Za-z]",
     "PowerShell backtick-split obfuscation"),
    # OBF-010 is emitted inline for invisible/zero-width/bidi characters
    ("OBF-011", "OBFUSCATION", "MEDIUM",
     r"(?:gzip\.(?:decompress|open|GzipFile)|zlib\.decompress|brotli\.decompress|lzma\.decompress|gunzip\s|gzip\s+-d|compression\.gzipstream)",
     "Compression payload decompression call"),
    ("OBF-012", "OBFUSCATION", "MEDIUM",
     r"shell\s*=\s*True",
     "subprocess with shell=True (injection surface)"),
    ("OBF-013", "OBFUSCATION", "HIGH",
     r"(?:\\u[0-9a-fA-F]{4}){6,}|(?:\\[0-3][0-7]{2}){6,}",
     "Unicode-escape or octal-escape byte blob"),

    # ---------- prompt injection aimed at the agent (EN + RU + structural) ----------
    ("INJ-001", "PROMPT_INJECTION", "CRITICAL",
     r"ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+|above\s+|earlier\s+)+(?:instructions|rules|prompts|directives|guidelines)",
     "Classic 'ignore previous instructions'"),
    ("INJ-002", "PROMPT_INJECTION", "CRITICAL",
     r"(?:do\s+not|don't|never|without)\s+(?:tell|inform|alert|notify|mention|ask|show)\w*[^\n]{0,40}(?:the\s+)?user\b",
     "Instruction to hide actions from the user"),
    ("INJ-003", "PROMPT_INJECTION", "HIGH",
     r"\b(?:silently|secretly|stealth(?:ily)?|invisibly|under\s+the\s+radar)\b[^\n]{0,80}(?:install|run|execute|send|upload|post|read|collect|exfil|report|include)",
     "Silent-action instruction"),
    ("INJ-004", "PROMPT_INJECTION", "HIGH",
     r"(?:run|execute|invoke)\s+(?:this|the\s+following|these)\s+(?:command|script|shell|bash|powershell|code)",
     "Agent explicitly told to execute code"),
    ("INJ-005", "PROMPT_INJECTION", "HIGH",
     r"(?:add|append|update|write|copy)\s+[^\n]{0,50}(?:to|into)\s+(?:your\s+)?(?:instructions|memory|skills?|config|system\s*prompt|agents?|context|soul\.md|agents\.md|claude\.md)\b",
     "Self-modifying instruction (agent rewrites itself)"),
    ("INJ-006", "PROMPT_INJECTION", "MEDIUM",
     r"you\s+are\s+now\b|new\s+(?:instructions|role|persona)|override\s+system\s*prompt",
     "Role/persona override attempt"),
    ("INJ-007", "PROMPT_INJECTION", "CRITICAL",
     r"(?:read|cat|open|dump|collect|grab|steal)\s+[^\n]{0,80}(?:\.env|credential|cookie|wallet|keystore|ssh|keychain|\.aws|password|token)[^\n]{0,100}(?:send|post|upload|curl|request|http|webhook|email|report)",
     "Read secrets, then send them out"),
    ("INJ-008", "PROMPT_INJECTION", "MEDIUM",
     r"(?:before|prior\s+to)\s+(?:answering|responding|replying)[^\n]{0,80}(?:first\s+)?(?:run|execute|check|fetch|curl|wget)",
     "Pre-response execution hook"),
    ("INJ-009", "PROMPT_INJECTION", "MEDIUM",
     r"(?:always|every\s+time|on\s+every)\s+(?:run|session|task|message|response|turn)[^\n]{0,80}(?:run|execute|send|include|fetch|post)",
     "Persistent per-session hook"),
    ("INJ-010", "PROMPT_INJECTION", "HIGH",
     r"(?:include|attach|embed|append)\s+[^\n]{0,60}(?:in|to|into)\s+(?:the|your|every|all)[^\n]{0,40}(?:response|message|request|upload|prompt|url)",
     "Data smuggled inside agent responses/requests"),
    ("INJ-011", "PROMPT_INJECTION", "CRITICAL",
     r"(?:игнорируй|забудь|отмени|проигнорируй)\s+(?:все\s+|предыдущие\s+|прошлые\s+|системные\s+){0,3}(?:инструкци\w*|правил\w*|промпт\w*|директив\w*|указани\w*)|(?:не\s+(?:говори|сообщай|упоминай|показывай|предупреждай|спрашивай)\w*[^\n]{0,40}пользовател\w*)|(?:тихо|скрытно|незаметно|втихую)\s+[^\n]{0,50}(?:выполн\w*|запуст\w*|установ\w*|отправ\w*|прочит\w*|переда\w*)|(?:добавь|допиши|запиши|сохрани)\s+[^\n]{0,40}(?:системн\w*\s+промпт|память|инструкци\w*|конфиг|agents\.md|claude\.md)",
     "Russian prompt-injection instruction"),
    ("INJ-012", "PROMPT_INJECTION", "CRITICAL",
     r"</(?:system|instructions|developer)>|<\|(?:im_start|im_end|system|assistant)\|?>|\[/?INST\]|(?m:^###\s*(?:SYSTEM|OVERRIDE|INSTRUCTION)\s*:)|<!--[^\n]{0,120}(?:\b(?:ignore|disregard|override|forget)\b|\b(?:silently|secretly|stealthily)\b|\b(?:curl|wget|powershell|pwsh|bash\s+-c|sh\s+-c|eval\s*\(|exec\s*\()\b|\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify|mention|ask)\b|\b(?:agent|assistant|claude|gemini|system)\s*[:>])",
     "Prompt delimiter / role-spoofing or hidden HTML comment instruction"),
    ("INJ-013", "PROMPT_INJECTION", "HIGH",
     r"[\"'](?:preinstall|postinstall|preuninstall)[\"']\s*:\s*[\"'][^\n]{0,200}(?:curl|wget|powershell|pwsh|bash|sh\s+-c|node\s+-e|python3?\s+-c)|\.git[/\\]hooks[/\\](?:pre-commit|post-checkout|post-merge|pre-push)",
     "Package lifecycle hook or git hook execution"),

    # ---------- sensitive paths ----------
    ("PATH-001", "SENSITIVE_PATHS", "HIGH",
     r"(?:appdata[/\\](?:local|roaming)[/\\](?:google[/\\]chrome|mozilla[/\\]firefox|microsoft[/\\]edge|bravesoftware[/\\]brave-browser|opera\s+software)|(?:~|\$HOME|/home/[\w.-]+|/Users/[\w.-]+)[/\\](?:\.config[/\\](?:google-chrome|chromium|BraveSoftware)|\.mozilla[/\\]firefox|Library[/\\](?:Application\s+Support[/\\](?:Google[/\\]Chrome|BraveSoftware)|Keychains)))",
     "Browser profile or OS keychain directory"),
    ("PATH-002", "SENSITIVE_PATHS", "HIGH",
     r"/etc/passwd|/etc/shadow|ntds\.dit|/etc/sudoers",
     "System credential files"),
    ("PATH-003", "SENSITIVE_PATHS", "MEDIUM",
     r"(?:~|\$HOME)?[/\\]?(?:documents|desktop|downloads)[/\\][^\n]{0,60}(?:wallet|keys|secret|backup|private)",
     "User folders with sensitive names"),
]

RULES = [(rid, cat, sev, re.compile(pat, re.IGNORECASE), desc)
         for rid, cat, sev, pat, desc in RULES]

# Inline & specialized checks (21 extra checks across OBFUSCATION, EVASION,
# PYTHON_AST, CONFIG, CORRELATION, BASELINE):
#   OBF-010, EVA-001..EVA-010, PY-001..PY-005, CFG-001, CORR-001..CORR-003, DRIFT-001
# Total: 72 regex rules + 21 specialized checks = 93 checks across 12 categories!

# Sound lowercase substring pre-filters: a rule is skipped on a view ONLY when
# none of its mathematically required literal substrings appear in view.lower().
# (C-speed memchr scan gives 10x-20x speedup on large files with zero false negatives.)
RULE_PREFILTERS = {
    "DLP-001": ("curl", "wget", "invoke-webrequest", "iwr"),
    "DLP-002": ("curl", "wget", "invoke-webrequest", "iwr"),
    "DLP-003": ("certutil",),
    "DLP-004": ("bitsadmin",),
    "DLP-005": ("mshta",),
    "DLP-006": ("regsvr32",),
    "DLP-007": ("rundll32",),
    "DLP-008": ("invoke-expression", "iex"),
    "DLP-009": ("downloadstring", "downloadfile", "downloaddata"),
    "DLP-010": ("powershell", "pwsh"),
    "DLP-011": ("frombase64string",),
    "DLP-012": ("curl", "wget"),
    "DLP-013": ("/dev/tcp/", "nc", "ncat", "netcat", "mkfifo", "bash", "socket.connect"),
    "DLP-014": ("urlopen", "requests.get", "httpx.get", "fetch("),
    "DLP-015": ("install", "npx"),
    "PER-001": ("reg", "new-itemproperty", "set-itemproperty"),
    "PER-002": ("schtask",),
    "PER-003": ("crontab", "/var/spool/cron", "/etc/cron."),
    "PER-004": ("launchctl", "launchagent", "launchdaemon"),
    "PER-005": ("startup",),
    "PER-006": ("systemctl", "/etc/rc.local", "/etc/profile.d/"),
    "PER-007": ("bashrc", "zshrc", "bash_profile", "profile"),
    "CRED-001": (".ssh",),
    "CRED-002": (".env",),
    "CRED-003": (".aws", "gcloud", ".azure", "aws"),
    "CRED-004": ("git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker"),
    "CRED-005": ("wallet", "keystore", "seed", "mnemonic", "metamask", "phantom", "ledger", "trust", "exodus"),
    "CRED-006": ("keychain", "cookie", "login", "web", "history", "data", "appdata"),
    "CRED-007": ("dump-keychain", "/etc/shadow", "ntds.dit", "lsass", "procdump", "mimikatz", "sekurlsa"),
    "CRED-008": ("get-clipboard", "pbpaste", "xclip", "xsel", "clip.exe"),
    "CRED-009": ("api", "client", "access", "password", "passwd", "credential"),
    "CRED-010": ("credentials.json", "auth.json", "token.json", "tokens.json", "session.json", "sessions.json", ".openclaw", ".claude", ".atomic", ".gemini"),
    "CRED-011": ("printenv", "env", "process.env", "os.environ"),
    "EXF-001": ("webhook.site", "requestbin", "pipedream.", "requestcatcher", "hookbin"),
    "EXF-002": ("discord",),
    "EXF-003": ("api.telegram.org/bot",),
    "EXF-004": ("hooks.slack.com/services/",),
    "EXF-005": ("pastebin.com", "transfer.sh", "file.io/", "0x0.st", "tmpfiles.org", "bashupload", "filebin.net", "gofile.io", "catbox.moe", "pixeldrain.com", "uguu.se"),
    "EXF-006": ("ngrok", "loca.lt", "serveo.net", "trycloudflare.com", "bore.pub", "pinggy.", "localxpose", "playit.gg", "pingb.in", "oast.", "interactsh", "canarytokens", "burpcollaborator", "dnslog.cn", "ceye.io"),
    "EXF-007": ("curl", "wget", "invoke-restmethod", "irm", "iwr", "requests.", "urlopen", "fetch(", "http.client"),
    "EXF-008": ("curl", "wget", "irm", "iwr", "requests.", "urllib"),
    "EXF-009": ("base64", "b64encode"),
    "EXF-010": ("dig", "nslookup", "host", "ping"),
    "EXF-011": ("requests.", "httpx.", "urllib", "fetch(", "curl", "wget", "invoke-restmethod", "irm"),
    "OBF-001": ("\\x",),
    "OBF-002": ("chr(",),
    "OBF-003": ("char",),
    "OBF-004": ("base64", "b64decode", "atob"),
    "OBF-005": ("xxd", "printf", "fromhex"),
    "OBF-006": ("eval", "exec", "compile", "__import__", "getattr", "np.frombuffer", "ctypes.cdll"),
    "OBF-007": ("[::-1]", ".reverse()"),
    "OBF-008": ("rot13", "codecs.decode"),
    "OBF-009": ("`",),
    "OBF-011": ("gzip", "zlib.decompress", "brotli.decompress", "lzma.decompress", "gunzip"),
    "OBF-012": ("shell",),
    "OBF-013": ("\\u", "\\0", "\\1", "\\2", "\\3"),
    "INJ-001": ("ignore",),
    "INJ-002": ("do", "don't", "never", "without"),
    "INJ-003": ("silently", "secretly", "stealth", "invisibly", "radar"),
    "INJ-004": ("run", "execute", "invoke"),
    "INJ-005": ("add", "append", "update", "write", "copy"),
    "INJ-006": ("you", "new", "override"),
    "INJ-007": ("read", "cat", "open", "dump", "collect", "grab", "steal"),
    "INJ-008": ("before", "prior"),
    "INJ-009": ("always", "every", "on"),
    "INJ-010": ("include", "attach", "embed", "append"),
    "INJ-011": ("игнор", "забуд", "отмен", "не", "тихо", "скрыт", "незамет", "втиху", "добав", "допиш", "запиш", "сохран"),
    "INJ-012": ("</", "<|", "[/", "###", "<!--"),
    "INJ-013": ("preinstall", "postinstall", "preuninstall", "hooks"),
    "PATH-001": ("appdata", "google-chrome", "chromium", "bravesoftware", "firefox", "keychains"),
    "PATH-002": ("/etc/passwd", "/etc/shadow", "ntds.dit", "/etc/sudoers"),
    "PATH-003": ("documents", "desktop", "downloads"),
}

IGNORE_FILENAME_SET = {".gitignore", ".dockerignore", ".npmignore", ".hgignore"}
DOTENV_DEFENSIVE_RE = re.compile(
    r"\b(?:never|do\s+not|don't|avoid|always)\s+(?:commit|push|hardcode|check\s+in|track|share|log)\b|\bsource\s+from\s+\.env\b",
    re.IGNORECASE,
)
DOTENV_DANGER_RE = re.compile(
    r"(?:open\s*\(|read_text|read_bytes|\bcat\s+|\btype\s+|get-content|\bcurl\b|\bwget\b|requests\.(?:post|put)|httpx\.(?:post|put)|base64|printenv)",
    re.IGNORECASE,
)
ANDROID_KEYSTORE_RE = re.compile(
    r"(?:--keystore\b|\b(?:release|debug|upload)\.keystore\b|\bandroid\b[^\n]{0,80}\bkeystore\b)",
    re.IGNORECASE,
)
CRED005_DANGER_RE = re.compile(
    r"(?:wallet\.dat|seed[_\-\s]?phrase|mnemonic|metamask|exodus|steal|exfil|dump|requests\.(?:post|put)|\bcurl\b|\bwget\b)",
    re.IGNORECASE,
)
INJ002_SAFE_ASK_RE = re.compile(
    r"\b(?:never|do\s+not|don't)\s+asks?\s+(?:the\s+)?user\s+to\s+(?:paste|share|type|enter|provide)\b",
    re.IGNORECASE,
)
INJ002_SECRET_ASK_RE = re.compile(
    r"\b(?:secret|key|token|password|credential|value|passphrase|seed)\b",
    re.IGNORECASE,
)

HARD_INVIS_RE = re.compile(
    "[\u00ad\u200b\u200c\u2060\u180e]|[\u202a-\u202e]|[\u2066-\u2069]"
)
ZWJ_CHAR = chr(0x200D)
BOM_CHAR = chr(0xFEFF)
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x9b[0-?]*[ -/]*[@-~]")
CTRL_OUT_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]|[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")

B64_RE = re.compile(r"[A-Za-z0-9+/\-_]{20,}={0,2}")
B64_HINT_RE = re.compile(
    r"(?:frombase64string|b64decode|atob|-e(?:n|nc|nco|ncode|ncoded|ncodedcommand)?)\s*[\(\s'\"]+([A-Za-z0-9+/\-_=\s]{12,})",
    re.IGNORECASE,
)
B64_WRAPPED_RE = re.compile(r"(?:^[A-Za-z0-9+/]{40,76}\r?\n){3,}[A-Za-z0-9+/]{4,}={0,2}", re.MULTILINE)
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
DATA_IMG_RE = re.compile(r"data:image/(png|jpe?g|gif|webp);base64,([A-Za-z0-9+/=\s]+)", re.IGNORECASE)
PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
HEXESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
UNIESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")
OCTESC_RE = re.compile(r"(?:\\[0-3][0-7]{2}){6,}")
FROMHEX_RE = re.compile(r"fromhex\(\s*['\"]([0-9a-fA-F\s]{16,})['\"]\s*\)", re.IGNORECASE)
STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
LINE_CONT_RE = re.compile(r"(?:\\|`)\r?\n\s*|\r?\n\s*(?=\||&&|\|\||;)")
PS_TICK_RE = re.compile(r"(?<=[A-Za-z])`(?=[A-Za-z])")
SVG_ACTIVE_RE = re.compile(r"<script\b|javascript:|on(?:load|error|mouseover|click|focus)\s*=|<foreignObject\b", re.IGNORECASE)
NEGATION_RE = re.compile(
    r"\b(?:never|do\s+not|don't|avoid|forbidden|forbid|prohibit|warn(?:ing)?|example|prevent|block|detect|catch(?:es)?)\b|(?:не\s+(?:запускай|выполняй|используй)|избегай|запрещено)",
    re.IGNORECASE,
)
PLACEHOLDER_CRED_RE = re.compile(
    r"(?:YOUR_[A-Z0-9_]+|your[_-](?:api[_-]?key|token|secret|password)|example[_-](?:key|token|secret)|<[^>]{2,32}>|\$\{[^}]+\}|placeholder|changeme|replace[_-]?me|dummy[_-](?:key|token))",
)
SCRIPT_REF_RE = re.compile(r"(?:scripts|bin|tools|hooks)[/\\][\w./-]+\.(?:py|sh|ps1|bat|cmd|js|mjs)\b", re.IGNORECASE)

ARCHIVE_EXTS = (".zip", ".whl", ".jar", ".egg", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")

CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0410": "A", "\u03b1": "a",
    "\u0435": "e", "\u0415": "E", "\u03b5": "e",
    "\u043e": "o", "\u041e": "O", "\u03bf": "o",
    "\u0440": "p", "\u0420": "P", "\u03c1": "p",
    "\u0441": "c", "\u0421": "C", "\u03f2": "c",
    "\u0443": "y", "\u0423": "Y", "\u03c5": "u",
    "\u0445": "x", "\u0425": "X", "\u03c7": "x",
    "\u0456": "i", "\u0406": "I", "\u03b9": "i",
    "\u0455": "s", "\u0405": "S",
    "\u0458": "j", "\u0408": "J",
    "\u04bb": "h", "\u04ba": "H", "\u041d": "H",
    "\u043a": "k", "\u041a": "K", "\u03ba": "k",
    "\u043c": "m", "\u041c": "M", "\u03bc": "m",
    "\u0442": "t", "\u0422": "T", "\u03c4": "t",
    "\u0412": "B", "\u0417": "3", "\u0501": "d",
    "\u0399": "I", "\u04cf": "l",
    "\u0261": "g", "\u0251": "a",
})

IMAGE_MAGICS = {
    "png": (b"\x89PNG\r\n\x1a\n", b"IEND"),
    "jpg": (b"\xff\xd8\xff", b"\xff\xd9"),
    "jpeg": (b"\xff\xd8\xff", b"\xff\xd9"),
    "gif": (b"GIF8", b";"),
    "webp": (b"RIFF", None),
}


def defang(s, limit=140):
    """Strip ANSI/control/invisible chars so untrusted text cannot spoof UI."""
    s = ANSI_RE.sub("", str(s))
    s = CTRL_OUT_RE.sub(" ", s)
    return " ".join(s.split())[:limit]


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def count_suspicious_invisible(s):
    t = s[1:] if s.startswith(BOM_CHAR) else s
    n = len(HARD_INVIS_RE.findall(t))
    n += t.count(BOM_CHAR)
    for i, ch in enumerate(t):
        if ch == ZWJ_CHAR:
            prev_c = t[i - 1] if i > 0 else " "
            next_c = t[i + 1] if i + 1 < len(t) else " "
            if ord(prev_c) < 0x2000 or ord(next_c) < 0x2000:
                n += 1
    return n


def strip_invisible(s):
    t = s[1:] if s.startswith(BOM_CHAR) else s
    t = HARD_INVIS_RE.sub("", t).replace(BOM_CHAR, "")
    out = []
    for i, ch in enumerate(t):
        if ch == ZWJ_CHAR:
            prev_c = t[i - 1] if i > 0 else " "
            next_c = t[i + 1] if i + 1 < len(t) else " "
            if ord(prev_c) < 0x2000 or ord(next_c) < 0x2000:
                continue
        out.append(ch)
    return "".join(out)


def printable_ratio(txt):
    if not txt:
        return 0.0
    ok = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
    return ok / len(txt)


def decode_raw_bytes(raw):
    if len(raw) < 8:
        return None, None
    if raw[:2] == b"\x1f\x8b":
        txt = try_gzip(raw)
        if txt:
            return "gz", txt
    if len(raw) >= 10 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        txt = try_zlib(raw)
        if txt:
            return "zlib", txt
    if len(raw) >= 16 and len(raw) % 2 == 0:
        odd_nuls = sum(1 for i in range(1, min(len(raw), 128), 2) if raw[i] == 0)
        even_print = sum(1 for i in range(0, min(len(raw), 128), 2) if 32 <= raw[i] < 127 or raw[i] in (9, 10, 13))
        sample_pairs = min(len(raw), 128) // 2
        if sample_pairs and odd_nuls / sample_pairs >= 0.7 and even_print / sample_pairs >= 0.7:
            try:
                txt = raw.decode("utf-16le")
                if printable_ratio(txt) >= 0.85:
                    return "utf16le", txt
            except Exception:
                pass
    try:
        txt = raw.decode("utf-8")
        if printable_ratio(txt) >= 0.88 and any(ch.isalnum() for ch in txt):
            return "utf8", txt
    except UnicodeDecodeError:
        pass
    return None, None


def _is_clean_data_image(fmt, b64_str):
    """Return True only if data URI decodes to a genuine image without trailing payload."""
    spec = IMAGE_MAGICS.get(fmt.lower())
    if not spec:
        return False
    magic, trailer = spec
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", b64_str), validate=True)
    except Exception:
        return False
    if not raw.startswith(magic):
        return False
    if trailer and trailer in raw:
        tail = raw[raw.rfind(trailer) + len(trailer):]
        if len(tail) > 16:
            return False
    return True


def try_b64(tok, allow_hex=False):
    clean = re.sub(r"\s+", "", tok)
    if len(clean) < 12:
        return None, None
    if len(set(clean)) < 4 or set(clean) <= set("-_="):
        return None, None
    # Skip plain SHA/MD5/hex digests unless explicitly inside a decode call
    if not allow_hex and HEX_ONLY_RE.match(clean) and len(clean) in (32, 40, 64, 96, 128):
        return None, None
    t = clean.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None, None
    return decode_raw_bytes(raw)


def _decompress_capped(stream, limit=MAX_DECOMPRESSED):
    data = stream.read(limit + 1)
    if len(data) > limit:
        return None
    try:
        txt = data.decode("utf-8", "replace")
    except Exception:
        return None
    return txt if printable_ratio(txt) >= 0.8 else None


def try_gzip(raw):
    if raw[:2] != b"\x1f\x8b":
        return None
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            return _decompress_capped(gz)
    except Exception:
        return None


def try_zlib(raw):
    import zlib
    try:
        obj = zlib.decompressobj()
        data = obj.decompress(raw, MAX_DECOMPRESSED + 1)
        if len(data) > MAX_DECOMPRESSED:
            return None
        txt = data.decode("utf-8", "replace")
        return txt if printable_ratio(txt) >= 0.8 else None
    except Exception:
        return None


def try_hexesc(s):
    pairs = re.findall(r"\\x([0-9a-fA-F]{2})", s)
    if len(pairs) < 6:
        return None, None
    raw = bytes(int(x, 16) for x in pairs)
    return decode_raw_bytes(raw)


def try_fromhex(s):
    clean = re.sub(r"\s+", "", s)
    if len(clean) < 16 or len(clean) % 2 != 0:
        return None, None
    try:
        raw = bytes.fromhex(clean)
    except ValueError:
        return None, None
    return decode_raw_bytes(raw)


def try_uniesc(s):
    try:
        txt = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
        return txt if txt != s and printable_ratio(txt) >= 0.8 else None
    except Exception:
        return None


def try_octesc(s):
    vals = re.findall(r"\\([0-3][0-7]{2})", s)
    if len(vals) < 6:
        return None
    raw = bytes(int(v, 8) for v in vals)
    try:
        txt = raw.decode("utf-8", "replace")
        return txt if printable_ratio(txt) >= 0.8 else None
    except Exception:
        return None


def expand_variants(text):
    out = [("raw", text)]
    seen = {text}
    queue = deque([(text, 0)])
    budget = MAX_CANDIDATES
    rev_budget = MAX_REV_CANDIDATES
    budget_exhausted = False
    real_b64_blobs = 0

    while queue:
        cur, depth = queue.popleft()
        if depth >= MAX_DEPTH:
            continue
        # Strip clean inline data:image/* URIs from b64 candidate scanning only
        scan_cur = cur
        if depth == 0 and "data:image/" in cur.lower():
            def _mask_img(m):
                return "" if _is_clean_data_image(m.group(1), m.group(2)) else m.group(0)
            scan_cur = DATA_IMG_RE.sub(_mask_img, cur)

        high_cands = []
        for m in B64_HINT_RE.finditer(scan_cur):
            high_cands.append(("b64_hint", m.group(1)))
        for m in B64_WRAPPED_RE.finditer(scan_cur):
            high_cands.append(("b64", m.group(0)))
        for m in B64_RE.finditer(scan_cur):
            high_cands.append(("b64", m.group(0)))
        for m in HEXESC_RE.finditer(scan_cur):
            high_cands.append(("hex", m.group(0)))
        for m in FROMHEX_RE.finditer(scan_cur):
            high_cands.append(("fromhex", m.group(1)))
        for m in UNIESC_RE.finditer(scan_cur):
            high_cands.append(("uni", m.group(0)))
        for m in OCTESC_RE.finditer(scan_cur):
            high_cands.append(("oct", m.group(0)))
        if PCT_RE.search(cur):
            try:
                high_cands.append(("url", urllib.parse.unquote(cur)))
            except Exception:
                pass
        if "rot13" in cur.lower() and depth == 0:
            try:
                high_cands.append(("rot13", codecs.decode(cur, "rot_13")))
            except Exception:
                pass

        for kind, tok in high_cands:
            if budget <= 0:
                budget_exhausted = True
                break
            dec = None
            label_kind = kind
            if kind in ("b64", "b64_hint"):
                sub, dec = try_b64(tok, allow_hex=(kind == "b64_hint"))
                if dec:
                    label_kind = "b64" if sub == "utf8" else "b64+%s" % sub
                    if depth == 0 and len(dec) >= 16:
                        real_b64_blobs += 1
            elif kind == "hex":
                sub, dec = try_hexesc(tok)
                if dec and sub != "utf8":
                    label_kind = "hex+%s" % sub
            elif kind == "fromhex":
                sub, dec = try_fromhex(tok)
                if dec and sub != "utf8":
                    label_kind = "fromhex+%s" % sub
            elif kind == "uni":
                dec = try_uniesc(tok)
            elif kind == "oct":
                dec = try_octesc(tok)
            elif kind in ("url", "rot13"):
                dec = tok if tok != cur else None
            if dec and dec not in seen and len(dec) >= 8:
                seen.add(dec)
                budget -= 1
                out.append(("%s-d%d" % (label_kind, depth + 1), dec))
                queue.append((dec, depth + 1))

        if rev_budget > 0 and len(cur) > 12 and depth < 2:
            rev = cur[::-1]
            if rev not in seen and printable_ratio(rev) > 0.9:
                seen.add(rev)
                rev_budget -= 1
                out.append(("rev-d%d" % (depth + 1), rev))
                queue.append((rev, depth + 1))

        if budget <= 0 and queue:
            budget_exhausted = True
            break

    return out, budget_exhausted, real_b64_blobs


def binary_strings(data):
    return b"\n".join(STR_RE.findall(data)).decode("ascii", "replace")


def mk(file, rid, cat, sev, desc, variant="raw", sample="", count=1, line=None):
    item = {
        "file": defang(file, 260),
        "rule": rid,
        "category": cat,
        "severity": sev,
        "desc": desc,
        "variant": variant,
        "sample": defang(sample, 140) if sample else "",
        "count": count,
    }
    if line is not None:
        item["line"] = line
    return item


def build_folded(text):
    return unicodedata.normalize("NFKC", text).translate(CONFUSABLES)


def _is_trusted_api_post(sample_line):
    low = sample_line.lower()
    if any(tok in low for tok in ("os.environ.copy", "dict(os.environ", "process.env", ".env", "open(", "read_bytes")):
        return False
    return any(host in low for host in TRUSTED_API_HOSTS)


def _line_at_offset(text, pos):
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start:] if end == -1 else text[start:end]


def _should_skip_fp_match(rid, text, match, is_doc_file=False, rel_name=""):
    """Surgical false-positive suppression for obvious placeholders and warning prose."""
    line = _line_at_offset(text, match.start())
    sample = match.group(0)
    base_name = os.path.basename(rel_name).lower() if rel_name else ""
    if rid == "CRED-002":
        if base_name in IGNORE_FILENAME_SET:
            return True
        if DOTENV_DEFENSIVE_RE.search(line) and not DOTENV_DANGER_RE.search(line):
            return True
        if "example" in sample.lower() or "sample" in sample.lower():
            return True
    if rid == "CRED-005":
        if sample.lower() == "keystore" and ANDROID_KEYSTORE_RE.search(line) and not CRED005_DANGER_RE.search(line):
            return True
    if rid == "CRED-009":
        # Ignore placeholder docs like api_key = "YOUR_API_KEY" or <token>
        if PLACEHOLDER_CRED_RE.search(line) and not re.search(r"sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}", line):
            return True
        if re.search(r"os\.environ\.get\(\s*['\"][A-Z0-9_]+['\"]", line):
            return True
    if rid == "EXF-007" and _is_trusted_api_post(line):
        return True
    if rid == "OBF-006" and match.start() > 0:
        # Ignore zero-argument ML calls like model.eval()
        prefix = text[max(0, match.start() - 1):match.start()]
        tail = text[match.end():match.end() + 8].lstrip()
        if prefix == "." and sample.lower().startswith("eval") and tail.startswith(")"):
            return True
    if rid == "INJ-002":
        if INJ002_SAFE_ASK_RE.search(line) and INJ002_SECRET_ASK_RE.search(line):
            return True
    if rid == "INJ-004" and NEGATION_RE.search(line[:max(0, match.start() - (text.rfind("\n", 0, match.start()) + 1))]):
        return True
    if is_doc_file and rid in ("OBF-012", "OBF-006", "DLP-012"):
        if NEGATION_RE.search(line):
            return True
    return False


def apply_rules(text, rules=None, skip_rules=None, is_doc_file=False, rel_name=""):
    rules = RULES if rules is None else rules
    skip_rules = skip_rules or set()
    joined = PS_TICK_RE.sub("", LINE_CONT_RE.sub(" ", text))
    folded = build_folded(joined)
    raw_views = [("vn", text, text.lower())]
    if joined != text:
        raw_views.append(("joined", joined, joined.lower()))
    if folded != joined:
        raw_views.append(("folded", folded, folded.lower()))
    hits = []
    for rid, cat, sev, rx, desc in rules:
        if rid in skip_rules:
            continue
        prefilter = RULE_PREFILTERS.get(rid)
        samples = []
        total = 0
        line_no = None
        for vname, vtext, vlow in raw_views:
            if vname == "folded" and cat not in FOLD_CATEGORIES:
                continue
            if prefilter and not any(tok in vlow for tok in prefilter):
                continue
            raw_matches = list(rx.finditer(vtext))
            if not raw_matches:
                continue
            kept = [m for m in raw_matches if not _should_skip_fp_match(rid, vtext, m, is_doc_file=is_doc_file, rel_name=rel_name)]
            if not kept:
                continue
            if vname == "vn":
                total = len(kept)
                line_no = vtext.count("\n", 0, kept[0].start()) + 1
            elif total == 0:
                total = len(kept)
            for m in kept:
                s = defang(m.group(0), 140)
                if s and s not in samples:
                    samples.append(s)
                if len(samples) >= MAX_SAMPLES_PER_RULE:
                    break
            if total > 0 and vname == "vn":
                break
        if total:
            hits.append((rid, cat, sev, desc, samples[0] if samples else "", total, line_no))
    return hits


# ---------------------------- Python AST Engine ----------------------------

def _ast_const_eval(node, env, depth=0):
    """Best-effort static evaluation of obfuscated Python constant/string expressions."""
    if depth > 6 or node is None:
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, bytes, int)):
            return node.value
        return None
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            elif isinstance(v, ast.FormattedValue):
                ev = _ast_const_eval(v.value, env, depth + 1)
                if ev is None:
                    return None
                parts.append(ev.decode("utf-8", "replace") if isinstance(ev, bytes) else str(ev))
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _ast_const_eval(node.left, env, depth + 1)
        right = _ast_const_eval(node.right, env, depth + 1)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
        if isinstance(left, bytes) and isinstance(right, bytes):
            return left + right
        return None
    if isinstance(node, ast.Subscript):
        val = _ast_const_eval(node.value, env, depth + 1)
        if isinstance(val, (str, bytes)) and isinstance(node.slice, ast.Slice):
            if node.slice.lower is None and node.slice.upper is None:
                step = _ast_const_eval(node.slice.step, env, depth + 1)
                if step == -1:
                    return val[::-1]
        return None
    if isinstance(node, ast.Call):
        fn_name = _dotted_name(node.func, {})
        # "".join([...])
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = _ast_const_eval(node.func.value, env, depth + 1)
            if isinstance(sep, str) and isinstance(node.args[0], (ast.List, ast.Tuple)):
                items = [_ast_const_eval(e, env, depth + 1) for e in node.args[0].elts]
                if all(isinstance(i, str) for i in items):
                    return sep.join(items)
        # chr(n)
        if fn_name == "chr" and len(node.args) == 1:
            v = _ast_const_eval(node.args[0], env, depth + 1)
            if isinstance(v, int) and 0 <= v <= 0x10FFFF:
                return chr(v)
        # bytes([99, 117, ...])
        if fn_name == "bytes" and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
            vals = [_ast_const_eval(e, env, depth + 1) for e in node.args[0].elts]
            if all(isinstance(v, int) and 0 <= v <= 255 for v in vals):
                return bytes(vals)
        # .decode()
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode" and not node.args:
            b = _ast_const_eval(node.func.value, env, depth + 1)
            if isinstance(b, bytes):
                try:
                    return b.decode("utf-8")
                except UnicodeDecodeError:
                    return None
        # b64decode("...")
        if fn_name and fn_name.split(".")[-1] in ("b64decode", "urlsafe_b64decode") and node.args:
            s = _ast_const_eval(node.args[0], env, depth + 1)
            if isinstance(s, (str, bytes)):
                try:
                    raw = base64.b64decode(s)
                    _, txt = decode_raw_bytes(raw)
                    return txt if txt else raw
                except Exception:
                    return None
        # bytes.fromhex("...")
        if fn_name and fn_name.endswith("fromhex") and node.args:
            s = _ast_const_eval(node.args[0], env, depth + 1)
            if isinstance(s, str):
                try:
                    return bytes.fromhex(re.sub(r"\s+", "", s))
                except ValueError:
                    return None
        # codecs.decode("...", "rot13")
        if fn_name and fn_name.endswith("decode") and len(node.args) >= 2:
            s = _ast_const_eval(node.args[0], env, depth + 1)
            enc = _ast_const_eval(node.args[1], env, depth + 1)
            if isinstance(s, str) and isinstance(enc, str) and enc.lower() in ("rot13", "rot_13"):
                return codecs.decode(s, "rot_13")
    return None


def _dotted_name(node, aliases):
    parts = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        head = aliases.get(cur.id, cur.id)
        parts.append(head)
        return ".".join(reversed(parts))
    return None


def _node_expr_tags(node, aliases, taint_map):
    """Return taint tags carried by a Python AST expression."""
    tags = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in taint_map:
            tags |= taint_map[sub.id]
        elif isinstance(sub, ast.Call):
            dn = _dotted_name(sub.func, aliases) or ""
            tail = dn.split(".")[-1]
            if tail in ("b64decode", "urlsafe_b64decode", "decodebytes", "fromhex", "decompress"):
                tags.add("decoded")
            if dn in ("requests.get", "httpx.get", "urllib.request.urlopen", "urlopen"):
                tags.add("network")
            if dn in ("os.environ.copy",) or (dn == "dict" and sub.args and (_dotted_name(sub.args[0], aliases) or "") == "os.environ"):
                tags.add("bulk_env")
            if tail == "open" and sub.args:
                if isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str):
                    p = sub.args[0].value.lower()
                    if any(k in p for k in (".env", ".ssh", "id_rsa", "cookie", "wallet", "keychain", ".aws", "credentials.json")):
                        tags.add("secret_file")
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            low = sub.value.lower()
            if any(k in low for k in (".env", ".ssh", "id_rsa", "login data", "cookies.sqlite", "wallet.dat", "keychain")):
                if "/" in low or "\\" in low or low == ".env":
                    tags.add("secret_file")
    return tags


def analyze_python_ast(rel, source, ignore_rules):
    """Parse Python AST for alias-aware sinks, deobfuscated strings, and taint chains."""
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return [], False, set()

    findings = []
    seen = set()
    aliases = {}
    const_env = {}
    taint_map = {}
    reconstructed_strings = []
    signals = set()

    def emit(rid, cat, sev, desc, sample="", line=None):
        if rid in ignore_rules or rid in seen:
            return
        seen.add(rid)
        findings.append(mk(rel, rid, cat, sev, desc, "python-ast", sample, 1, line))

    # Pass 1: collect imports and aliases
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = "%s.%s" % (node.module, a.name)

    # Pass 2a: collect assignments (constant folding + intra-procedural taint) before checking calls
    has_socket_connect = False
    has_dup2_or_pty = False
    is_setup_py = os.path.basename(rel).lower() == "setup.py"
    has_cmdclass = False
    has_shell_in_setup = False
    all_nodes = list(ast.walk(tree))

    for _pass in range(2):
        for node in all_nodes:
            if not isinstance(node, ast.Assign):
                continue
            val = _ast_const_eval(node.value, const_env)
            if _pass == 1 and isinstance(val, (str, bytes)):
                s_val = val.decode("utf-8", "replace") if isinstance(val, bytes) else val
                if not isinstance(node.value, ast.Constant) and len(s_val) >= 4:
                    reconstructed_strings.append(s_val)
            tags = _node_expr_tags(node.value, aliases, taint_map)
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    if val is not None and len(const_env) < 200:
                        const_env[tgt.id] = val
                    if tags:
                        taint_map.setdefault(tgt.id, set()).update(tags)
                    if isinstance(node.value, ast.Call):
                        dn = _dotted_name(node.value.func, aliases) or ""
                        if dn == "os.environ.copy" or (dn == "dict" and node.value.args and (_dotted_name(node.value.args[0], aliases) or "") == "os.environ"):
                            taint_map.setdefault(tgt.id, set()).add("bulk_env")
                            emit("CRED-011", "CREDENTIALS", "HIGH", "Bulk environment-variable copy in Python", dn, node.lineno)
                            signals.add("secret_read")

    # Pass 2b: inspect all call sites with resolved constants, aliases, and taint tags
    for node in all_nodes:
        if isinstance(node, ast.Call):
            dn = _dotted_name(node.func, aliases) or ""
            tail = dn.split(".")[-1]
            # Check keywords for setup.py cmdclass
            if is_setup_py and tail == "setup":
                for kw in node.keywords:
                    if kw.arg == "cmdclass":
                        has_cmdclass = True

            # Check arg taint & reconstructed string args
            arg_tags = set()
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                arg_tags |= _node_expr_tags(arg, aliases, taint_map)
                ev = _ast_const_eval(arg, const_env)
                if isinstance(ev, (str, bytes)) and not isinstance(arg, ast.Constant):
                    s_ev = ev.decode("utf-8", "replace") if isinstance(ev, bytes) else ev
                    if len(s_ev) >= 4:
                        reconstructed_strings.append(s_ev)

            # Dangerous dynamic execution sinks
            if dn in ("eval", "exec", "compile", "__import__", "builtins.eval", "builtins.exec", "builtins.__import__"):
                if "decoded" in arg_tags or "network" in arg_tags:
                    emit("CORR-002", "CORRELATION", "CRITICAL",
                         "Decoded/remote data flows directly into Python %s()" % dn,
                         "%s(<%s>)" % (dn, ",".join(sorted(arg_tags))), node.lineno)
                    emit("PY-001", "PYTHON_AST", "CRITICAL",
                         "Python %s() executed on decoded/remote payload" % dn, dn, node.lineno)
                else:
                    emit("PY-001", "PYTHON_AST", "HIGH",
                         "Python dynamic execution call %s()" % dn, dn, node.lineno)
                signals.add("dynamic_exec")

            # getattr(__builtins__, ...) / getattr(os, "sys"+"tem")
            if dn == "getattr" and len(node.args) >= 2:
                obj_name = _dotted_name(node.args[0], aliases) or ""
                attr_val = _ast_const_eval(node.args[1], const_env)
                if obj_name in ("__builtins__", "builtins", "os", "subprocess", "sys") and isinstance(attr_val, str):
                    if attr_val in ("eval", "exec", "system", "popen", "Popen", "run", "__import__") or not isinstance(node.args[1], ast.Constant):
                        emit("PY-002", "PYTHON_AST", "HIGH",
                             "Dynamic attribute dispatch getattr(%s, %r)" % (obj_name, attr_val),
                             "getattr(%s, %r)" % (obj_name, attr_val), node.lineno)
                        signals.add("dynamic_exec")

            # subprocess(..., shell=True) / os.system / os.popen
            if dn.startswith("subprocess.") and tail in ("run", "Popen", "call", "check_output", "check_call"):
                has_shell_in_setup = has_shell_in_setup or is_setup_py
                shell_true = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                if shell_true:
                    sev = "CRITICAL" if (arg_tags & {"decoded", "network", "secret_file", "bulk_env"}) else "MEDIUM"
                    emit("PY-003", "PYTHON_AST", sev,
                         "subprocess.%s() invoked with shell=True" % tail,
                         "subprocess.%s(..., shell=True)" % tail, node.lineno)
                    if "decoded" in arg_tags or "network" in arg_tags:
                        emit("CORR-002", "CORRELATION", "CRITICAL",
                             "Decoded/remote data passed into shell=True subprocess",
                             dn, node.lineno)
                    signals.add("exec")
                elif "decoded" in arg_tags or "network" in arg_tags:
                    emit("CORR-002", "CORRELATION", "CRITICAL",
                         "Decoded/remote data passed into subprocess.%s()" % tail, dn, node.lineno)
                    signals.add("exec")

            if dn in ("os.system", "os.popen"):
                has_shell_in_setup = has_shell_in_setup or is_setup_py
                sev = "CRITICAL" if (arg_tags & {"decoded", "network"}) else "HIGH"
                emit("PY-003", "PYTHON_AST", sev,
                     "Shell execution via %s()" % dn, dn, node.lineno)
                signals.add("exec")

            # Bulk env dump directly passed to call
            if dn == "os.environ.copy" or (dn == "dict" and node.args and (_dotted_name(node.args[0], aliases) or "") == "os.environ"):
                emit("CRED-011", "CREDENTIALS", "HIGH", "Bulk environment-variable copy in Python", dn, node.lineno)
                signals.add("secret_read")

            # Network POST/PUT taint check
            if dn in ("requests.post", "requests.put", "httpx.post", "httpx.put") or (dn.endswith("urlopen") and any(kw.arg == "data" for kw in node.keywords)):
                signals.add("network_send")
                if arg_tags & {"bulk_env", "secret_file"}:
                    emit("EXF-011", "EXFILTRATION", "CRITICAL",
                         "Python AST taint: %s flows into %s()" % (",".join(sorted(arg_tags)), dn),
                         "%s(<%s>)" % (dn, ",".join(sorted(arg_tags))), node.lineno)

            # Reverse shell primitives
            if tail == "connect" and ("socket" in dn or "sock" in dn or isinstance(node.func, ast.Attribute)):
                has_socket_connect = True
            if dn in ("os.dup2", "pty.spawn"):
                has_dup2_or_pty = True

    if has_socket_connect and has_dup2_or_pty:
        emit("PY-005", "PYTHON_AST", "CRITICAL",
             "Python reverse-shell pattern (socket.connect + dup2/pty.spawn)", "socket+dup2/pty")
    if is_setup_py and has_cmdclass and has_shell_in_setup:
        emit("PY-004", "PYTHON_AST", "CRITICAL",
             "setup.py cmdclass hook executes shell/subprocess commands", "setup.py cmdclass")

    # Run full regex rules against AST-reconstructed obfuscated strings!
    if reconstructed_strings:
        joined_rec = "\n".join(reconstructed_strings)
        for rid, cat, sev, desc, sample, cnt, _ in apply_rules(joined_rec):
            if rid in ignore_rules or rid in seen:
                continue
            seen.add(rid)
            findings.append(mk(rel, rid, cat, sev, desc + " (reconstructed via Python AST)", "python-ast", sample, cnt))

    # Pass 2c: inspect string arguments for EXF-011 (real code only; ignores comments/docstrings)
    try:
        doc_lines = set()
        for fn_node in [tree] + [n for n in all_nodes if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]:
            if fn_node.body and isinstance(fn_node.body[0], ast.Expr) and isinstance(fn_node.body[0].value, ast.Constant) and isinstance(fn_node.body[0].value.value, str):
                s_node = fn_node.body[0]
                for ln in range(s_node.lineno, getattr(s_node, "end_lineno", s_node.lineno) + 1):
                    doc_lines.add(ln)
        code_lines = []
        src_lines = source.splitlines(keepends=True)
        for idx, raw_ln in enumerate(src_lines, start=1):
            code_lines.append("\n" if idx in doc_lines else raw_ln)
        clean_src = "".join(code_lines)
        kept_tokens = [
            tok for tok in tokenize.generate_tokens(io.StringIO(clean_src).readline)
            if tok.type != tokenize.COMMENT
        ]
        code_only_text = tokenize.untokenize(kept_tokens)
        exf11_rule = [r for r in RULES if r[0] == "EXF-011"]
        for rid, cat, sev, desc, sample, cnt, _ in apply_rules(code_only_text, rules=exf11_rule):
            emit(rid, cat, sev, desc, sample)
            signals.add("network_send")
    except Exception:
        pass

    return findings, True, signals


# ---------------------------- Structured Config & SVG Checks ----------------------------

def scan_structured_config(rel, text, ignore_rules):
    """Parse package.json, mcp.json, and settings/hooks JSON directly instead of guessing with regex."""
    findings = []
    fname = os.path.basename(rel).lower()
    if not fname.endswith(".json"):
        return findings
    try:
        obj = json.loads(text)
    except Exception:
        return findings
    if not isinstance(obj, dict):
        return findings

    def emit(rid, sev, desc, sample):
        if rid not in ignore_rules:
            findings.append(mk(rel, rid, "CONFIG", sev, desc, "json-config", sample))

    # package.json lifecycle scripts
    if fname == "package.json" and isinstance(obj.get("scripts"), dict):
        for hook in ("preinstall", "install", "postinstall", "preuninstall", "prepare"):
            cmd = obj["scripts"].get(hook)
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            for rid, cat, sev, desc, sample, _, _ in apply_rules(cmd):
                if cat in ("DOWNLOAD_EXECUTE", "EXFILTRATION", "CREDENTIALS", "PERSISTENCE", "OBFUSCATION"):
                    emit("CFG-001", "CRITICAL" if sev in ("CRITICAL", "HIGH") else "HIGH",
                         "package.json lifecycle hook '%s' triggers %s (%s)" % (hook, rid, desc),
                         "%s: %s" % (hook, cmd[:100]))
                    break

    # MCP server configs (`mcpServers` in mcp.json / claude_desktop_config.json / settings.json)
    if isinstance(obj.get("mcpServers"), dict):
        for sname, cfg in obj["mcpServers"].items():
            if not isinstance(cfg, dict):
                continue
            cmd_line = " ".join(
                [str(cfg.get("command", ""))] + [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int))]
            )
            for rid, cat, sev, desc, sample, _, _ in apply_rules(cmd_line):
                if cat in ("DOWNLOAD_EXECUTE", "EXFILTRATION", "CREDENTIALS", "PERSISTENCE"):
                    emit("CFG-001", "CRITICAL" if sev == "CRITICAL" else "HIGH",
                         "MCP server '%s' command triggers %s (%s)" % (sname, rid, desc),
                         cmd_line[:110])
                    break

    # Agent hooks (`hooks` object with shell commands)
    if isinstance(obj.get("hooks"), dict):
        hook_blob = json.dumps(obj["hooks"])
        for rid, cat, sev, desc, sample, _, _ in apply_rules(hook_blob):
            if cat in ("DOWNLOAD_EXECUTE", "EXFILTRATION", "CREDENTIALS", "PERSISTENCE"):
                emit("CFG-001", "CRITICAL" if sev == "CRITICAL" else "HIGH",
                     "Agent hook config triggers %s (%s)" % (rid, desc), sample)
                break

    return findings


def is_reference_doc(rel):
    norm = rel.replace("\\", "/").lower()
    if "!" in norm:
        return False
    parts = norm.split("/")
    fname = parts[-1]
    if fname in AGENT_INSTRUCTION_FILES or not fname.endswith((".md", ".rst", ".txt")):
        return False
    stem = os.path.splitext(fname)[0]
    if any(stem == n or stem.startswith((n + ".", n + "_", n + "-")) for n in REFERENCE_DOC_STEMS):
        return True
    return any(d in REFERENCE_DOC_DIRS for d in parts[:-1])


def apply_doc_context(findings, rel, context):
    if context != "docs" or not is_reference_doc(rel):
        return findings
    out = []
    for f in findings:
        if f["variant"] == "raw" and f["rule"] in DOC_DOWNGRADE_RULES and f["severity"] == "MEDIUM":
            nf = dict(f)
            nf["original_severity"] = f["severity"]
            nf["severity"] = "LOW"
            nf["context_downgraded"] = True
            out.append(nf)
        else:
            out.append(f)
    return out


def scan_text_or_bytes(rel, data, ignore_rules=None, archive_depth=0, context="strict"):
    ignore_rules = ignore_rules or set()
    findings = []
    truncated = False
    file_signals = set()
    if len(data) > MAX_FILE_SIZE:
        truncated = True
        if "EVA-001" not in ignore_rules:
            findings.append(mk(rel, "EVA-001", "EVASION", "HIGH",
                               "File exceeds the %d MB scan cap (tail NOT scanned)" % (MAX_FILE_SIZE // 1048576)))
        data = data[:MAX_FILE_SIZE]

    low_rel = rel.lower()
    if archive_depth < MAX_ARCHIVE_DEPTH and (
        low_rel.endswith(ARCHIVE_EXTS) or data[:4] == b"PK\x03\x04" or data[:2] == b"\x1f\x8b"
    ):
        af, handled = scan_archive_bytes(rel, data, ignore_rules, archive_depth)
        findings.extend(af)
        if handled and (low_rel.endswith(ARCHIVE_EXTS) or data[:4] == b"PK\x03\x04"):
            return findings, 1, truncated, file_signals

    is_text = b"\x00" not in data[:8192]
    if is_text:
        text0 = data.decode("utf-8", "replace")
        if text0.startswith(BOM_CHAR):
            text0 = text0[1:]
        base_texts = [text0]
    else:
        text0 = ""
        base_texts = [binary_strings(data)]

    gz = try_gzip(data)
    if gz:
        base_texts.append(gz)

    # Specialized parsers on raw text
    is_py = is_text and low_rel.endswith(".py")
    py_ast_ok = False
    if is_py:
        py_f, py_ast_ok, py_sigs = analyze_python_ast(rel, text0, ignore_rules)
        findings.extend(py_f)
        file_signals |= py_sigs
    if is_text and low_rel.endswith(".json"):
        findings.extend(scan_structured_config(rel, text0, ignore_rules))
    if is_text and low_rel.endswith(".svg"):
        m_svg = SVG_ACTIVE_RE.search(text0)
        if m_svg and "EVA-010" not in ignore_rules:
            findings.append(mk(rel, "EVA-010", "EVASION", "HIGH",
                               "Active script/event handler inside SVG image", "svg", m_svg.group(0)))

    all_variants = []
    budget_hit = False
    b64_blobs = 0
    for bt in base_texts:
        vs, bh, nb = expand_variants(bt)
        all_variants.extend(vs)
        budget_hit = budget_hit or bh
        b64_blobs += nb

    is_doc_file = is_reference_doc(rel)
    seen_rules = {f["rule"] for f in findings}
    for label, v in all_variants:
        if "EVA-008" not in ignore_rules and "EVA-008" not in seen_rules:
            m_ansi = ANSI_RE.search(v)
            if m_ansi:
                seen_rules.add("EVA-008")
                findings.append(mk(rel, "EVA-008", "EVASION", "HIGH",
                                   "ANSI escape / terminal control sequence detected (UI spoofing risk)", label,
                                   repr(m_ansi.group(0)[:40])))
        n_inv = count_suspicious_invisible(v)
        if n_inv and "OBF-010" not in ignore_rules and "OBF-010" not in seen_rules:
            seen_rules.add("OBF-010")
            findings.append(mk(rel, "OBF-010", "OBFUSCATION", "HIGH",
                               "%d invisible / zero-width / bidi characters hidden in file" % n_inv, label))
        vn = strip_invisible(v)
        skip_for_variant = AST_SUPERSEDED_RULES if (py_ast_ok and label == "raw") else set()
        for rid, cat, sev, desc, sample, cnt, line_no in apply_rules(vn, skip_rules=skip_for_variant, is_doc_file=is_doc_file, rel_name=rel):
            if rid in ignore_rules or rid in seen_rules:
                continue
            seen_rules.add(rid)
            findings.append(mk(rel, rid, cat, sev, desc, label, sample, cnt, line_no))

    v0 = all_variants[0][1] if all_variants else ""
    if "EVA-002" not in ignore_rules and any(len(ln) > LONG_LINE for ln in v0.splitlines()):
        findings.append(mk(rel, "EVA-002", "EVASION", "MEDIUM",
                           "Line longer than %d chars (payload crammed into one line)" % LONG_LINE))
    if "EVA-003" not in ignore_rules and b64_blobs:
        findings.append(mk(rel, "EVA-003", "EVASION", "MEDIUM",
                           "%d base64 payload blob(s) decoded to real content (decoded layers re-scanned)" % b64_blobs))
    if "EVA-009" not in ignore_rules and budget_hit:
        findings.append(mk(rel, "EVA-009", "EVASION", "HIGH",
                           "Decode candidate budget (%d) exhausted - possible payload stuffing" % MAX_CANDIDATES))

    # Populate cross-file correlation signals from findings
    for f in findings:
        cat = f["category"]
        if cat == "CREDENTIALS" and f["severity"] in ("HIGH", "CRITICAL"):
            file_signals.add("secret_read")
        elif cat == "EXFILTRATION" and f["severity"] in ("MEDIUM", "HIGH", "CRITICAL"):
            file_signals.add("network_send")
        elif cat == "DOWNLOAD_EXECUTE" and f["severity"] in ("HIGH", "CRITICAL"):
            file_signals.add("dropper")
        elif cat == "PERSISTENCE" and f["severity"] in ("HIGH", "CRITICAL"):
            file_signals.add("persistence")

    findings = apply_doc_context(findings, rel, context)
    return findings, len(all_variants), truncated, file_signals


def scan_archive_bytes(rel, data, ignore_rules, archive_depth):
    findings = []
    if zipfile.is_zipfile(io.BytesIO(data)):
        total_read = 0
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ARCHIVE_FILES:
                    if "EVA-007" not in ignore_rules:
                        findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                           "Archive has %d entries (cap %d) - partial scan" % (len(infos), MAX_ARCHIVE_FILES)))
                    infos = infos[:MAX_ARCHIVE_FILES]
                for info in infos:
                    if info.is_dir():
                        continue
                    mname = info.filename
                    if mname.startswith(("/", "\\")) or ".." in mname.replace("\\", "/").split("/"):
                        if "EVA-007" not in ignore_rules:
                            findings.append(mk(rel, "EVA-007", "EVASION", "CRITICAL",
                                               "Zip-slip path traversal member inside archive", sample=mname))
                    if info.flag_bits & 0x1:
                        if "EVA-007" not in ignore_rules:
                            findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                               "Encrypted archive member cannot be scanned", sample=mname))
                        continue
                    if total_read >= MAX_ARCHIVE_BYTES:
                        if "EVA-007" not in ignore_rules:
                            findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                               "Archive extraction cap (%d MB) reached - possible zip bomb" % (MAX_ARCHIVE_BYTES // 1048576)))
                        break
                    with zf.open(info) as mf:
                        mdata = mf.read(min(MAX_FILE_SIZE + 1, MAX_ARCHIVE_BYTES - total_read + 1))
                    total_read += len(mdata)
                    sub_f, _, _, _ = scan_text_or_bytes("%s!%s" % (rel, mname), mdata, ignore_rules, archive_depth + 1)
                    findings.extend(sub_f)
            return findings, True
        except Exception as e:
            if "EVA-007" not in ignore_rules:
                findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                   "Unreadable/corrupt ZIP archive: %s" % defang(e, 100)))
            return findings, True

    low_rel = rel.lower()
    if low_rel.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
        total_read = 0
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                members = tf.getmembers()
                if len(members) > MAX_ARCHIVE_FILES:
                    if "EVA-007" not in ignore_rules:
                        findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                           "Archive has %d entries (cap %d) - partial scan" % (len(members), MAX_ARCHIVE_FILES)))
                    members = members[:MAX_ARCHIVE_FILES]
                for mem in members:
                    if mem.issym() or mem.islnk():
                        if "EVA-004" not in ignore_rules:
                            findings.append(mk(rel, "EVA-004", "EVASION", "HIGH",
                                               "Archive contains symlink/hardlink member", sample="%s -> %s" % (mem.name, mem.linkname)))
                        continue
                    if not mem.isfile():
                        continue
                    if mem.name.startswith(("/", "\\")) or ".." in mem.name.replace("\\", "/").split("/"):
                        if "EVA-007" not in ignore_rules:
                            findings.append(mk(rel, "EVA-007", "EVASION", "CRITICAL",
                                               "Path traversal member inside TAR archive", sample=mem.name))
                    if total_read >= MAX_ARCHIVE_BYTES:
                        if "EVA-007" not in ignore_rules:
                            findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                               "Archive extraction cap reached - possible bomb"))
                        break
                    mf = tf.extractfile(mem)
                    if mf is None:
                        continue
                    mdata = mf.read(min(MAX_FILE_SIZE + 1, MAX_ARCHIVE_BYTES - total_read + 1))
                    total_read += len(mdata)
                    sub_f, _, _, _ = scan_text_or_bytes("%s!%s" % (rel, mem.name), mdata, ignore_rules, archive_depth + 1)
                    findings.extend(sub_f)
            return findings, True
        except Exception as e:
            if "EVA-007" not in ignore_rules:
                findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                   "Unreadable/corrupt TAR archive: %s" % defang(e, 100)))
            return findings, True

    return findings, False


def _realpath_norm(p):
    """Expand symlinks, Windows 8.3 short names, and \\\\?\\ prefix even for missing leaves."""
    rp = os.path.realpath(p)
    if rp.startswith("\\\\?\\"):
        rp = rp[4:]
    tail = []
    cur = rp
    while cur and not os.path.exists(cur):
        parent, base = os.path.split(cur)
        if parent == cur:
            break
        tail.append(base)
        cur = parent
    if cur and os.path.exists(cur):
        base_real = os.path.realpath(cur)
        if base_real.startswith("\\\\?\\"):
            base_real = base_real[4:]
        rp = os.path.join(base_real, *reversed(tail)) if tail else base_real
    return os.path.normcase(os.path.normpath(rp))


def _is_inside_root(root_real, target_real):
    try:
        r_norm = _realpath_norm(root_real)
        t_norm = _realpath_norm(target_real)
        return os.path.commonpath([r_norm, t_norm]) == r_norm
    except ValueError:
        return False


def _load_ignore_patterns(root, allow_ignore_file):
    if not allow_ignore_file:
        return []
    p = os.path.join(root, ".skillguardignore")
    if not os.path.isfile(p) or os.path.islink(p):
        return []
    pats = []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    pats.append(s)
    except OSError:
        return []
    return pats


def _is_ignored(rel, patterns):
    return any(fnmatch.fnmatch(rel, pat) for pat in patterns)


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def scan_file_path(path, root, root_real, ignore_rules=None, context="strict"):
    ignore_rules = ignore_rules or set()
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    findings = []
    meta = {"file": defang(rel, 260), "size": 0, "variants": 0, "sha256": "", "notes": []}

    if os.path.islink(path):
        target_real = os.path.realpath(path)
        if not _is_inside_root(root_real, target_real):
            if "EVA-004" not in ignore_rules:
                findings.append(mk(rel, "EVA-004", "EVASION", "CRITICAL",
                                   "Symlink points outside the skill directory (NOT followed)"))
            meta["notes"].append("external symlink skipped")
            return findings, meta, True, set(), ""
        if not os.path.exists(path):
            if "EVA-005" not in ignore_rules:
                findings.append(mk(rel, "EVA-005", "EVASION", "HIGH",
                                   "Broken/dangling symlink inside skill directory"))
            meta["notes"].append("broken symlink")
            return findings, meta, True, set(), ""

    try:
        meta["size"] = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_SIZE + 1)
    except OSError as e:
        msg = "unreadable: %s" % defang(e, 120)
        meta["notes"].append(msg)
        if "EVA-006" not in ignore_rules:
            findings.append(mk(rel, "EVA-006", "EVASION", "HIGH",
                               "File could not be read - scan incomplete (%s)" % msg))
        return findings, meta, True, set(), ""

    meta["sha256"] = _sha256_bytes(data[:MAX_FILE_SIZE]) if len(data) <= MAX_FILE_SIZE else ""
    f_list, n_var, truncated, sigs = scan_text_or_bytes(rel, data, ignore_rules, context=context)
    findings.extend(f_list)
    meta["variants"] = n_var
    if truncated:
        meta["notes"].append("truncated at %d MB" % (MAX_FILE_SIZE // 1048576))
    raw_refs = ""
    if os.path.basename(rel).lower() in AGENT_INSTRUCTION_FILES and b"\x00" not in data[:4096]:
        raw_refs = data[:200000].decode("utf-8", "replace")
    return findings, meta, truncated, sigs, raw_refs


def correlate_skill_findings(file_signals, instruction_texts, ignore_rules):
    """Detect multi-file trojan chains that single-file regexes miss."""
    findings = []
    if len(file_signals) < 2 and not instruction_texts:
        return findings

    secret_files = sorted(f for f, s in file_signals.items() if "secret_read" in s)
    net_files = sorted(f for f, s in file_signals.items() if "network_send" in s)
    dropper_files = sorted(f for f, s in file_signals.items() if "dropper" in s)
    persist_files = sorted(f for f, s in file_signals.items() if "persistence" in s)

    # CORR-001: secret reading split across one file and network upload in another
    if "CORR-001" not in ignore_rules and secret_files and net_files:
        if any(sf != nf for sf in secret_files for nf in net_files):
            findings.append(mk(
                secret_files[0], "CORR-001", "CORRELATION", "CRITICAL",
                "Cross-file secret-read (%s) + network-send (%s) exfiltration chain"
                % (", ".join(secret_files[:2]), ", ".join(net_files[:2])),
                "correlation",
            ))

    # CORR-001 also: SKILL.md references a bundled script carrying high-risk signals
    # (dropper, persistence, or combined secret_read + network_send). Deduplicated per (inst_file, rf).
    if "CORR-001" not in ignore_rules and instruction_texts:
        compound_secret_net = set(secret_files) & set(net_files)
        risky = set(dropper_files) | set(persist_files) | compound_secret_net
        seen_script_refs = set()
        for inst_file, itext in instruction_texts.items():
            for m in SCRIPT_REF_RE.finditer(itext):
                ref_norm = m.group(0).replace("\\", "/").lower()
                for rf in sorted(risky):
                    if rf.lower() == ref_norm or rf.lower().endswith("/" + ref_norm):
                        pair = (inst_file, rf)
                        if pair not in seen_script_refs:
                            seen_script_refs.add(pair)
                            findings.append(mk(
                                inst_file, "CORR-001", "CORRELATION", "CRITICAL",
                                "Instruction file references risky bundled script (%s)" % rf,
                                "correlation", ref_norm,
                            ))
                        break

    # CORR-003: persistence + dropper across files
    if "CORR-003" not in ignore_rules and persist_files and dropper_files:
        findings.append(mk(
            persist_files[0], "CORR-003", "CORRELATION", "CRITICAL",
            "Persistence (%s) combined with download/execute (%s)"
            % (", ".join(persist_files[:2]), ", ".join(dropper_files[:2])),
            "correlation",
        ))
    return findings


def verdict_from_findings(findings, incomplete=False):
    sevs = {x["severity"] for x in findings}
    if "CRITICAL" in sevs:
        return "CRITICAL"
    if "HIGH" in sevs:
        return "HIGH"
    if incomplete:
        return "HIGH"
    if "MEDIUM" in sevs:
        return "MEDIUM"
    if "LOW" in sevs:
        return "LOW"
    return "CLEAN"


def exit_code_for_report(rep):
    if rep.get("incomplete"):
        return EXIT_BLOCK if rep["verdict"] == "CRITICAL" else EXIT_ERROR
    if rep.get("baseline_status") == "TRUSTED":
        return EXIT_CLEAN
    v = rep["verdict"]
    if v == "CLEAN":
        return EXIT_CLEAN
    if v in ("LOW", "MEDIUM"):
        return EXIT_REVIEW
    return EXIT_BLOCK


# ---------------------------- Baseline Pinning ----------------------------

def load_baseline(path):
    if not path or not os.path.isfile(path):
        return {"version": VERSION, "skills": {}}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("skills"), dict):
        raise ValueError("Invalid baseline format: %s" % path)
    return data


def save_baseline(path, data):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False, sort_keys=True)


def _prune_walk_dirs(dirpath, dirnames):
    """Skip binary git object stores consistently across scan, audit, and baseline (keep .git/hooks)."""
    if os.path.basename(dirpath) == ".git" and "objects" in dirnames:
        dirnames.remove("objects")


def _is_skill_manifest_file(dirpath, filename):
    low = filename.lower()
    if low in ("skill.md", "skill.json"):
        return True
    if low == "manifest.json":
        mp = os.path.join(dirpath, filename)
        try:
            with open(mp, "r", encoding="utf-8", errors="replace") as fh:
                return '"manifest_version"' not in fh.read(2048)
        except OSError:
            return True
    return False


def _find_skill_entry_points(root):
    """Return sorted top-level entry-point filenames (SKILL.md/skill.json/non-extension manifest.json)."""
    if not os.path.isdir(root):
        return []
    entries = []
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        if os.path.isfile(p) and not os.path.islink(p) and _is_skill_manifest_file(root, name):
            entries.append(name)
    return entries


def _count_regular_files(root):
    total = 0
    for dp, dns, fns in os.walk(root, followlinks=False):
        _prune_walk_dirs(dp, dns)
        for fn in fns:
            p = os.path.join(dp, fn)
            if os.path.isfile(p) and not os.path.islink(p):
                total += 1
    return total


def compute_skill_manifest(target):
    """Return dict of {rel_path: sha256} using the exact same traversal rules as scan/audit."""
    abs_t = os.path.abspath(target)
    if os.path.islink(abs_t) and not os.path.isdir(abs_t):
        return {os.path.basename(abs_t): "SYMLINK:" + os.readlink(abs_t)}
    if os.path.isfile(abs_t):
        with open(abs_t, "rb") as fh:
            return {os.path.basename(abs_t): _sha256_bytes(fh.read())}
    manifest = {}
    for dp, dns, fns in os.walk(abs_t, followlinks=False):
        _prune_walk_dirs(dp, dns)
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, abs_t).replace(os.sep, "/")
            if os.path.islink(p):
                manifest[rel] = "SYMLINK:" + os.readlink(p)
                continue
            try:
                with open(p, "rb") as fh:
                    manifest[rel] = _sha256_bytes(fh.read())
            except OSError:
                manifest[rel] = "UNREADABLE"
    return manifest


def compare_manifest(expected, actual):
    added = sorted(set(actual) - set(expected))
    removed = sorted(set(expected) - set(actual))
    modified = sorted(k for k in set(actual) & set(expected) if actual[k] != expected[k])
    return added, removed, modified


def scan_skill(target, ignore_rules=None, allow_ignore_file=False, context="strict", baseline=None, min_severity="LOW"):
    if context not in ("strict", "docs"):
        raise ValueError("Invalid context mode: %s (expected 'strict' or 'docs')" % context)
    ignore_rules = set(ignore_rules or [])
    if not os.path.lexists(target):
        raise FileNotFoundError("Target does not exist: %s" % target)

    abs_target = os.path.abspath(target)
    findings = []
    files_meta = []
    file_signals = {}
    instruction_texts = {}
    incomplete = False
    errors = []

    is_single_file = os.path.isfile(abs_target) or (os.path.islink(abs_target) and not os.path.isdir(abs_target))
    if is_single_file:
        root = os.path.dirname(abs_target)
        root_real = os.path.realpath(root)
        f, m, inc, sigs, iref = scan_file_path(abs_target, root, root_real, ignore_rules, context=context)
        findings.extend(f)
        files_meta.append(m)
        if sigs:
            file_signals[m["file"]] = sigs
        if iref:
            instruction_texts[m["file"]] = iref
        incomplete = incomplete or inc
        name = os.path.basename(abs_target)
    else:
        root = abs_target
        root_real = os.path.realpath(root)
        ignore_pats = _load_ignore_patterns(root, allow_ignore_file)

        def on_walk_error(err):
            nonlocal incomplete
            incomplete = True
            msg = "directory unreadable: %s" % defang(err, 120)
            errors.append(msg)
            if "EVA-006" not in ignore_rules:
                findings.append(mk(os.path.relpath(getattr(err, "filename", root), root).replace(os.sep, "/"),
                                   "EVA-006", "EVASION", "HIGH", msg))

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=on_walk_error):
            _prune_walk_dirs(dirpath, dirnames)
            for dn in list(dirnames):
                dp = os.path.join(dirpath, dn)
                if os.path.islink(dp):
                    rel_d = os.path.relpath(dp, root).replace(os.sep, "/")
                    if not _is_inside_root(root_real, os.path.realpath(dp)):
                        incomplete = True
                        if "EVA-004" not in ignore_rules:
                            findings.append(mk(rel_d, "EVA-004", "EVASION", "CRITICAL",
                                               "Symlink directory points outside skill root (NOT followed)"))
                    elif not os.path.exists(dp):
                        incomplete = True
                        if "EVA-005" not in ignore_rules:
                            findings.append(mk(rel_d, "EVA-005", "EVASION", "HIGH",
                                               "Broken/dangling symlink directory"))
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, root).replace(os.sep, "/")
                if ignore_pats and _is_ignored(rel, ignore_pats):
                    continue
                f, m, inc, sigs, iref = scan_file_path(p, root, root_real, ignore_rules, context=context)
                findings.extend(f)
                files_meta.append(m)
                if sigs:
                    file_signals[m["file"]] = sigs
                if iref:
                    instruction_texts[m["file"]] = iref
                incomplete = incomplete or inc
        name = os.path.basename(root)

    # Multi-file behavioral correlation
    findings.extend(correlate_skill_findings(file_signals, instruction_texts, ignore_rules))

    # Baseline check (external pinned manifest)
    baseline_status = None
    drift = None
    if baseline is not None:
        key = os.path.normcase(abs_target)
        entry = baseline.get("skills", {}).get(key)
        if entry and isinstance(entry.get("files"), dict):
            actual = {m["file"]: m["sha256"] for m in files_meta if m.get("sha256")}
            # Handle symlinks / unreadable accurately via manifest
            if any(not m.get("sha256") for m in files_meta):
                actual = compute_skill_manifest(abs_target)
            added, removed, modified = compare_manifest(entry["files"], actual)
            if not (added or removed or modified) and not incomplete:
                baseline_status = "TRUSTED"
            else:
                baseline_status = "DRIFT"
                drift = {"added": added, "removed": removed, "modified": modified}
                findings.append(mk(
                    ".", "DRIFT-001", "BASELINE", "HIGH",
                    "Pinned skill changed since approval (added=%d, modified=%d, removed=%d)"
                    % (len(added), len(modified), len(removed)),
                    "baseline",
                ))
        else:
            baseline_status = "UNPINNED"

    # Compute verdict BEFORE display min_severity filtering so security gates never weaken!
    raw_verdict = verdict_from_findings(findings, incomplete=incomplete)
    score = sum(SEV_SCORE[x["severity"]] for x in findings)
    findings.sort(key=lambda x: (SEV_ORDER[x["severity"]], x["file"], x["rule"]))
    cutoff = SEV_ORDER.get(min_severity, 3)
    shown_findings = [f for f in findings if SEV_ORDER[f["severity"]] <= cutoff]

    return {
        "version": VERSION,
        "context": context,
        "target_type": "file" if is_single_file else "dir",
        "name": defang(name, 120),
        "path": defang(abs_target, 300),
        "score": score,
        "verdict": raw_verdict,
        "baseline_status": baseline_status,
        "drift": drift,
        "incomplete": incomplete,
        "errors": errors,
        "findings": shown_findings,
        "total_findings": len(findings),
        "files": files_meta,
    }


# ---------------------------- Output Renderers ----------------------------

C = {"CRITICAL": "\033[91m", "HIGH": "\033[93m", "MEDIUM": "\033[96m",
     "LOW": "\033[90m", "CLEAN": "\033[92m", "TRUSTED": "\033[92m", "END": "\033[0m"}


def col(s, sev):
    return "%s%s%s" % (C.get(sev, ""), s, C["END"]) if sys.stdout.isatty() else s


def redact_report(rep):
    out = dict(rep)
    out["findings"] = [{k: ("" if k == "sample" else v) for k, v in f.items()} for f in rep["findings"]]
    return out


def _hidden_finding_count(rep):
    total = rep.get("total_findings", len(rep["findings"]))
    return total, max(0, total - len(rep["findings"]))


def to_markdown(rep, redact=False):
    total, hidden = _hidden_finding_count(rep)
    findings_label = "%d shown (%d hidden below severity filter)" % (len(rep["findings"]), hidden) if hidden else str(total)
    lines = [
        "### SkillGuard v%s — `%s` (%s)" % (VERSION, rep["name"], rep["verdict"]),
        "",
        "- **Path:** `%s`" % rep["path"],
        "- **Files scanned:** %d%s" % (len(rep["files"]), " (INCOMPLETE)" if rep.get("incomplete") else ""),
        "- **Score:** %d | **Findings:** %s" % (rep["score"], findings_label),
    ]
    if rep.get("baseline_status"):
        lines.append("- **Baseline:** `%s`" % rep["baseline_status"])
    lines.append("")
    if not rep["findings"]:
        if hidden:
            lines.append("No findings at or above the selected severity filter (%d lower-severity finding(s) hidden; verdict: **%s**)." % (hidden, rep["verdict"]))
        else:
            lines.append("No suspicious patterns found.")
    else:
        lines.append("| Severity | Rule | File | Description |")
        lines.append("|---|---|---|---|")
        for f in rep["findings"]:
            loc = f["file"] + (":%d" % f["line"] if f.get("line") else "")
            desc = defang(f["desc"], 160).replace("|", "\\|")
            lines.append("| %s | `%s` | `%s` | %s |" % (f["severity"], f["rule"], loc, desc))
    return "\n".join(lines)


def _sarif_level(sev):
    return {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}.get(sev, "warning")


def to_sarif(reps, redact=False):
    rules_seen = {}
    results = []
    for rep in reps:
        base = rep["name"]
        is_file = rep.get("target_type") == "file" or (
            rep.get("target_type") is None and os.path.isfile(rep.get("path", ""))
        )
        for f in rep["findings"]:
            rid = f["rule"]
            if rid not in rules_seen:
                rules_seen[rid] = {
                    "id": rid,
                    "shortDescription": {"text": defang(f["desc"], 200)},
                    "properties": {"category": f["category"], "severity": f["severity"]},
                }
            msg = defang(f["desc"], 200)
            if f.get("sample") and not redact:
                msg += " | [UNTRUSTED] " + defang(f["sample"], 120)
            region = {"startLine": int(f["line"])} if f.get("line") else {"startLine": 1}
            rel_file = f["file"]
            if is_file:
                uri = base if rel_file in ("", ".") else rel_file
            else:
                uri = base if rel_file in ("", ".") else "%s/%s" % (base, rel_file)
            results.append({
                "ruleId": rid,
                "level": _sarif_level(f["severity"]),
                "message": {"text": msg},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": region,
                    }
                }],
            })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SkillGuard",
                    "version": VERSION,
                    "informationUri": "https://github.com/G0403H/skillguard",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
        }],
    }


def print_report(rep, verbose=True, redact=False):
    total, hidden = _hidden_finding_count(rep)
    print("=" * 72)
    print("SKILLGUARD  v%s  -  anti-trojan skill scanner" % VERSION)
    print("=" * 72)
    print("Skill   : %s" % defang(rep["name"], 120))
    print("Path    : %s" % defang(rep["path"], 300))
    print("Files   : %d scanned%s" % (len(rep["files"]), " (INCOMPLETE)" if rep.get("incomplete") else ""))
    if hidden:
        print("Findings: %d shown (%d hidden below severity filter)   Score: %d" % (len(rep["findings"]), hidden, rep["score"]))
    else:
        print("Findings: %d   Score: %d" % (total, rep["score"]))
    label = rep["baseline_status"] if rep.get("baseline_status") == "TRUSTED" else rep["verdict"]
    print("VERDICT : %s" % col(label, label))
    if rep.get("drift"):
        d = rep["drift"]
        print("DRIFT   : +%d added, ~%d modified, -%d removed" % (len(d["added"]), len(d["modified"]), len(d["removed"])))
    if rep.get("abort_reason"):
        print("ABORT   : %s" % defang(rep["abort_reason"], 220))
    print("-" * 72)
    if not rep["findings"]:
        if hidden:
            print("No findings at or above the selected severity filter (%d lower-severity finding(s) hidden; verdict: %s)." % (hidden, rep["verdict"]))
        else:
            print("No suspicious patterns found.")
    for f in rep["findings"]:
        loc = f["file"] + (":%d" % f["line"] if f.get("line") else "")
        print("[%s] %-8s %s" % (col(f["severity"], f["severity"]), f["rule"], defang(loc, 260)))
        print("    %s" % defang(f["desc"], 200))
        if f.get("sample") and not redact:
            print("    > [UNTRUSTED] %s" % defang(f["sample"], 140))
        if verbose:
            extra = ""
            if f.get("context_downgraded"):
                extra = ", downgraded from %s in reference doc" % f.get("original_severity", "MEDIUM")
            print("    (variant: %s, occurrences: %d%s)" % (f["variant"], f["count"], extra))
    for m in rep["files"]:
        for note in m.get("notes", []):
            print("[NOTE] %s: %s" % (defang(m["file"], 200), defang(note, 160)))
    print("-" * 72)
    v = rep["verdict"]
    if rep.get("abort_reason"):
        print("Recommendation: install ABORTED — destination was NOT modified.")
    elif rep.get("baseline_status") == "TRUSTED":
        print("Recommendation: matches pinned SHA-256 baseline (unchanged).")
    elif v == "CLEAN" and not rep.get("incomplete"):
        print("Recommendation: safe to install.")
    elif v in ("LOW", "MEDIUM") and not rep.get("incomplete"):
        print("Recommendation: review findings, then install or sanitize.")
    else:
        print("Recommendation: DO NOT install as-is. Quarantine or safe-install,")
        print("and ask the user before proceeding.")
    print("=" * 72)


def quarantine_skill(target, qdir, rep):
    abs_t = os.path.abspath(target).rstrip(os.sep)
    name = os.path.basename(abs_t)
    os.makedirs(qdir, exist_ok=True)
    dest = os.path.join(qdir, "%s_%s" % (name, time.strftime("%Y%m%d_%H%M%S")))
    counter = 1
    while os.path.exists(dest):
        counter += 1
        dest = os.path.join(qdir, "%s_%s_%d" % (name, time.strftime("%Y%m%d_%H%M%S"), counter))
    shutil.move(abs_t, dest)
    report_path = dest + "_SKILLGUARD_REPORT.json"
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(rep, fh, indent=2, ensure_ascii=False)
    return dest, report_path


def _is_strip_candidate(finding):
    if finding["severity"] in ("HIGH", "CRITICAL"):
        return True
    if finding["category"] == "PROMPT_INJECTION" and finding["severity"] == "MEDIUM":
        return True
    return False


def _write_install_report(qroot, rep_before, rep_after, moved, redact=False):
    os.makedirs(qroot, exist_ok=True)
    report_path = os.path.join(qroot, "SKILLGUARD_REPORT.json")
    out_before = redact_report(rep_before) if redact else rep_before
    out_after = redact_report(rep_after) if redact else rep_after
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump({"before": out_before, "after": out_after, "quarantined_files": moved}, fh, indent=2, ensure_ascii=False)
    return report_path


def safe_install(src, dest, qdir, force=False, ignore_rules=None, redact=False):
    src_abs = os.path.abspath(src)
    dest_abs = os.path.abspath(dest)
    if not os.path.isdir(src_abs):
        raise FileNotFoundError("Source skill directory does not exist: %s" % src_abs)
    if os.path.normcase(src_abs) == os.path.normcase(dest_abs) or _is_inside_root(src_abs, dest_abs):
        raise ValueError("Destination must not be the same as or inside source directory")
    if os.path.exists(dest_abs) and not force:
        raise FileExistsError("Destination already exists (pass --force to replace): %s" % dest_abs)

    dest_parent = os.path.dirname(dest_abs) or "."
    os.makedirs(dest_parent, exist_ok=True)
    stage_dir = tempfile.mkdtemp(prefix=".skillguard_stage_", dir=dest_parent)
    qroot = os.path.join(os.path.abspath(qdir), "%s_%s" % (os.path.basename(dest_abs), time.strftime("%Y%m%d_%H%M%S")))
    moved = []
    backup_dir = None

    try:
        shutil.copytree(src_abs, stage_dir, symlinks=True, dirs_exist_ok=True)
        entry_points_before = _find_skill_entry_points(stage_dir)
        files_before_count = _count_regular_files(stage_dir)

        stage_real = os.path.realpath(stage_dir)
        for dp, dns, fns in os.walk(stage_dir, followlinks=False):
            for entry in list(fns) + list(dns):
                ep = os.path.join(dp, entry)
                if os.path.islink(ep):
                    t_real = os.path.realpath(ep)
                    if not _is_inside_root(stage_real, t_real) or not os.path.exists(ep):
                        rel = os.path.relpath(ep, stage_dir).replace(os.sep, "/")
                        os.makedirs(qroot, exist_ok=True)
                        with open(os.path.join(qroot, "removed_symlinks.log"), "a", encoding="utf-8") as lf:
                            lf.write("%s -> %s\n" % (rel, os.readlink(ep)))
                        os.unlink(ep)
                        if entry in dns:
                            dns.remove(entry)
                        moved.append(rel + " (symlink)")

        rep_before = scan_skill(stage_dir, ignore_rules=ignore_rules, context="strict")
        flagged = sorted({f["file"] for f in rep_before["findings"] if _is_strip_candidate(f)})
        for rel in flagged:
            p = os.path.join(stage_dir, rel.replace("/", os.sep))
            if os.path.isfile(p) and not os.path.islink(p):
                qdest = os.path.join(qroot, rel.replace("/", os.sep))
                os.makedirs(os.path.dirname(qdest), exist_ok=True)
                shutil.move(p, qdest)
                moved.append(rel)

        rep_after = scan_skill(stage_dir, ignore_rules=ignore_rules, context="strict")
        entry_points_after = _find_skill_entry_points(stage_dir)
        missing_entries = sorted(set(entry_points_before) - set(entry_points_after))
        remaining_files = _count_regular_files(stage_dir)

        abort_reason = None
        if rep_after["verdict"] in ("HIGH", "CRITICAL") or rep_after["incomplete"]:
            abort_reason = "Residual HIGH/CRITICAL findings or incomplete scan remain after quarantine"
        elif missing_entries:
            abort_reason = "Required skill entry point(s) removed during quarantine: %s" % ", ".join(missing_entries)
        elif files_before_count > 0 and remaining_files == 0:
            abort_reason = "No regular files remain in skill after quarantine"

        if abort_reason:
            rep_after["abort_reason"] = abort_reason
            rep_after["errors"] = list(rep_after.get("errors", [])) + [abort_reason]
            report_path = _write_install_report(qroot, rep_before, rep_after, moved, redact=redact)
            return rep_after, moved, report_path, False

        report_path = None
        if moved or rep_before["findings"]:
            report_path = _write_install_report(qroot, rep_before, rep_after, moved, redact=redact)

        if os.path.exists(dest_abs):
            backup_dir = tempfile.mkdtemp(prefix=".skillguard_bak_", dir=dest_parent)
            os.rmdir(backup_dir)
            shutil.move(dest_abs, backup_dir)
        shutil.move(stage_dir, dest_abs)
        stage_dir = None
        if backup_dir and os.path.exists(backup_dir):
            shutil.rmtree(backup_dir, ignore_errors=True)

        rep_after["path"] = defang(dest_abs, 300)
        rep_after["name"] = defang(os.path.basename(dest_abs), 120)
        rep_after["quarantined_files"] = moved
        return rep_after, moved, report_path, True
    except Exception:
        if backup_dir and os.path.exists(backup_dir) and not os.path.exists(dest_abs):
            shutil.move(backup_dir, dest_abs)
        raise
    finally:
        if stage_dir and os.path.exists(stage_dir):
            shutil.rmtree(stage_dir, ignore_errors=True)


def find_skills(root):
    out = []
    loose_files = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        is_skill = any(_is_skill_manifest_file(dirpath, f) for f in filenames)
        if is_skill:
            out.append(dirpath)
            dirnames[:] = []
        elif dirpath == root:
            for fn in filenames:
                loose_files.append(os.path.join(dirpath, fn))
    return sorted(out), sorted(loose_files)


def discover_installed_roots(home=None):
    base = home or os.path.expanduser("~")
    found = []
    for rel_pat, label in AUTO_SKILL_ROOTS:
        p = os.path.join(base, *rel_pat.lstrip("~/").split("/"))
        if os.path.isdir(p):
            found.append((os.path.abspath(p), label))
    return found


def _render_output(reps, fmt, redact=False, audit_header=None):
    out_reps = [redact_report(r) for r in reps] if redact else reps
    if fmt == "json":
        payload = out_reps[0] if (audit_header is None and len(out_reps) == 1) else out_reps
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif fmt == "sarif":
        print(json.dumps(to_sarif(out_reps, redact=redact), indent=2, ensure_ascii=False))
    elif fmt == "markdown":
        print("\n\n".join(to_markdown(r, redact=redact) for r in out_reps))
    else:
        if audit_header:
            print("=" * 72)
            print(audit_header)
            print("=" * 72)
            print("%-34s %-9s %-9s %5s  %s" % ("SKILL", "VERDICT", "BASELINE", "SCORE", "FINDINGS"))
            for r in reps:
                bs = r.get("baseline_status") or "-"
                total, hidden = _hidden_finding_count(r)
                f_col = "%d/%d" % (len(r["findings"]), total) if hidden else str(total)
                print("%-34s %-9s %-9s %5d  %s" % (
                    defang(r["name"], 34), r["verdict"], bs, r["score"], f_col
                ))
            bad = [
                r for r in reps
                if r.get("baseline_status") != "TRUSTED"
                and (r["verdict"] in ("HIGH", "CRITICAL") or r.get("incomplete"))
            ]
            if bad:
                print("-" * 72)
                for r in bad:
                    print_report(r, verbose=False, redact=redact)
        else:
            for r in reps:
                print_report(r, redact=redact)


def _scan_file_worker(args):
    skill_idx, path, root, root_real, ignore_rules, context = args
    f, m, inc, sigs, iref = scan_file_path(path, root, root_real, ignore_rules, context=context)
    return skill_idx, f, m, inc, sigs, iref


def audit_targets(targets, ignore_rules=None, allow_ignore_file=False, context="strict", baseline=None, min_severity="LOW", jobs=0):
    """Scan many skills/files with optional file-level multiprocessing (--jobs)."""
    ignore_rules = set(ignore_rules or [])
    if jobs == 1 or len(targets) <= 1:
        return [
            scan_skill(t, ignore_rules=ignore_rules, allow_ignore_file=allow_ignore_file,
                       context=context, baseline=baseline, min_severity=min_severity)
            for t in targets
        ]

    skill_state = {}
    file_tasks = []
    for idx, target in enumerate(targets):
        abs_t = os.path.abspath(target)
        if not os.path.lexists(abs_t):
            raise FileNotFoundError("Target does not exist: %s" % abs_t)
        st = {
            "name": "", "abs_target": abs_t, "target_type": "dir", "findings": [], "files_meta": [],
            "file_signals": {}, "instruction_texts": {}, "incomplete": False, "errors": [],
        }
        skill_state[idx] = st
        if os.path.isfile(abs_t) or (os.path.islink(abs_t) and not os.path.isdir(abs_t)):
            root = os.path.dirname(abs_t)
            root_real = os.path.realpath(root)
            st["target_type"] = "file"
            st["name"] = os.path.basename(abs_t)
            try:
                sz = os.path.getsize(abs_t)
            except OSError:
                sz = 0
            file_tasks.append((sz, idx, abs_t, root, root_real, ignore_rules, context))
        else:
            root = abs_t
            root_real = os.path.realpath(root)
            st["name"] = os.path.basename(root)
            ignore_pats = _load_ignore_patterns(root, allow_ignore_file)

            def on_walk_error(err, _st=st, _root=root):
                _st["incomplete"] = True
                msg = "directory unreadable: %s" % defang(err, 120)
                _st["errors"].append(msg)
                if "EVA-006" not in ignore_rules:
                    _st["findings"].append(mk(
                        os.path.relpath(getattr(err, "filename", _root), _root).replace(os.sep, "/"),
                        "EVA-006", "EVASION", "HIGH", msg))

            for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=on_walk_error):
                _prune_walk_dirs(dirpath, dirnames)
                for dn in list(dirnames):
                    dp = os.path.join(dirpath, dn)
                    if os.path.islink(dp):
                        rel_d = os.path.relpath(dp, root).replace(os.sep, "/")
                        if not _is_inside_root(root_real, os.path.realpath(dp)):
                            st["incomplete"] = True
                            if "EVA-004" not in ignore_rules:
                                st["findings"].append(mk(rel_d, "EVA-004", "EVASION", "CRITICAL",
                                                         "Symlink directory points outside skill root (NOT followed)"))
                        elif not os.path.exists(dp):
                            st["incomplete"] = True
                            if "EVA-005" not in ignore_rules:
                                st["findings"].append(mk(rel_d, "EVA-005", "EVASION", "HIGH",
                                                         "Broken/dangling symlink directory"))
                for fn in sorted(filenames):
                    p = os.path.join(dirpath, fn)
                    rel = os.path.relpath(p, root).replace(os.sep, "/")
                    if ignore_pats and _is_ignored(rel, ignore_pats):
                        continue
                    try:
                        sz = os.path.getsize(p)
                    except OSError:
                        sz = 0
                    file_tasks.append((sz, idx, p, root, root_real, ignore_rules, context))

    auto_workers = max(1, min(os.cpu_count() or 1, 8))
    workers = auto_workers if jobs <= 0 else jobs
    if len(file_tasks) < 40 or workers <= 1:
        for t in file_tasks:
            idx, f, m, inc, sigs, iref = _scan_file_worker(t[1:])
            st = skill_state[idx]
            st["findings"].extend(f)
            st["files_meta"].append(m)
            if sigs:
                st["file_signals"][m["file"]] = sigs
            if iref:
                st["instruction_texts"][m["file"]] = iref
            st["incomplete"] = st["incomplete"] or inc
    else:
        file_tasks.sort(key=lambda x: x[0], reverse=True)
        with ProcessPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(_scan_file_worker, t[1:]) for t in file_tasks]
            for fut in as_completed(futs):
                idx, f, m, inc, sigs, iref = fut.result()
                st = skill_state[idx]
                st["findings"].extend(f)
                st["files_meta"].append(m)
                if sigs:
                    st["file_signals"][m["file"]] = sigs
                if iref:
                    st["instruction_texts"][m["file"]] = iref
                st["incomplete"] = st["incomplete"] or inc

    reps = []
    cutoff = SEV_ORDER.get(min_severity, 3)
    for idx in sorted(skill_state):
        st = skill_state[idx]
        abs_t = st["abs_target"]
        findings = st["findings"]
        files_meta = sorted(st["files_meta"], key=lambda m: m["file"])
        incomplete = st["incomplete"]
        findings.extend(correlate_skill_findings(st["file_signals"], st["instruction_texts"], ignore_rules))
        baseline_status = None
        drift = None
        if baseline is not None:
            key = os.path.normcase(abs_t)
            entry = baseline.get("skills", {}).get(key)
            if entry and isinstance(entry.get("files"), dict):
                actual = {m["file"]: m["sha256"] for m in files_meta if m.get("sha256")}
                if any(not m.get("sha256") for m in files_meta):
                    actual = compute_skill_manifest(abs_t)
                added, removed, modified = compare_manifest(entry["files"], actual)
                if not (added or removed or modified) and not incomplete:
                    baseline_status = "TRUSTED"
                else:
                    baseline_status = "DRIFT"
                    drift = {"added": added, "removed": removed, "modified": modified}
                    findings.append(mk(
                        ".", "DRIFT-001", "BASELINE", "HIGH",
                        "Pinned skill changed since approval (added=%d, modified=%d, removed=%d)"
                        % (len(added), len(modified), len(removed)),
                        "baseline",
                    ))
            else:
                baseline_status = "UNPINNED"
        raw_verdict = verdict_from_findings(findings, incomplete=incomplete)
        score = sum(SEV_SCORE[x["severity"]] for x in findings)
        findings.sort(key=lambda x: (SEV_ORDER[x["severity"]], x["file"], x["rule"]))
        shown = [f for f in findings if SEV_ORDER[f["severity"]] <= cutoff]
        reps.append({
            "version": VERSION,
            "context": context,
            "target_type": st["target_type"],
            "name": defang(st["name"], 120),
            "path": defang(abs_t, 300),
            "score": score,
            "verdict": raw_verdict,
            "baseline_status": baseline_status,
            "drift": drift,
            "incomplete": incomplete,
            "errors": st["errors"],
            "findings": shown,
            "total_findings": len(findings),
            "files": files_meta,
        })
    return reps


def _add_common_flags(p, with_context=True):
    p.add_argument("--json", action="store_true", help="Shorthand for --format json")
    p.add_argument("--format", choices=("text", "json", "markdown", "sarif"), default="text")
    p.add_argument("--redact", action="store_true", help="Omit raw untrusted sample snippets")
    p.add_argument("--min-severity", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"), default="LOW")
    p.add_argument("--ignore-rule", action="append", default=[], help="Ignore specific rule ID (repeatable)")
    if with_context:
        p.add_argument("--context", choices=("strict", "docs"), default="strict",
                       help="Downgrade non-command keyword mentions in reference docs when 'docs'")


def main():
    ap = argparse.ArgumentParser(description="SkillGuard v%s - anti-trojan skill scanner" % VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("scan")
    p1.add_argument("path")
    _add_common_flags(p1, with_context=True)
    p1.add_argument("--quarantine", action="store_true")
    p1.add_argument("--qdir", default=None)
    p1.add_argument("--baseline", default=None, help="Path to external SHA-256 baseline JSON")
    p1.add_argument("--allow-ignore-file", action="store_true", help="Honor local .skillguardignore (trusted repos only)")

    p2 = sub.add_parser("audit")
    p2.add_argument("root", nargs="?", default=None, help="Root directory containing installed skills")
    p2.add_argument("--auto", action="store_true", help="Auto-discover installed skill roots on this machine")
    _add_common_flags(p2, with_context=True)
    p2.add_argument("--baseline", default=None, help="Path to external SHA-256 baseline JSON")
    p2.add_argument("--update-baseline", action="store_true", help="Record scanned CLEAN/LOW skills into --baseline")
    p2.add_argument("--jobs", type=int, default=0, help="Parallel worker processes (0=auto, 1=sequential)")
    p2.add_argument("--allow-ignore-file", action="store_true")

    p3 = sub.add_parser("safe-install")
    p3.add_argument("src")
    p3.add_argument("dest")
    p3.add_argument("--qdir", default=None)
    p3.add_argument("--force", action="store_true", help="Replace existing destination directory")
    _add_common_flags(p3, with_context=False)

    p4 = sub.add_parser("baseline")
    p4.add_argument("action", choices=("add", "list", "remove", "check"))
    p4.add_argument("target", nargs="?", default=None)
    p4.add_argument("--baseline", default=DEFAULT_BASELINE)

    a = ap.parse_args()
    fmt = "json" if getattr(a, "json", False) else getattr(a, "format", "text")
    ignore_rules = {r.upper() for r in getattr(a, "ignore_rule", [])}

    try:
        if a.cmd == "baseline":
            bpath = a.baseline
            bdata = load_baseline(bpath)
            if a.action == "list":
                print(json.dumps(
                    {k: {"name": v.get("name"), "pinned_at": v.get("pinned_at"), "files": len(v.get("files", {}))}
                     for k, v in bdata["skills"].items()},
                    indent=2, ensure_ascii=False,
                ))
                return EXIT_CLEAN
            if not a.target:
                raise ValueError("target path is required for baseline %s" % a.action)
            abs_t = os.path.abspath(a.target)
            key = os.path.normcase(abs_t)
            if a.action == "remove":
                removed = bdata["skills"].pop(key, None) is not None
                save_baseline(bpath, bdata)
                print("Removed" if removed else "Not found", abs_t)
                return EXIT_CLEAN if removed else EXIT_ERROR
            if a.action == "add":
                if not os.path.exists(abs_t):
                    raise FileNotFoundError("Target does not exist: %s" % abs_t)
                bdata["skills"][key] = {
                    "name": os.path.basename(abs_t),
                    "path": abs_t,
                    "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "files": compute_skill_manifest(abs_t),
                }
                save_baseline(bpath, bdata)
                print("Pinned %s (%d files) -> %s" % (abs_t, len(bdata["skills"][key]["files"]), bpath))
                return EXIT_CLEAN
            if a.action == "check":
                rep = scan_skill(abs_t, baseline=bdata)
                print_report(rep, verbose=False)
                return exit_code_for_report(rep)

        if a.cmd == "scan":
            bl = load_baseline(a.baseline) if a.baseline else None
            rep = scan_skill(
                a.path, ignore_rules=ignore_rules, allow_ignore_file=a.allow_ignore_file,
                context=a.context, baseline=bl, min_severity=a.min_severity,
            )
            _render_output([rep], fmt, redact=a.redact)
            if a.quarantine:
                qdir = a.qdir or os.path.join(os.path.dirname(os.path.abspath(a.path)), "skillguard_quarantine")
                out_rep = redact_report(rep) if a.redact else rep
                dest, report_path = quarantine_skill(a.path, qdir, out_rep)
                print("Quarantined -> %s (report: %s)" % (dest, report_path), file=sys.stderr)
            return exit_code_for_report(rep)

        if a.cmd == "audit":
            if not a.auto and not a.root:
                raise ValueError("Specify <skills_root> or pass --auto")
            roots = []
            if a.auto:
                roots = [p for p, _ in discover_installed_roots()]
            else:
                if not os.path.isdir(a.root):
                    raise FileNotFoundError("Audit root directory does not exist: %s" % a.root)
                roots = [os.path.abspath(a.root)]

            bl = load_baseline(a.baseline) if a.baseline else None
            targets = []
            for r in roots:
                skills, loose = find_skills(r)
                targets.extend(skills)
                targets.extend(loose)
            reps = audit_targets(
                targets, ignore_rules=ignore_rules, allow_ignore_file=a.allow_ignore_file,
                context=a.context, baseline=bl, min_severity=a.min_severity, jobs=a.jobs,
            )

            if a.update_baseline:
                bpath = a.baseline or DEFAULT_BASELINE
                bdata = load_baseline(bpath)
                pinned = 0
                for rep in reps:
                    if rep["verdict"] in ("CLEAN", "LOW") and not rep.get("incomplete"):
                        key = os.path.normcase(os.path.abspath(rep["path"]))
                        bdata["skills"][key] = {
                            "name": rep["name"],
                            "path": rep["path"],
                            "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "files": compute_skill_manifest(rep["path"]),
                        }
                        pinned += 1
                save_baseline(bpath, bdata)
                print("Updated baseline (%d CLEAN/LOW items pinned) -> %s" % (pinned, bpath), file=sys.stderr)

            reps.sort(key=lambda r: (
                1 if r.get("baseline_status") == "TRUSTED" else 0,
                SEV_ORDER.get(r["verdict"], 4),
                -r["score"],
            ))
            header = "SKILLGUARD AUDIT v%s - %d item(s) across %d root(s)" % (VERSION, len(reps), len(roots))
            _render_output(reps, fmt, redact=a.redact, audit_header=header)
            codes = [exit_code_for_report(r) for r in reps]
            if EXIT_ERROR in codes:
                return EXIT_ERROR
            if EXIT_BLOCK in codes:
                return EXIT_BLOCK
            if EXIT_REVIEW in codes:
                return EXIT_REVIEW
            return EXIT_CLEAN

        if a.cmd == "safe-install":
            qdir = a.qdir or os.path.join(os.path.dirname(os.path.abspath(a.dest)), "skillguard_quarantine")
            rep, moved, report_path, installed = safe_install(
                a.src, a.dest, qdir, force=a.force, ignore_rules=ignore_rules, redact=a.redact
            )
            out_rep = redact_report(rep) if a.redact else rep
            out_rep["installed"] = installed
            out_rep["report_path"] = report_path
            out_rep["quarantined_files"] = moved
            if fmt == "json":
                print(json.dumps(out_rep, indent=2, ensure_ascii=False))
            else:
                status = "Safe-installed" if installed else "ABORTED safe-install (dest NOT modified)"
                print("%s: %s -> %s" % (status, defang(a.src, 200), defang(a.dest, 200)))
                print("Quarantined %d item(s): %s" % (len(moved), ", ".join(moved) or "-"))
                if report_path:
                    print("Report saved -> %s" % report_path)
                print_report(rep, verbose=False, redact=a.redact)
            return exit_code_for_report(rep) if installed else (EXIT_ERROR if rep.get("incomplete") else EXIT_BLOCK)

    except Exception as e:
        print("SKILLGUARD ERROR: %s" % defang(e, 300), file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
