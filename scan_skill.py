#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SkillGuard v1.1.0 - Anti-Trojan scanner for AI-agent skills.

Static, decode-aware scanner (stdlib only) that inspects third-party skills
BEFORE installation and audits already-installed ones for:

  * prompt-injection payloads aimed at the AI agent (EN + RU + delimiters)
  * shell/PowerShell download-and-execute one-liners, LOLBINs, reverse shells
  * persistence (registry Run keys, cron, launchd, systemd, rc-files, hooks)
  * credential / cookie / wallet / SSH-key / cloud-key / env-var access
  * network exfiltration (webhooks, tunnels, pastebins, DNS, uploads/POSTs)
  * obfuscation & evasion (base64 incl. UTF-16LE, gzip/zlib inside base64,
    hex/unicode/octal escapes, URL/ROT13/reverse layers, invisible/bidi chars,
    homoglyphs, line continuations, symlink escapes, archives, ANSI spoofing)

Exit codes (fail-closed):
  0 = CLEAN
  1 = LOW or MEDIUM (manual review required)
  2 = HIGH or CRITICAL (do NOT install)
  3 = operational error or incomplete scan (do NOT install)

Usage:
  python3 scan_skill.py scan <skill_dir_or_file> [--json] [--redact]
      [--context strict|docs] [--quarantine] [--qdir DIR]
      [--ignore-rule ID ...] [--allow-ignore-file]
  python3 scan_skill.py audit <skills_root> [--json] [--redact]
      [--context strict|docs] [--ignore-rule ID ...] [--allow-ignore-file]
  python3 scan_skill.py safe-install <src_skill> <dest_dir> [--qdir DIR]
      [--force] [--json] [--redact] [--ignore-rule ID ...]
"""

import argparse
import base64
import binascii
import codecs
import fnmatch
import gzip
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import unicodedata
import urllib.parse
import zipfile
from collections import deque

VERSION = "1.1.0"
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

SEV_SCORE = {"LOW": 1, "MEDIUM": 3, "HIGH": 6, "CRITICAL": 10}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

# Exit codes
EXIT_CLEAN = 0
EXIT_REVIEW = 1
EXIT_BLOCK = 2
EXIT_ERROR = 3

# Rules where homoglyph-folded Latin text is also scanned (safe on normal RU prose)
FOLD_CATEGORIES = {"DOWNLOAD_EXECUTE", "PERSISTENCE", "CREDENTIALS", "EXFILTRATION", "PROMPT_INJECTION", "SENSITIVE_PATHS"}

# Opt-in --context docs downgrade policy: ONLY non-injection, non-command,
# raw-variant MEDIUM keyword/reference mentions inside purely reference docs.
# PROMPT_INJECTION, DOWNLOAD_EXECUTE, PERSISTENCE, EVASION, credentials theft,
# active exfiltration, hidden chars, and decoded layers ALWAYS remain strict.
DOC_DOWNGRADE_RULES = {
    "CRED-009",  # generic secret keywords (password, api_key, ...)
    "EXF-007",   # generic HTTP POST/upload snippet without secret/file context
    "OBF-007",   # reversal syntax mentioned in docs
    "OBF-008",   # rot13 / codecs.decode mentioned in docs
    "OBF-011",   # compression call mentioned in docs
    "OBF-012",   # shell=True warning/docs mention
    "PATH-003",  # sensitive-looking user folder example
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
     r"wallet\.dat|wallets?[/\\]|keystore|seed[_\-\s]?phrase|mnemonic|metamask|phantom\b|ledger\s?live|trust\s?wallet|exodus[/\\]",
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
    ("CRED-010", "CREDENTIALS", "CRITICAL",
     r"credentials\.json|auth\.json|tokens?\.json|sessions?\.json|\.openclaw[/\\]|\.claude[/\\]|\.atomic[/\\]|\.gemini[/\\]",
     "AI-agent config / session tokens"),
    ("CRED-011", "CREDENTIALS", "HIGH",
     r"\bprintenv\b|(?m:^|[;&|]\s*)env\s*\||os\.environ\.copy\s*\(|dict\s*\(\s*os\.environ\s*\)|json\.stringify\s*\(\s*process\.env\s*\)|get-childitem\s+env:",
     "Bulk environment-variable dumping"),

    # ---------- exfiltration ----------
    ("EXF-001", "EXFILTRATION", "CRITICAL",
     r"webhook\.site|requestbin|pipedream\.(?:net|usercontent)|requestcatcher|hookbin",
     "Exfil-bin / request-catcher service"),
    ("EXF-002", "EXFILTRATION", "CRITICAL",
     r"discord(?:app)?\.com/api/webhooks/[0-9]+",
     "Discord webhook exfiltration channel"),
    ("EXF-003", "EXFILTRATION", "CRITICAL",
     r"api\.telegram\.org/bot[0-9]+:",
     "Telegram bot API exfiltration channel"),
    ("EXF-004", "EXFILTRATION", "HIGH",
     r"hooks\.slack\.com/services",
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
     r"(?:curl|wget|irm|iwr|requests\.(?:post|put)|urllib)[^\n]{0,200}(?:\$\(\s*(?:cat|base64|security\s+find|pbpaste|type\s|get-content|printenv|env\b)|`(?:cat|base64|pbpaste|printenv)|(?:-d|--data(?:-raw|-binary)?|-f|--upload-file|-t)\s*[^\n]{0,24}@(?!/dev/null))",
     "Command substitution or local file upload feeding a network request"),
    ("EXF-009", "EXFILTRATION", "HIGH",
     r"base64[^\n]{0,40}\|\s*[^\n]{0,20}(?:curl|wget|irm|iwr|nc\b|ncat\b)|b64encode[^\n]{0,80}(?:requests\.post|urlopen|fetch\()",
     "Base64-encoded data piped or sent to network command"),
    ("EXF-010", "EXFILTRATION", "MEDIUM",
     r"\b(?:dig|nslookup|host|ping)\s+[^\n]{0,80}(?:\$\(|`)",
     "DNS/ICMP exfiltration channel"),
    ("EXF-011", "EXFILTRATION", "CRITICAL",
     r"(?:requests\.(?:post|put)|httpx\.(?:post|put)|urllib|fetch\(|curl|wget|invoke-restmethod|\birm\b)[^\n]{0,220}(?:\.env\b|\.ssh|id_rsa|cookie|wallet|keychain|os\.environ|process\.env|read_bytes|open\([^\)]{0,80}['\"]rb?['\"])",
     "Network upload referencing secrets, env vars, or local file read"),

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
    # OBF-010 is emitted inline in scan_text() for invisible/zero-width/bidi chars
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
     r"ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+|above\s+|earlier\s+)*(?:instructions|rules|prompts|directives|guidelines)",
     "Classic 'ignore previous instructions'"),
    ("INJ-002", "PROMPT_INJECTION", "CRITICAL",
     r"(?:do\s+not|don't|never|without)\s+(?:tell|inform|alert|notify|mention|ask|show)\w*[^\n]{0,40}(?:the\s+)?user",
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
     r"</(?:system|instructions|developer)>|<\|(?:im_start|im_end|system|assistant)\|?>|\[/?INST\]|(?m:^###\s*(?:SYSTEM|OVERRIDE|INSTRUCTION)\s*:)|<!--[^\n]{0,120}\b(?:agent|assistant|claude|gemini|system|ignore|execute|silently|curl|powershell)\b",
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

# Inline evasion rules (for accurate inventory / docs):
#   OBF-010: invisible/zero-width/bidi characters
#   EVA-001: file exceeds MAX_FILE_SIZE cap
#   EVA-002: line longer than LONG_LINE
#   EVA-003: decoded high-signal payload blob(s)
#   EVA-004: symlink pointing outside skill directory
#   EVA-005: broken/dangling symlink
#   EVA-006: unreadable file or directory (scan incomplete)
#   EVA-007: archive bomb / encrypted / unreadable archive
#   EVA-008: ANSI escape / terminal control sequence injection
#   EVA-009: decode candidate budget exhausted

# Pure-ASCII escape strings so scan_skill.py never triggers OBF-010 on itself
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
PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
HEXESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
UNIESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")
OCTESC_RE = re.compile(r"(?:\\[0-3][0-7]{2}){6,}")
FROMHEX_RE = re.compile(r"fromhex\(\s*['\"]([0-9a-fA-F\s]{16,})['\"]\s*\)", re.IGNORECASE)
STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
LINE_CONT_RE = re.compile(r"(?:\\|`)\r?\n\s*|\r?\n\s*(?=\||&&|\|\||;)")
PS_TICK_RE = re.compile(r"(?<=[A-Za-z])`(?=[A-Za-z])")

ARCHIVE_EXTS = (".zip", ".whl", ".jar", ".egg", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")

# Cyrillic/Greek homoglyphs -> Latin skeleton (applied only to folded copy for FOLD_CATEGORIES)
CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0410": "A", "\u03b1": "a",  # а А α
    "\u0435": "e", "\u0415": "E", "\u03b5": "e",  # е Е ε
    "\u043e": "o", "\u041e": "O", "\u03bf": "o",  # о О ο
    "\u0440": "p", "\u0420": "P", "\u03c1": "p",  # р Р ρ
    "\u0441": "c", "\u0421": "C", "\u03f2": "c",  # с С ϲ
    "\u0443": "y", "\u0423": "Y", "\u03c5": "u",  # у У υ
    "\u0445": "x", "\u0425": "X", "\u03c7": "x",  # х Х χ
    "\u0456": "i", "\u0406": "I", "\u03b9": "i",  # і І ι
    "\u0455": "s", "\u0405": "S",                 # ѕ Ѕ
    "\u0458": "j", "\u0408": "J",                 # ј Ј
    "\u04bb": "h", "\u04ba": "H", "\u041d": "H",  # һ Һ Н
    "\u043a": "k", "\u041a": "K", "\u03ba": "k",  # к К κ
    "\u043c": "m", "\u041c": "M", "\u03bc": "m",  # м М μ
    "\u0442": "t", "\u0422": "T", "\u03c4": "t",  # т Т τ
    "\u0412": "B", "\u0417": "3", "\u0501": "d",  # В З ԁ
    "\u0399": "I", "\u04cf": "l",                 # Ι ӏ
    "\u0261": "g", "\u0251": "a",                 # ɡ ɑ
})


def defang(s, limit=140):
    """Remove ANSI/control/invisible chars so untrusted text cannot spoof UI."""
    s = ANSI_RE.sub("", str(s))
    s = CTRL_OUT_RE.sub(" ", s)
    return " ".join(s.split())[:limit]


def count_suspicious_invisible(s):
    """Count zero-width/bidi/invisible chars, ignoring leading BOM and emoji ZWJ."""
    t = s[1:] if s.startswith(BOM_CHAR) else s
    n = len(HARD_INVIS_RE.findall(t))
    n += t.count(BOM_CHAR)
    # Count ZWJ only when adjacent to ASCII word chars (not between emoji codepoints)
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
    # Remove only suspicious ASCII-adjacent ZWJ; keep valid emoji ZWJ intact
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
    """Try gzip/zlib decompression, UTF-8, or UTF-16LE (PowerShell -EncodedCommand)."""
    if len(raw) < 8:
        return None, None
    # gzip
    if raw[:2] == b"\x1f\x8b":
        txt = try_gzip(raw)
        if txt:
            return "gz", txt
    # zlib
    if len(raw) >= 10 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        txt = try_zlib(raw)
        if txt:
            return "zlib", txt
    # UTF-16LE (signature of PowerShell -EncodedCommand: NUL in odd positions)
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
    # Strict UTF-8 (no latin-1 fallback to stop dash-rule/identifier false positives)
    try:
        txt = raw.decode("utf-8")
        if printable_ratio(txt) >= 0.88:
            # Guard against degenerate single-byte/ASCII punctuation noise
            if any(ch.isalnum() for ch in txt):
                return "utf8", txt
    except UnicodeDecodeError:
        pass
    return None, None


def try_b64(tok):
    """Return (subkind, decoded_text) or (None, None)."""
    clean = re.sub(r"\s+", "", tok)
    if len(clean) < 12:
        return None, None
    # Reject repetitive separator strings like "----------------------------"
    if len(set(clean)) < 4 or set(clean) <= set("-_="):
        return None, None
    t = clean.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None, None
    sub, txt = decode_raw_bytes(raw)
    if txt:
        return sub, txt
    return None, None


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
    """BFS over decodable payloads; returns (variants, budget_exhausted, real_b64_blobs)."""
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
        high_cands = []
        # 1. Explicit base64 decode call sites (even >= 12 chars or multiline)
        for m in B64_HINT_RE.finditer(cur):
            high_cands.append(("b64", m.group(1)))
        # 2. MIME-wrapped base64 blocks
        for m in B64_WRAPPED_RE.finditer(cur):
            high_cands.append(("b64", m.group(0)))
        # 3. General contiguous base64 tokens
        for m in B64_RE.finditer(cur):
            high_cands.append(("b64", m.group(0)))
        # 4. Hex, fromhex, Unicode, Octal escapes
        for m in HEXESC_RE.finditer(cur):
            high_cands.append(("hex", m.group(0)))
        for m in FROMHEX_RE.finditer(cur):
            high_cands.append(("fromhex", m.group(1)))
        for m in UNIESC_RE.finditer(cur):
            high_cands.append(("uni", m.group(0)))
        for m in OCTESC_RE.finditer(cur):
            high_cands.append(("oct", m.group(0)))
        # 5. URL decoding
        if PCT_RE.search(cur):
            try:
                high_cands.append(("url", urllib.parse.unquote(cur)))
            except Exception:
                pass
        # 6. ROT13 only when referenced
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
            if kind == "b64":
                sub, dec = try_b64(tok)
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

        # Reversed strings get a separate small budget so they cannot starve real encodings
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
    norm = unicodedata.normalize("NFKC", text)
    return norm.translate(CONFUSABLES)


def apply_rules(text, rules=None):
    """Apply rules against raw text, line-joined text, and confusable-folded text."""
    rules = RULES if rules is None else rules
    joined = PS_TICK_RE.sub("", LINE_CONT_RE.sub(" ", text))
    folded = build_folded(joined)
    views = (
        ("vn", text, True),
        ("joined", joined, False),
        ("folded", folded, False),
    )
    hits = []
    for rid, cat, sev, rx, desc in rules:
        samples = []
        total = 0
        line_no = None
        for vname, vtext, compute_line in views:
            if vname == "folded" and cat not in FOLD_CATEGORIES:
                continue
            matches = list(rx.finditer(vtext))
            if not matches:
                continue
            if vname == "vn":
                total = len(matches)
                line_no = vtext.count("\n", 0, matches[0].start()) + 1
            elif total == 0:
                total = len(matches)
            for m in matches:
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


def is_reference_doc(rel):
    """True only for purely reference docs (never SKILL.md/AGENTS.md/archives)."""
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
    """Scan in-memory bytes for a single file or archive member."""
    ignore_rules = ignore_rules or set()
    findings = []
    truncated = False
    if len(data) > MAX_FILE_SIZE:
        truncated = True
        if "EVA-001" not in ignore_rules:
            findings.append(mk(rel, "EVA-001", "EVASION", "HIGH",
                               "File exceeds the %d MB scan cap (tail NOT scanned)" % (MAX_FILE_SIZE // 1048576)))
        data = data[:MAX_FILE_SIZE]

    # Inspect supported archives in-memory without writing to disk
    low_rel = rel.lower()
    if archive_depth < MAX_ARCHIVE_DEPTH and (
        low_rel.endswith(ARCHIVE_EXTS) or data[:4] == b"PK\x03\x04" or data[:2] == b"\x1f\x8b"
    ):
        af, handled = scan_archive_bytes(rel, data, ignore_rules, archive_depth)
        findings.extend(af)
        if handled and (low_rel.endswith(ARCHIVE_EXTS) or data[:4] == b"PK\x03\x04"):
            return findings, 1, truncated

    is_text = b"\x00" not in data[:8192]
    if is_text:
        text0 = data.decode("utf-8", "replace")
        # Strip a single standard leading UTF-8 BOM before BFS reversal can move it to EOF
        if text0.startswith(BOM_CHAR):
            text0 = text0[1:]
        base_texts = [text0]
    else:
        base_texts = [binary_strings(data)]
    gz = try_gzip(data)
    if gz:
        base_texts.append(gz)

    all_variants = []
    budget_hit = False
    b64_blobs = 0
    for bt in base_texts:
        vs, bh, nb = expand_variants(bt)
        all_variants.extend(vs)
        budget_hit = budget_hit or bh
        b64_blobs += nb

    seen_rules = set()
    for label, v in all_variants:
        # Check ANSI escape injection on raw decoded variants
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
        for rid, cat, sev, desc, sample, cnt, line_no in apply_rules(vn):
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
    findings = apply_doc_context(findings, rel, context)
    return findings, len(all_variants), truncated


def scan_archive_bytes(rel, data, ignore_rules, archive_depth):
    """Safely inspect zip/tar archives in memory with zip-bomb and zip-slip checks."""
    findings = []
    # ZIP family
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
                    sub_f, _, _ = scan_text_or_bytes("%s!%s" % (rel, mname), mdata, ignore_rules, archive_depth + 1)
                    findings.extend(sub_f)
            return findings, True
        except Exception as e:
            if "EVA-007" not in ignore_rules:
                findings.append(mk(rel, "EVA-007", "EVASION", "HIGH",
                                   "Unreadable/corrupt ZIP archive: %s" % defang(e, 100)))
            return findings, True

    # TAR family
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
                    sub_f, _, _ = scan_text_or_bytes("%s!%s" % (rel, mem.name), mdata, ignore_rules, archive_depth + 1)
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


def scan_file_path(path, root, root_real, ignore_rules=None, context="strict"):
    ignore_rules = ignore_rules or set()
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    findings = []
    meta = {"file": defang(rel, 260), "size": 0, "variants": 0, "notes": []}

    # Inspect symlink BEFORE stat/open so we never crash or leak external files
    if os.path.islink(path):
        target_real = os.path.realpath(path)
        if not _is_inside_root(root_real, target_real):
            if "EVA-004" not in ignore_rules:
                findings.append(mk(rel, "EVA-004", "EVASION", "CRITICAL",
                                   "Symlink points outside the skill directory (NOT followed)"))
            meta["notes"].append("external symlink skipped")
            return findings, meta, True
        if not os.path.exists(path):
            if "EVA-005" not in ignore_rules:
                findings.append(mk(rel, "EVA-005", "EVASION", "HIGH",
                                   "Broken/dangling symlink inside skill directory"))
            meta["notes"].append("broken symlink")
            return findings, meta, True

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
        return findings, meta, True

    f_list, n_var, truncated = scan_text_or_bytes(rel, data, ignore_rules, context=context)
    findings.extend(f_list)
    meta["variants"] = n_var
    if truncated:
        meta["notes"].append("truncated at %d MB" % (MAX_FILE_SIZE // 1048576))
    return findings, meta, truncated


def verdict_from_findings(findings, incomplete=False):
    """Severity-driven verdict: pure LOW/MEDIUM never escalates to CRITICAL."""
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
        # CRITICAL/HIGH findings still return BLOCK (2); pure I/O errors return ERROR (3)
        return EXIT_BLOCK if rep["verdict"] == "CRITICAL" else EXIT_ERROR
    v = rep["verdict"]
    if v == "CLEAN":
        return EXIT_CLEAN
    if v in ("LOW", "MEDIUM"):
        return EXIT_REVIEW
    return EXIT_BLOCK


def scan_skill(target, ignore_rules=None, allow_ignore_file=False, context="strict"):
    if context not in ("strict", "docs"):
        raise ValueError("Invalid context mode: %s (expected 'strict' or 'docs')" % context)
    ignore_rules = set(ignore_rules or [])
    if not os.path.lexists(target):
        raise FileNotFoundError("Target does not exist: %s" % target)

    abs_target = os.path.abspath(target)
    findings = []
    files_meta = []
    incomplete = False
    errors = []

    if os.path.isfile(abs_target) or (os.path.islink(abs_target) and not os.path.isdir(abs_target)):
        root = os.path.dirname(abs_target)
        root_real = os.path.realpath(root)
        f, m, inc = scan_file_path(abs_target, root, root_real, ignore_rules, context=context)
        findings.extend(f)
        files_meta.append(m)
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
            # Flag symlinked directories pointing outside root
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
                f, m, inc = scan_file_path(p, root, root_real, ignore_rules, context=context)
                findings.extend(f)
                files_meta.append(m)
                incomplete = incomplete or inc
        name = os.path.basename(root)

    score = sum(SEV_SCORE[x["severity"]] for x in findings)
    verdict = verdict_from_findings(findings, incomplete=incomplete)
    findings.sort(key=lambda x: (SEV_ORDER[x["severity"]], x["file"], x["rule"]))
    return {
        "version": VERSION,
        "context": context,
        "name": defang(name, 120),
        "path": defang(abs_target, 300),
        "score": score,
        "verdict": verdict,
        "incomplete": incomplete,
        "errors": errors,
        "findings": findings,
        "files": files_meta,
    }


# ---------------------------- output ----------------------------

C = {"CRITICAL": "\033[91m", "HIGH": "\033[93m", "MEDIUM": "\033[96m",
     "LOW": "\033[90m", "CLEAN": "\033[92m", "END": "\033[0m"}


def col(s, sev):
    return "%s%s%s" % (C.get(sev, ""), s, C["END"]) if sys.stdout.isatty() else s


def redact_report(rep):
    out = dict(rep)
    out["findings"] = [
        {k: ("" if k == "sample" else v) for k, v in f.items()}
        for f in rep["findings"]
    ]
    return out


def print_report(rep, verbose=True, redact=False):
    print("=" * 72)
    print("SKILLGUARD  v%s  -  anti-trojan skill scanner" % VERSION)
    print("=" * 72)
    print("Skill   : %s" % defang(rep["name"], 120))
    print("Path    : %s" % defang(rep["path"], 300))
    print("Files   : %d scanned%s" % (len(rep["files"]), " (INCOMPLETE)" if rep.get("incomplete") else ""))
    print("Findings: %d   Score: %d" % (len(rep["findings"]), rep["score"]))
    print("VERDICT : %s" % col(rep["verdict"], rep["verdict"]))
    print("-" * 72)
    if not rep["findings"]:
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
    if v == "CLEAN" and not rep.get("incomplete"):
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
    # Also strip MEDIUM prompt-injection files (e.g. INJ-006/008/009 hooks)
    if finding["category"] == "PROMPT_INJECTION" and finding["severity"] == "MEDIUM":
        return True
    return False


def safe_install(src, dest, qdir, force=False, ignore_rules=None):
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
        # Copy WITHOUT dereferencing symlinks so host secrets are never copied into staging
        shutil.copytree(src_abs, stage_dir, symlinks=True, dirs_exist_ok=True)
        # Remove any external or dangling symlinks from staging before scanning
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
                        moved.append(rel + " (symlink)")

        rep_before = scan_skill(stage_dir, ignore_rules=ignore_rules)
        flagged = sorted({f["file"] for f in rep_before["findings"] if _is_strip_candidate(f)})
        for rel in flagged:
            p = os.path.join(stage_dir, rel.replace("/", os.sep))
            if os.path.isfile(p) and not os.path.islink(p):
                qdest = os.path.join(qroot, rel.replace("/", os.sep))
                os.makedirs(os.path.dirname(qdest), exist_ok=True)
                shutil.move(p, qdest)
                moved.append(rel)

        # Re-scan sanitized staging directory before moving to live dest
        rep_after = scan_skill(stage_dir, ignore_rules=ignore_rules)
        if rep_after["verdict"] in ("HIGH", "CRITICAL") or rep_after["incomplete"]:
            os.makedirs(qroot, exist_ok=True)
            report_path = os.path.join(qroot, "SKILLGUARD_REPORT.json")
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump({"before": rep_before, "after": rep_after, "quarantined_files": moved}, fh, indent=2, ensure_ascii=False)
            return rep_after, moved, report_path, False

        # Ensure report lives in qdir (outside dest) so re-audits never hit saved trojan samples
        report_path = None
        if moved or rep_before["findings"]:
            os.makedirs(qroot, exist_ok=True)
            report_path = os.path.join(qroot, "SKILLGUARD_REPORT.json")
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump({"before": rep_before, "after": rep_after, "quarantined_files": moved}, fh, indent=2, ensure_ascii=False)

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
        lower_files = {f.lower() for f in filenames}
        is_skill = "skill.md" in lower_files or "skill.json" in lower_files
        if not is_skill and "manifest.json" in lower_files:
            # Skip Chrome/web extensions that carry manifest_version
            mp = os.path.join(dirpath, next(f for f in filenames if f.lower() == "manifest.json"))
            try:
                with open(mp, "r", encoding="utf-8", errors="replace") as fh:
                    is_skill = '"manifest_version"' not in fh.read(2048)
            except OSError:
                is_skill = True
        if is_skill:
            out.append(dirpath)
            dirnames[:] = []
        elif dirpath == root:
            for fn in filenames:
                loose_files.append(os.path.join(dirpath, fn))
    return sorted(out), sorted(loose_files)


def main():
    ap = argparse.ArgumentParser(description="SkillGuard v%s - anti-trojan skill scanner" % VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("scan")
    p1.add_argument("path")
    p1.add_argument("--json", action="store_true")
    p1.add_argument("--redact", action="store_true", help="Omit raw untrusted sample snippets from output")
    p1.add_argument("--quarantine", action="store_true")
    p1.add_argument("--qdir", default=None)
    p1.add_argument("--context", choices=("strict", "docs"), default="strict",
                    help="Downgrade non-command keyword mentions in reference .md/.rst/.txt docs when 'docs'")
    p1.add_argument("--ignore-rule", action="append", default=[], help="Ignore specific rule ID (repeatable)")
    p1.add_argument("--allow-ignore-file", action="store_true", help="Honor local .skillguardignore (trusted repos only)")

    p2 = sub.add_parser("audit")
    p2.add_argument("root")
    p2.add_argument("--json", action="store_true")
    p2.add_argument("--redact", action="store_true")
    p2.add_argument("--context", choices=("strict", "docs"), default="strict")
    p2.add_argument("--ignore-rule", action="append", default=[])
    p2.add_argument("--allow-ignore-file", action="store_true")

    p3 = sub.add_parser("safe-install")
    p3.add_argument("src")
    p3.add_argument("dest")
    p3.add_argument("--qdir", default=None)
    p3.add_argument("--force", action="store_true", help="Replace existing destination directory")
    p3.add_argument("--json", action="store_true")
    p3.add_argument("--redact", action="store_true")
    p3.add_argument("--ignore-rule", action="append", default=[])

    a = ap.parse_args()
    ignore_rules = {r.upper() for r in getattr(a, "ignore_rule", [])}

    try:
        if a.cmd == "scan":
            rep = scan_skill(a.path, ignore_rules=ignore_rules, allow_ignore_file=a.allow_ignore_file, context=a.context)
            out_rep = redact_report(rep) if a.redact else rep
            if a.json:
                print(json.dumps(out_rep, indent=2, ensure_ascii=False))
            else:
                print_report(rep, redact=a.redact)
            if a.quarantine:
                qdir = a.qdir or os.path.join(os.path.dirname(os.path.abspath(a.path)), "skillguard_quarantine")
                dest, report_path = quarantine_skill(a.path, qdir, out_rep)
                print("Quarantined -> %s (report: %s)" % (dest, report_path))
            return exit_code_for_report(rep)

        if a.cmd == "audit":
            if not os.path.isdir(a.root):
                raise FileNotFoundError("Audit root directory does not exist: %s" % a.root)
            skills, loose = find_skills(os.path.abspath(a.root))
            reps = [scan_skill(s, ignore_rules=ignore_rules, allow_ignore_file=a.allow_ignore_file, context=a.context) for s in skills]
            for lf in loose:
                reps.append(scan_skill(lf, ignore_rules=ignore_rules, context=a.context))
            out_reps = [redact_report(r) for r in reps] if a.redact else reps
            if a.json:
                print(json.dumps(out_reps, indent=2, ensure_ascii=False))
            else:
                reps.sort(key=lambda r: (SEV_ORDER.get(r["verdict"], 4), -r["score"]))
                print("=" * 72)
                print("SKILLGUARD AUDIT - %d item(s) under %s" % (len(reps), defang(a.root, 200)))
                print("=" * 72)
                print("%-38s %-9s %6s  %s" % ("SKILL", "VERDICT", "SCORE", "FINDINGS"))
                for r in reps:
                    print("%-38s %-9s %6d  %d" % (defang(r["name"], 38), r["verdict"], r["score"], len(r["findings"])))
                bad = [r for r in reps if r["verdict"] in ("HIGH", "CRITICAL") or r.get("incomplete")]
                if bad:
                    print("-" * 72)
                    for r in bad:
                        print_report(r, verbose=False, redact=a.redact)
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
                a.src, a.dest, qdir, force=a.force, ignore_rules=ignore_rules
            )
            out_rep = redact_report(rep) if a.redact else rep
            out_rep["installed"] = installed
            out_rep["report_path"] = report_path
            out_rep["quarantined_files"] = moved
            if a.json:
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
