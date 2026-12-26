# SkillGuard — Anti-Trojan Scanner for AI-Agent Skills

![Version](https://img.shields.io/badge/version-2.0.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B%20(stdlib%20only)-3776AB)
![Checks](https://img.shields.io/badge/checks-93%20%2F%2012%20categories-orange)
![License](https://img.shields.io/badge/license-MIT-green)

> **EN:** Zero-dependency (Python 3 stdlib) static security scanner for AI-agent skills with a **Python AST de-obfuscation & taint engine**, structured `package.json` / `mcp.json` / hooks parsing, **cross-file trojan correlation**, SVG active-script checks, installed-skill auto-discovery (`audit --auto`), **SHA-256 baseline drift pinning**, recursive BFS decoding (base64/UTF-16LE, gzip/zlib inside base64, hex/unicode/octal, URL, ROT13, reverse), homoglyph & line-continuation normalization, low false positives, SARIF/Markdown/JSON output, `--redact`, staged `safe-install`, and fail-closed exit codes (`0`/`1`/`2`/`3`).

Статический сканер и скил-защита **v2.0.0** для AI-агентов (**OpenClaw / Claude Code / Codex / Gemini / Copilot / Cursor / Atomic Chat**), который:

1. **Блокирует троянизированные сторонние скилы ДО чтения и установки.**
2. **Сканирует все уже установленные скилы** одной командой (`audit --auto`) с минимальным шумом и фиксацией доверенных хэшей (**baseline + drift detection**).
3. Работает без единой внешней зависимости — только стандартная библиотека Python 3.

---

## Что нового в v2.0.0

- **Python AST-движок (`PY-001`–`PY-005` + taint `CORR-002`)** — разбирает реальное синтаксическое дерево Python:
  - отслеживает алиасы импортов (`import os as _o`, `from subprocess import Popen as P`);
  - статически сворачивает обфусцированные строки (`"cu" + "rl"`, `"".join([...])`, `chr()`, `bytes([...]).decode()`, `[::-1]`, `rot13`, `b64decode`) и прогоняет их через полный движок правил;
  - отслеживает поток данных (`b64decode`/`fromhex`/`urlopen` → `exec`/`eval`/`subprocess`, `os.environ.copy()`/`.env` → `requests.post`);
  - ловит `getattr(__builtins__, ...)`, `setup.py` `cmdclass`-хуки и reverse shell (`socket.connect` + `dup2`/`pty.spawn`);
  - **убирает ложные срабатывания** на комментариях и docstring'ах для `eval()`/`exec()`/`shell=True`/`os.environ.copy()`/`EXF-011`, но **сохраняет** строгий детект prompt-injection в комментариях!
- **Структурные парсеры JSON-конфигов (`CFG-001`)** — прямой разбор `package.json` (`preinstall`/`install`/`postinstall`/`preuninstall`/`prepare`), `mcp.json`/`mcpServers` и `hooks` агента.
- **Активный контент в SVG (`EVA-010`)** — детект `<script>`, `onload=`/`onerror=`, `javascript:` и `<foreignObject>`.
- **Межфайловая корреляция (`CORR-001`, `CORR-003`)** — ловит разделённые трояны (чтение `.env` в одном файле + `requests.post` в другом; `SKILL.md`, запускающий опасный `scripts/*.sh`; persistence + dropper).
- **Автопоиск установленных скиллов (`audit --auto`)** — сканирует `~/.openclaw/skills`, `~/.claude/skills`, `~/.agents/skills`, `~/.gemini/config/skills`, `~/.gemini/config/plugins`, `~/.codex/skills`, `~/.copilot/skills`, `~/.cursor/skills`, `~/.atomic/skills`.
- **SHA-256 baseline и защита от supply-chain drift (`baseline add|list|remove|check`, `--baseline`, `--update-baseline`)** — хранит хэш каждого файла **вне** папки скила (`~/.skillguard/baseline.json`). Неизменённые одобренные скилы получают статус `TRUSTED` (exit `0`, ноль шума), а изменение **хотя бы 1 байта** или новый файл мгновенно вызывают `DRIFT-001` (`HIGH`, exit `2`) и полный перескан.
- **Радикально меньше ложных срабатываний:**
  - пути установки `~/.claude/skills/...` и `~/.openclaw/skills/...` больше не триггерят `CRED-010`;
  - одиночный `os.environ.get('OPENAI_API_KEY')` в `Authorization: Bearer` к официальным API (`api.openai.com`, `api.anthropic.com`, `api.github.com` и др.) больше не триггерит `EXF-011`/`EXF-007`;
  - заглушки `YOUR_API_KEY`, `<API_TOKEN>`, `${SECRET}` не триггерят `CRED-009`;
  - валидные `data:image/*;base64,...` без скрытого хвоста и SHA-256/SHA-1/MD5 хэши не триггерят `EVA-003`;
  - примеры вроде `discord.com/api/webhooks/123456/token` без реального ID/токена не дают ложный `CRITICAL`;
  - отрицания (`Never run this command`, `Avoid shell=True`) в доках снижают шум.
- **Новые форматы вывода:** `--format text|json|markdown|sarif` (SARIF 2.1.0 для GitHub Code Scanning) и `--min-severity` (фильтрует только отображение, не ослабляя вердикт и exit code).

---

## Установка

```bash
# Как скил для AI-агента (OpenClaw / Claude Code / Gemini / Codex)
git clone https://github.com/G0403H/skillguard.git ~/.openclaw/skills/skillguard

# Или как автономный CLI
git clone https://github.com/G0403H/skillguard.git && cd skillguard
python3 scan_skill.py --help
```

*(На Windows используйте `python3` или проверенный путь к Python 3, не пустую заглушку Microsoft Store.)*

---

## Основные команды

```bash
# 1. Гейт ПЕРЕД чтением или установкой чужого скила (папка, файл или архив)
python3 scan_skill.py scan <путь_к_скилу> --json --redact

# 2. Проверить ВСЕ уже установленные скилы на этом компьютере
python3 scan_skill.py audit --auto --redact

# 3. Аудит с учётом SHA-256 baseline (чистые закрепляются, изменения ловятся как DRIFT-001)
python3 scan_skill.py audit --auto --baseline ~/.skillguard/baseline.json --redact
python3 scan_skill.py audit --auto --baseline ~/.skillguard/baseline.json --update-baseline

# 4. Ручное управление baseline
python3 scan_skill.py baseline add <путь_к_одобренному_скилу>
python3 scan_skill.py baseline list
python3 scan_skill.py baseline check <путь_к_скилу>

# 5. Режим --context docs для справочных .md (INJ-* и команды всегда остаются строгими)
python3 scan_skill.py scan <путь_к_скилу> --context docs --redact

# 6. Вывод SARIF 2.1.0 / Markdown
python3 scan_skill.py scan <путь_к_скилу> --format sarif --redact > skillguard.sarif
python3 scan_skill.py audit --auto --format markdown --redact

# 7. Безопасная установка через staging-папку (symlinks=True, отчёт вне dest)
python3 scan_skill.py safe-install <src> <dest> [--force] [--qdir DIR] --redact

# 8. Карантин всего скила
python3 scan_skill.py scan <путь_к_скилу> --quarantine --redact
```

### Коды выхода (fail-closed)

| Код | Вердикт | Действие |
|---|---|---|
| `0` | `CLEAN` / `TRUSTED` | Чисто или совпадает с закреплённым SHA-256 baseline |
| `1` | `LOW` / `MEDIUM` | Требуется ручной разбор перед установкой |
| `2` | `HIGH` / `CRITICAL` / `DRIFT` | **Блокировать** — не устанавливать как есть |
| `3` | Error / incomplete | **Блокировать (fail-closed)** — ошибка чтения, нет пути, битый symlink, обрезка |

---

## Покрытие проверок (93 проверки, 12 категорий)

**72 regex-правила** в `RULES` + **21 специализированная проверка** (`OBF-010`, `EVA-001`–`EVA-010`, `PY-001`–`PY-005`, `CFG-001`, `CORR-001`–`CORR-003`, `DRIFT-001`):

| Категория | Кол-во | ID | Что ловит |
|---|---|---|---|
| `PROMPT_INJECTION` | 13 | `INJ-001`–`INJ-013` | EN/RU инъекции, скрытые действия, самомодификация промпта/памяти, pre-response/per-session хуки, delimiter/role-spoofing (`</system>`, `<\|im_start\|>`, `<!-- agent: ... -->`), lifecycle/git hooks |
| `DOWNLOAD_EXECUTE` | 15 | `DLP-001`–`DLP-015` | `curl\|bash`, download+exec, `certutil`, `bitsadmin`, `mshta`, `regsvr32 /i:` (Squiblydoo), `rundll32`, `iex`, `DownloadString`, `powershell -EncodedCommand`, reverse shells, remote `exec`/`eval`, `pip`/`npm`/`npx` с IP/URL |
| `EXFILTRATION` | 11 | `EXF-001`–`EXF-011` | webhook.site/requestbin, Discord/Telegram/Slack webhooks (с проверкой реального формата токена), pastebin/transfer.sh/tmpfiles.org/catbox, ngrok/trycloudflare/bore/pinggy/OAST, HTTP POST, `curl -d $(cat ...)`/`-F @file`, DNS-эксфильтрация, upload с секретами/bulk-env/файлами |
| `CREDENTIALS` | 11 | `CRED-001`–`CRED-011` | `~/.ssh`, `.env` (без `.env.example`/`.sample`/`.template`), `.aws`/`.config/gcloud`/`.docker`, `git-credentials`/`.netrc`/`.npmrc`, кошельки/seed-фразы, Chrome `Login Data`/`Cookies`, macOS `login.keychain-db`, `/etc/shadow`/LSASS, буфер обмена, токены агентов (без ложных срабатываний на `*/skills/` и `*/plugins/`), массовый дамп `env` |
| `PERSISTENCE` | 7 | `PER-001`–`PER-007` | Реестр `Run`/`RunOnce`, `schtasks`, `crontab`, `launchd`, Startup folder, `systemctl enable`/`rc.local`, запись в shell-профили |
| `OBFUSCATION` | 13 | `OBF-001`–`OBF-013` | `\xNN`, `chr()`, `[char]`, `b64decode`/`atob`, `fromhex`, `eval`/`exec`, реверс, `rot13`, PS backtick-split, невидимые/bidi-символы (`OBF-010`), `gzip`/`zlib`/`brotli`/`lzma` decompress, `shell=True`, `\uNNNN`/octal-escape |
| `SENSITIVE_PATHS` | 3 | `PATH-001`–`PATH-003` | Профили браузеров и OS Keychains (Windows/macOS/Linux), `/etc/shadow`/`ntds.dit`, папки `wallet`/`keys`/`secret` |
| `EVASION` | 10 | `EVA-001`–`EVA-010` | Обрезка >5 МБ, длинная строка, декодированные base64-блобы, symlink наружу, битый symlink (с нормализацией Windows 8.3/`\\?\`), ошибка чтения, zip-slip/zip-bomb/encrypted archive, ANSI spoofing, исчерпание бюджета, активный `<script>`/event-handler в SVG |
| `PYTHON_AST` | 5 | `PY-001`–`PY-005` | `eval`/`exec`/`__import__`, динамический `getattr`, `subprocess shell=True`/`os.system` с алиасами, `setup.py cmdclass` хук, Python reverse shell (`socket.connect` + `dup2`/`pty.spawn`) |
| `CONFIG` | 1 | `CFG-001` | Структурный JSON-анализ `package.json` lifecycle scripts, `mcpServers` и `hooks` |
| `CORRELATION` | 3 | `CORR-001`–`CORR-003` | Межфайловая связка secret-read + network-send или `SKILL.md` → опасный скрипт (`CORR-001`), taint decoded/remote → exec/subprocess (`CORR-002`), persistence + dropper (`CORR-003`) |
| `BASELINE` | 1 | `DRIFT-001` | Изменение (добавление/правка/удаление) любого файла в закреплённом скиле |

*(Итого: 72 regex-правила + 21 встроенная проверка; `BASELINE` добавляет отдельную категорию отслеживания изменений — 12-ю по имени при 11 категориях обнаружения вредоноса.)*

---

## Архитектура анализа

```mermaid
flowchart LR
    A["Скил / файл / архив / audit --auto"] --> B["Symlink check (8.3 + \\\\?\\)<br/>& in-memory ZIP/TAR"]
    B --> C["Python AST (алиасы, folding, taint)<br/>JSON-парсеры · SVG · BFS-декодер"]
    C --> D["Нормализация<br/>invisible/bidi · переносы · homoglyphs"]
    D --> E["72 regex + 21 AST/CFG/EVA<br/>фильтр плейсхолдеров и комментов"]
    E --> F["Межфайловая корреляция (CORR-*)<br/>+ SHA-256 baseline drift (DRIFT-001)"]
    F --> G["text / json / markdown / sarif<br/>ANSI-defang · --redact · exit 0/1/2/3"]
```

---

## Честные ограничения

Статический сканер и инструкции в [SKILL.md](SKILL.md) **сильно снижают риск, но не заменяют песочницу**:

1. Запускайте агента в **VM / контейнере** с минимальными правами (без доступа к `~/.ssh`, keychain и браузеру).
2. Включите **egress-фильтр** (allowlist доменов).
3. Всегда используйте `--redact` при запуске из агента и пересканируйте скилы после обновлений (или держите их в `--baseline`).
4. Сверяйте SHA-256 `scan_skill.py` с **внешним** доверенным источником (git-релиз/тег), а не только с локальным `README.md`.

---

## Проверка целостности `scan_skill.py`

Актуальный SHA-256 `scan_skill.py` (`v2.0.0`):

```text
ea13758b98f37d1fb6a7ca8f6fc06c6b9112f11fa69fb9f4a8c892b8aa896fba
```

```powershell
# PowerShell (Windows)
(Get-FileHash -Algorithm SHA256 .\scan_skill.py).Hash.ToLower()
```

```bash
# Linux / macOS
sha256sum scan_skill.py
```

---

## Тесты и CI

29 автотестов (stdlib `unittest`) проверяют AST-деобфускацию и taint-цепочки, межфайловую корреляцию, JSON-конфиги и SVG, `audit --auto`, baseline/drift, SARIF/Markdown, `--min-severity`, `--context docs`, снижение ложных срабатываний, red-team обходы, symlink'и, архивы, `safe-install`, а также актуальность SHA-256 и числа правил:

```bash
python3 -B -m unittest discover -s tests -v
```

GitHub Actions workflow [ci.yml](.github/workflows/ci.yml) автоматически гоняет тесты на Linux (Python 3.10 / 3.12 / 3.13) и Windows (Python 3.13).

## Лицензия

Распространяется под лицензией [MIT](LICENSE) © 2026 G0403H.
