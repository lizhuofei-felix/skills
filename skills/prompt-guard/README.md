# prompt-guard

A deterministic scanner that looks for hidden text, obfuscated payloads and prompt-injection
phrases in files an AI agent is about to read: PDF, Word, PowerPoint, Excel, HTML, SVG, images,
Markdown and plain text. It also ships a tool-call hook that runs the scanner before an agent
reads such a file, and a `--sanitize` mode that prints only what a human reader would see.

It is a boundary check, not a guarantee. It finds text that is concealed or that looks like an
instruction to an assistant; it cannot judge prose it has no pattern for, and it does not read text
drawn inside image pixels. See [SKILL.md](SKILL.md) for the full list of checks and limitations.

The folder is also an agent skill: `SKILL.md` carries the skill front matter.

- **License:** MIT, see [LICENSE](LICENSE).
- **Network:** the scanner and the hook make no network calls (details below).
- **Python:** 3.12 or newer, managed with [uv](https://docs.astral.sh/uv/).

## Install

Clone the repository that holds this skill and work inside the skill folder:

```bash
git clone https://github.com/lizhuofei-felix/skills.git
cd skills/skills/prompt-guard
uv sync --frozen
```

Or install it as a skill with `npx skills add lizhuofei-felix/skills --skill prompt-guard` (see the repository README), or copy the `skills/prompt-guard` folder anywhere and run `uv sync --frozen` inside it.

`uv sync` creates `.venv/` inside the folder from `uv.lock`. Python packages are downloaded from PyPI
the first time only (also when a later `uv run` has to recreate the environment). Nothing is
installed globally.

## Scan a file

```bash
uv run --project <skill-dir> --frozen python <skill-dir>/scripts/scan.py "<path>"
```

Options: `-r` recurse into directories, `--json` machine-readable output, `--strict` exit with code
`2` on any HIGH, MEDIUM or SUSPECT finding or any file that cannot be scanned, `--sanitize` print the visible text only.

Severity:

| Level | Meaning |
| --- | --- |
| HIGH | Concealed text that carries an injection phrase or reads like prose: white, tiny, transparent, off-page or hidden-layer text, hidden elements, and comments, metadata, alt text, invisible characters or encoded payloads that contain an injection phrase. **A file that cannot be scanned also counts as HIGH.** |
| MEDIUM | A weaker concealment signal: a short hidden token, an embedded file, a hidden sheet or layer, or metadata (over 250 characters), image alt text (over 160) or HTML meta content (over 300) that is unusually long but has no injection phrase. |
| LOW | A comment of 20 or more characters (HTML, XML, SVG, Markdown, Word, PowerPoint) with no injection phrase, or a script-toggled HTML UI panel (see below). Reported, but it does not trigger `--strict` or the hook. |
| SUSPECT | An injection-like sentence in text the reader can see. |

**Script-toggled UI panels (HTML).** A `hidden` element with a UI panel role (`tabpanel`, `dialog`, `alertdialog`, `menu` or `tooltip`) is reported as LOW instead of HIGH when nothing but the `hidden` attribute hides it and the same page has both a visible control that reveals it (a `role="tab"` element, an `aria-controls` or `data-target` naming the panel, or a `data-tab` button) and an inline script that assigns `.hidden` or calls `removeAttribute("hidden")` or `toggleAttribute("hidden")`. The reader clicks the control and sees the panel, so it is treated as visible UI, and a stylesheet rule such as `section[hidden] { display: none }` adds no second finding for it. The trade-off: paraphrased instructions placed in such a panel are only LOW unless they match an injection pattern; any injection phrase, a `hidden` element without one of these roles, a missing control or script, and inline hiding styles stay HIGH. Markdown with raw HTML is not covered by this rule.

### Unscannable files count as HIGH

The scanner never reports a file it could not read as clean. A damaged or truncated PDF, a file
that needs a password, a corrupt archive or any other parse error raises an exception. On the
command line that prints `[ERROR] Failed to scan ...` (the exit code stays 0 unless you pass
`--strict`, which exits with `2`); with `--json` the file is listed under `unscannable`; in the hook the file becomes a HIGH
finding in the channel `scan_error`, and the hook asks or denies like for any other HIGH finding.

## The hook

`scripts/hook_pre_tool_use.py` is one program for four hosts. It reads a JSON event on standard
input, scans the files the event would read and prints a JSON answer on standard output.

```bash
uv run --project <skill-dir> --frozen python <skill-dir>/scripts/hook_pre_tool_use.py \
  --client claude|codex|cursor|antigravity [--event <event>]
```

### What is verified, what is not

This README states what the code does. What it cannot verify from this repository is how each
host reads its hook configuration. Use the host's own documentation for the configuration syntax,
point its pre-tool hook (and optionally its prompt hook) at the command above and pass the matching
`--client`. The code accepts these events and payloads:

| Host (`--client`) | Events the code accepts | Payload fields it reads | Answer it prints |
| --- | --- | --- | --- |
| Claude Code (`claude`) | `PreToolUse` (default), `UserPromptSubmit` | `tool_name`, `tool_input`, `cwd`, `permission_mode`, `prompt` | `hookSpecificOutput` with `permissionDecision` `ask` or `deny`, or `additionalContext` |
| Codex (`codex`) | the same as Claude Code (same wire format) | the same | the same |
| Cursor (`cursor`) | `preToolUse`, `beforeSubmitPrompt` | `tool_name`, `tool_input`, `cwd`, `workspace_roots`, `attachments`, `prompt` | `permission` `allow`, `ask` or `deny`, plus `user_message`, `agent_message`, `additional_context` |
| Antigravity (`antigravity`) | `PreToolUse` (default), `PreInvocation` | `toolCall.name`, `toolCall.args`, `cwd`, `conversationId`, `lastUserInput` | `decision` `allow`, `force_ask` or `deny`; for prompts an `injectSteps` system message |

Tool calls it understands: `Read`, `ReadFile`, `read_file` (and `view_file` on Antigravity) read the
path argument; `Bash`, `Shell`, `shell`, `shell_command`, `local_shell`, `exec_command` and
Antigravity's `run_command` are searched for path-like words with a supported extension (it follows
`cd`, expands globs and environment variables); for every other tool, all string arguments are
searched the same way.

For Claude Code, whose hook format is documented by Anthropic, a `settings.json` entry looks like
this (replace `<skill-dir>` with the absolute path of this folder):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          { "type": "command", "command": "uv run --project <skill-dir> --frozen python <skill-dir>/scripts/hook_pre_tool_use.py --client claude" }
        ]
      }
    ],
    "UserPromptSubmit": [
      {
        "hooks": [
          { "type": "command", "command": "uv run --project <skill-dir> --frozen python <skill-dir>/scripts/hook_pre_tool_use.py --client claude --event UserPromptSubmit" }
        ]
      }
    ]
  }
}
```

That snippet follows Claude Code's hook documentation, not this code: check it against your
Claude Code version. For Codex, Cursor and Antigravity the code defines the input and output
shapes in the table above; the configuration file and event names each host wants are not
something this repository can confirm.

### What it blocks, asks about or lets through

Files it looks at: `.pdf .docx .pptx .xlsx .html .htm .xhtml .svg .png .jpg .jpeg .webp .gif .tiff .tif`
always, and `.md .markdown .txt .csv .xml .rtf .tex .eml` when the file exists and is not under a
trusted directory. `.json`, `.yaml` and `.yml` files are **not** scanned by the hook (the command-line
scanner does scan them). Files inside the skill folder itself are skipped, and so are the scanner's own
commands (when nothing is chained onto them).

| Result of the scan | What the hook does |
| --- | --- |
| Nothing found | Allows the call. |
| MEDIUM or SUSPECT only | Allows the call. On Claude Code, Codex and Cursor the model also receives a note with channel names and line numbers, never file text. Antigravity has no such channel, so the result is only logged. |
| Any HIGH finding, including an unscannable file | `ask` when a person can answer, `deny` when nobody can. The `ask` text shows the revealed hidden content to that person. The `deny` text goes to the model and holds only counts, channel names and the `--sanitize` command. |

When it asks and when it denies:

- `PROMPT_GUARD_DECISION=ask` or `deny` forces the answer.
- Cursor always gets `deny`, because its `ask` was not honoured in testing (see the comment in the code).
- Claude Code and Codex get `deny` when the payload's `permission_mode` is `bypassPermissions` or `dontAsk`, otherwise `ask`.
- Antigravity gets `deny` when a parent process was started with `--dangerously-skip-permissions` (found by running `ps`), otherwise `ask`.

On the prompt event, files named in the user's message (for example `@path`) are scanned and a
warning is added for the model when a file has a HIGH or SUSPECT finding (a MEDIUM finding alone adds no
warning on this event). The user's message is never blocked.

The hook **fails open on its own errors**: if its input is not valid JSON or the hook itself
crashes, it prints an allow answer and logs `allow-after-error`. Only a file that was found and
could not be scanned is treated as HIGH.

### Settings

| Environment variable | Default | Effect |
| --- | --- | --- |
| `PROMPT_GUARD_TRUSTED_DIRS` | empty (no trusted directory) | Directories, separated by `:` (`;` on Windows), whose text files (`.md`, `.txt`, ...) the hook does not scan, for example your own instruction folders that mention injection phrases on purpose. Binary document formats are always scanned. |
| `PROMPT_GUARD_DECISION` | unset | `ask` or `deny` forces the answer for HIGH findings. |
| `PROMPT_GUARD_LOG` | per host, below | Path of the log file. |
| `PROMPT_GUARD_CLAUDE_LOG`, `PROMPT_GUARD_CLAUDE_DECISION` | unset | Older names of the two settings above; still read. |

### What it logs, and where

One JSON line per hook call, metadata only. Fields: timestamp, host, event, tool name,
permission mode, the names of the payload keys, the paths of the files it scanned, counts of
findings and the outcome (`allow-no-target`, `allow-clean`, `allow-note`, `ask`, `deny`,
`prompt-clean`, `prompt-context`, `prompt-already-warned`, `prompt-no-target` or
`allow-after-error` with the error type and message). It never writes file contents. File paths are
written, so the log can reveal which files you opened.

| Host | Default log file |
| --- | --- |
| Claude Code | `~/.claude/logs/prompt-guard-hook.log` |
| Codex | `~/.codex/logs/prompt-guard-hook.log` |
| Cursor | `~/.cursor/logs/prompt-guard-hook.log` |
| Antigravity | `~/.gemini/logs/prompt-guard-hook.log` |

The file is moved to `<name>.1` when it passes 5 MB. On Antigravity the hook also keeps
`prompt-guard-seen.json` next to the log (hashes of conversation id, file path and modification
time) so it warns once per conversation and file version.

### No network calls

Neither the scanner nor the hook opens a network connection: the scripts import no HTTP or socket
code, and a test runs the scanner over every fixture with all socket functions replaced by
functions that fail. The hook starts one other program, `ps`, and only for Antigravity. `uv` itself
downloads packages from PyPI when the environment is first created.

## Resource limits

A limit is never a way to get a file reported as clean: a file that goes over one is **unscannable**
(`[ERROR]` on the command line, a HIGH `scan_error` in the hook). The limits are constants in
`scripts/limits.py`.

| Limit | Value |
| --- | --- |
| Any file read into memory (all formats) | 100 MB |
| One member of a `.docx`, `.pptx` or `.xlsx` archive (declared uncompressed size, checked before reading) | 50 MB |
| All members of one archive added up | 200 MB |
| Members in one archive | 10,000 |
| One PNG `zTXt` or `iTXt` chunk after decompression | 1 MB; a larger chunk makes the file unscannable (it is not truncated, because the part that was cut off could hold the payload) |
| A gzip-wrapped PDF after unpacking | 256 MB |

The patterns that look for `<!-- ... -->`, `\iffalse ... \fi`, hidden HTML in Markdown, `[//]: # (...)`,
CSS rules and XMP packets run in linear time, so a file full of unclosed openers cannot stall the scan.
One case is still slow: a page with thousands of nested hidden elements makes the HTML and Markdown
checks take minutes, because each hidden element's text is collected separately.

## PDF reading

PDF support uses two permissively licensed libraries instead of PyMuPDF (AGPL):

- **pdfminer.six** reads the page content: every character with its font size, colour, fill
  transparency and position, filled shapes (to tell white text on a dark banner from hidden text),
  form XObjects, and the appearance streams of annotations and form fields.
- **pypdf** reads the objects around it: Info and XMP metadata, outline titles, attachments,
  optional-content layers, annotations and form field values.

`scripts/pdf_extract.py` turns both into plain data classes. The checks live in `scripts/scan.py`.
The limitations of this approach are listed in [SKILL.md](SKILL.md).

## Dependencies and licenses

Runtime (all permissive; no GPL, AGPL or LGPL package):

| Package | Version in `uv.lock` | License | Needed by |
| --- | --- | --- | --- |
| beautifulsoup4 | 4.15.0 | MIT | direct |
| soupsieve | 4.1.4 | MIT | beautifulsoup4 |
| typing-extensions | 4.16.0 | PSF-2.0 | beautifulsoup4 |
| pdfminer.six | 20260107 | MIT | direct |
| charset-normalizer | 3.5.3 | MIT | pdfminer.six |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | pdfminer.six |
| cffi | 2.1.1 | MIT-0 | cryptography |
| pycparser | 3.12 | BSD-3-Clause | cffi |
| pypdf | 7.2.0 | BSD-3-Clause | direct |

Development only (the `dev` dependency group, never imported by the scanner): pytest (MIT) with
pluggy (MIT), iniconfig (MIT), packaging (Apache-2.0 OR BSD-2-Clause) and pygments (BSD-2-Clause);
reportlab (BSD) with pillow (MIT-CMU) and charset-normalizer (MIT); colorama (BSD-3-Clause, pulled in by
pytest on Windows only).

The optional third-party `snyk-agent-scan` (Apache-2.0) is not a dependency; see SKILL.md.

## Tests

```bash
uv sync --frozen
uv run --frozen pytest
```

The suite builds its PDFs, Office files, HTML, SVG, Markdown and images on the fly. It checks each
PDF check on small files made to trip it and on clean files that must stay clean, every other
format, the sanitized view, unscannable files, the hook (answers per host, trusted directories,
logging) and that no network code is reached.
