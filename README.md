# wechat-read

[English](README.md) | [简体中文](README.zh-CN.md)

A **read-only CLI tool and Agent Skill** for querying and exporting local **Linux WeChat 4.x** messages, unread conversations, pinned chats, contacts, labels, groups, V2 encrypted images (`.dat`), and locally cached file attachments—without closing or modifying the running WeChat client.

## Features

- **Strictly Read-Only**: Never modifies WeChat's original data directory or running process.
- **Fast Incremental WAL Decryption**: Caches decrypted `.base` database files and incrementally applies `-wal` pages when only WAL updates occur.
- **Rich Query Subcommands**:
  - `inbox`: One-shot triage for pending (unread or read-unreplied) chats filtered by labels, group keywords, and newly added friends.
  - `unread` / `recent` / `pinned`: Inspect unread, recently active, or pinned conversations.
  - `context`: Fetch labels, recent messages, and decrypted images for one or more targets (or `--latest`).
  - `messages` / `search`: Read conversation history or full-text search across selected labels/groups/contacts with surrounding context.
  - `labels` / `contacts`: List contact labels, filter by relation (`--friends-only`, `--one-way`, `--unlabeled`, `--groups`), and sort in native WeChat Pinyin order (`--wechat-sort`).
  - `images` / `files`: Decrypt V2 `.dat` images (with automatic thumbnail fallback for `wxgf`/HEVC) and locate locally downloaded `msg/file/YYYY-MM/` attachments (DOCX, PDF, archives, etc.).
  - `export`: Export selected conversations to structured JSONL (mode `600`, atomic write).
  - `cleanup`: Remove temporary plaintext decryption caches without touching keys or exports.
- **Dual Mode**: Works both as a standalone Python CLI (`wechat-read`) and as an **Agent Skill** (`SKILL.md` + `scripts/wechat_read.py`).

## Requirements

- Linux with **WeChat 4.x** (tested on Simplified Chinese WeChat 4.x; `inbox --include-new` relies on Simplified Chinese system greetings)
- Python **3.10+**
- Dependencies: `pycryptodome`, `zstandard`
- Locally extracted decryption key files (`all_keys.json`, and optionally `image_key.json` for image decryption)

## Installation

### Option 1: Install as a CLI (`pipx` / `uv` / `pip`)

```bash
git clone https://github.com/qwIvan/wechat-read.git
cd wechat-read

# Using pipx
pipx install .

# Or using uv
uv tool install .

# Or editable install in a virtualenv
pip install -e ".[dev]"
```

Verify installation:

```bash
wechat-read --version
wechat-read --help
```

### Option 2: Use as an Agent Skill (No packaging required)

Install Python dependencies:

```bash
pip install pycryptodome zstandard
```

Link or copy this repository into your agent's skills directory (for example `~/.agents/skills/wechat-read` or `~/.claude/skills/wechat-read`):

```bash
ln -s /path/to/wechat-read ~/.agents/skills/wechat-read
```

Then run directly via:

```bash
python3 ~/.agents/skills/wechat-read/scripts/wechat_read.py --help
```

## Key Preparation

`wechat-read` intentionally **does not include memory-scanning or key-extraction code**. It consumes pre-extracted JSON key files compatible with `wxextract` and similar Linux WeChat 4.x key extraction tools.

Place your keys under `~/.local/share/wechat-read/` (or set `WECHAT_READ_STATE_DIR`; legacy `~/.local/share/wxextract/` is also auto-detected if present) with restrictive permissions (`chmod 700` on the directory, `chmod 600` on key files):

1. **`all_keys.json`** (required for all database queries) — see [examples/all_keys.example.json](examples/all_keys.example.json):
   - `_db_dir`: Absolute path to your WeChat 4.x `db_storage` directory.
   - `<rel_path>.enc_key`: 64-char hex SQLCipher 4 raw key for each database (e.g. `contact/contact.db`, `session/session.db`, `message/message_0.db`).
2. **`image_key.json`** (only required when decrypting `.dat` images) — see [examples/image_key.example.json](examples/image_key.example.json):
   - `aes_key_hex`: 32-char hex AES-128-ECB key for V2 image headers.
   - `xor_key`: Integer XOR byte (0–255) for V2 image trailers.

> **Note**: Downloaded file attachments (`msg/file/YYYY-MM/`) and local video/audio files are stored unencrypted by WeChat and do not require any key.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `WECHAT_READ_STATE_DIR` | `$XDG_DATA_HOME/wechat-read` (fallback: `wxextract`) | Base directory for keys and `read_cache/` |
| `WECHAT_READ_KEYS` | `<state_dir>/all_keys.json` | Override path to `all_keys.json` |
| `WECHAT_READ_IMAGE_KEY` | `<state_dir>/image_key.json` | Override path to `image_key.json` |
| `WECHAT_READ_CACHE_DIR` | `<state_dir>/read_cache` | Override temporary plaintext cache directory |
| `WECHAT_READ_EXPORT_DIR` | `~/wechat-exports` | Default directory for JSONL exports |

## Quick Examples

```bash
# Check unread direct chats from the last 7 days
wechat-read unread --days 7

# List recent active chats (including groups)
wechat-read recent --limit 15 --include-groups

# Triage pending chats across labels, groups, and newly added friends
wechat-read inbox --label "VIP" --groups-query "Product Group" --include-new --days 1

# View recent messages + local attachments for a contact or group
wechat-read messages "Alice" --limit 20
wechat-read messages "Alice" --limit 20 --json

# Search messages with context
wechat-read search "invoice" --label "VIP" --days 60 --context 2

# Decrypt the 3 most recent images from a chat
wechat-read images "Alice" --limit 3

# Locate downloaded files from a chat
wechat-read files "Alice" --json

# Export chats to JSONL
wechat-read export --label "VIP" --out ~/wechat-exports/vip.jsonl

# Clean temporary decrypted plaintext cache
wechat-read cleanup
```

## Development & Testing

```bash
pytest
```

Unit tests cover pure helper logic (time parsing, protobuf label parsing, message formatting, V2 image decryption, SQLCipher page verification, contact sorting, and conversation filtering) without requiring a real WeChat installation.

## Security & Disclaimer

- **Never commit** `all_keys.json`, `image_key.json`, decrypted caches, or exported chat logs to version control.
- Decrypted caches are created with mode `700` (directories) and `600` (files); run `wechat-read cleanup` whenever you want to purge temporary plaintext files.
- **Disclaimer**: This project is intended strictly for personal, lawful, read-only access and backup of your own local WeChat data. Do not use it to access data belonging to others without explicit authorization.

## License

[MIT](LICENSE)
