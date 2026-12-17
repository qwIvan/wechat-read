# wechat-read

[English](README.md) | [简体中文](README.zh-CN.md)

一个用于本地 **Linux 微信 4.x** 的**只读命令行工具与 Agent Skill**，支持在不关闭、不修改运行中微信客户端的前提下，查询未读消息、置顶会话、联系人与标签、群聊上下文，解密本地 V2 加密截图（`.dat`），定位已下载文件附件，并将聊天记录导出为 JSONL。

## 核心特性

- **严格只读**：绝不修改微信原始数据目录，也不关闭或注入正在运行的微信进程。
- **增量 WAL 解密缓存**：对主数据库明文做 `.base` 缓存，微信运行期间仅 `-wal` 变化时只增量覆写 WAL 页，大幅降低重复全量解密开销。
- **完整的查询与导出子命令**：
  - `inbox`：按标签、群名关键词与新加好友一键巡检待回复（未读或已读未回）会话及上下文。
  - `unread` / `recent` / `pinned`：查看未读、最近活跃及置顶会话。
  - `context`：一条命令查一个或多个会话（或 `--latest`）的标签、近期消息与本地截图。
  - `messages` / `search`：查看单会话消息，或跨标签/群聊/联系人按关键词全文检索并附带上下文。
  - `labels` / `contacts`：列出标签、按好友关系筛选（`--friends-only`、`--one-way`、`--unlabeled`、`--groups`），支持微信原生拼音排序（`--wechat-sort`）。
  - `images` / `files`：解密 V2 加密 `.dat` 图片（遇到 `wxgf`/HEVC 自动回退缩略图），并定位 `msg/file/YYYY-MM/` 下已落地的 DOCX/PDF/压缩包等文件附件。
  - `export`：按条件将聊天记录导出为结构化 JSONL（原子写入，文件权限 `600`）。
  - `cleanup`：一键清理临时明文缓存，不影响密钥文件与持久化导出目录。
- **CLI + Agent Skill 双形态**：既可作为独立 Python CLI（`wechat-read`）安装使用，也可直接作为 Agent Skill（`SKILL.md` + `scripts/wechat_read.py`）接入 Claude Code / Codex / Antigravity 等 AI 助手。

## 运行环境要求

- Linux + **微信 4.x**（当前基于简体中文版 Linux 微信 4.x 测试；`inbox --include-new` 依赖简体中文系统打招呼文案）
- Python **3.10+**
- 依赖库：`pycryptodome`、`zstandard`
- 本地预先提取好的密钥文件（`all_keys.json`，如需解密图片还需 `image_key.json`）

## 安装方式

### 方式一：安装为全局 CLI（`pipx` / `uv` / `pip`）

```bash
git clone https://github.com/qwIvan/wechat-read.git
cd wechat-read

# 使用 pipx
pipx install .

# 或使用 uv
uv tool install .

# 或在虚拟环境中可编辑安装
pip install -e ".[dev]"
```

验证安装：

```bash
wechat-read --version
wechat-read --help
```

### 方式二：作为 Agent Skill 使用（零打包直跑）

安装依赖：

```bash
pip install pycryptodome zstandard
```

将本仓库软链或复制到你的 Agent Skills 目录（例如 `~/.agents/skills/wechat-read` 或 `~/.claude/skills/wechat-read`）：

```bash
ln -s /path/to/wechat-read ~/.agents/skills/wechat-read
```

直接运行脚本：

```bash
python3 ~/.agents/skills/wechat-read/scripts/wechat_read.py --help
```

## 密钥准备

本仓库**刻意不包含**进程内存扫描或密钥提取代码，仅专注只读查询与导出；密钥文件直接兼容 [wxextract](https://github.com/boujuan/extract-wechat-messages-linux)（及同类 Linux 微信 4.x 密钥提取工具）的输出。

默认直接读取 `wxextract` 的官方工作目录 `~/.local/share/wxextract/`（支持通过 `WECHAT_READ_STATE_DIR`、`WXE_WORKSPACE` 或 `$XDG_DATA_HOME` 自定义），因此用 `wxextract` 提取完 `all_keys.json` 后**零配置即可开箱即用**。请确保权限收紧（目录 `chmod 700`，密钥文件 `chmod 600`）：

1. **`all_keys.json`**（查询数据库必需）— 可由 [wxextract](https://github.com/boujuan/extract-wechat-messages-linux) 提取生成，格式见 [examples/all_keys.example.json](examples/all_keys.example.json)：
   - `_db_dir`：本机微信 4.x `db_storage` 目录的绝对路径。
   - `<rel_path>.enc_key`：各 SQLCipher 4 数据库对应的 64 位十六进制密钥（如 `contact/contact.db`、`session/session.db`、`message/message_0.db`）。
2. **`image_key.json`**（仅解密 `.dat` 图片时需要），格式见 [examples/image_key.example.json](examples/image_key.example.json)：
   - `aes_key_hex`：V2 图片头部加密使用的 32 位十六进制 AES-128-ECB 密钥。
   - `xor_key`：V2 图片尾部加密使用的单字节 XOR 整数（0–255）。

> **说明**：微信落地到 `msg/file/YYYY-MM/` 的文件附件以及本地视频/音频本身为明文存储，无需额外密钥。

## 环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `WECHAT_READ_STATE_DIR` | `$WXE_WORKSPACE` 或 `$XDG_DATA_HOME/wxextract` | 密钥与临时缓存根目录 |
| `WXE_WORKSPACE` | `$XDG_DATA_HOME/wxextract` | 兼容 `wxextract` 的工作目录环境变量 |
| `WECHAT_READ_KEYS` | `<state_dir>/all_keys.json` | 覆盖 `all_keys.json` 路径 |
| `WECHAT_READ_IMAGE_KEY` | `<state_dir>/image_key.json` | 覆盖 `image_key.json` 路径 |
| `WECHAT_READ_CACHE_DIR` | `<state_dir>/read_cache` | 覆盖临时明文缓存目录 |
| `WECHAT_READ_EXPORT_DIR` | `~/wechat-exports` | 默认 JSONL 导出目录 |

## 常用示例

```bash
# 查看近 7 天未读私聊
wechat-read unread --days 7

# 查看最近 15 个活跃会话（含群聊）
wechat-read recent --limit 15 --include-groups

# 按标签、群聊和新加好友一键巡检待回复会话
wechat-read inbox --label "VIP" --groups-query "产品交流群" --include-new --days 1

# 查看单个会话消息及本地附件路径
wechat-read messages "Alice" --limit 20
wechat-read messages "Alice" --limit 20 --json

# 按关键词跨会话搜索消息及上下文
wechat-read search "发票" --label "VIP" --days 60 --context 2

# 解密指定会话最近 3 张图片
wechat-read images "Alice" --limit 3

# 定位本地已下载的文件附件
wechat-read files "Alice" --json

# 导出聊天记录为 JSONL
wechat-read export --label "VIP" --out ~/wechat-exports/vip.jsonl

# 清理临时明文缓存
wechat-read cleanup
```

## 开发与测试

```bash
pytest
```

单元测试覆盖纯函数逻辑（时间解析、Protobuf 标签解析、消息格式化、V2 图片解密、SQLCipher 首页 HMAC 校验、微信拼音排序、会话筛选与默认状态目录回退），无需真实微信环境即可运行。

## 安全与免责声明

- **严禁提交敏感数据**：切勿将 `all_keys.json`、`image_key.json`、明文缓存或导出的聊天记录提交到任何 Git 仓库。
- 临时明文缓存目录默认权限 `700`、文件 `600`，使用完毕可随时运行 `wechat-read cleanup` 清除。
- **免责声明**：本工具仅用于对本人合法拥有的本机微信数据进行只读查询与个人备份，严禁用于未经授权访问他人隐私数据。

## 开源协议

[MIT](LICENSE)
