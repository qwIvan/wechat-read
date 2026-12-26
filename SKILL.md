---
name: wechat-read
description: "Read-only query and export for local Linux WeChat 4.x messages, unread chats, contacts, labels, groups, V2 encrypted images, stickers/emoticons, and locally cached file attachments via scripts/wechat_read.py (or the wechat-read CLI). Use when checking unread WeChat messages, reading direct or group chat history, locating DOCX/PDF/other file attachments, decrypting chat screenshots, viewing sticker/emoticon images, listing contact labels, or exporting chat logs to JSONL."
---

# Linux WeChat 4.x Read-Only Query & Export (`wechat-read`)

通过独立只读脚本 `scripts/wechat_read.py`（安装后也可直接使用 `wechat-read` 命令），在不关闭、不修改本机 Linux 微信 4.x 客户端的前提下，查看未读会话、按标签/群聊检索联系人、拉取聊天上下文、解密本地 V2 加密截图、定位已落地的 DOCX/PDF/其他文件附件，以及持久化导出 JSONL 聊天记录。

> 示例命令默认使用 `python3 scripts/wechat_read.py`（相对于本 Skill 目录）；若已通过 `pipx` / `uv` / `pip` 安装，直接替换为 `wechat-read` 即可。

## 何时使用

- 查看本机微信未读私聊、置顶会话或最近活跃会话
- 查看指定联系人或群聊的近期/历史消息上下文
- 解密联系人发来的本地 V2 加密截图（`.dat`），供直接看图排查问题
- 定位联系人发来的 DOCX、PDF、Markdown、压缩包等本地文件附件
- 按微信标签、群聊名称或好友关系批量搜索或导出 JSONL 聊天记录

## 前置条件与文件位置

- 入口脚本：`scripts/wechat_read.py`（或已安装的 `wechat-read` CLI）
- 凭据与临时缓存目录：默认 `~/.local/share/wxextract/`（对齐 `wxextract` 官方默认工作目录，支持 `$XDG_DATA_HOME`、`WXE_WORKSPACE` 以及 `WECHAT_READ_STATE_DIR` / `WECHAT_READ_KEYS` / `WECHAT_READ_IMAGE_KEY` / `WECHAT_READ_CACHE_DIR` 覆盖）
  - `all_keys.json`（权限 `600`）：数据库路径 `_db_dir` 与各库 SQLCipher 4 密钥（格式见 `examples/all_keys.example.json`）
  - `image_key.json`（权限 `600`）：V2 图片 AES-128-ECB 密钥与 XOR 字节（仅解密图片时需要，格式见 `examples/image_key.example.json`）
  - `read_cache/`（权限 `700`）：临时明文 SQLite 与图片解密缓存，可随时通过 `cleanup` 清理
- 持久化导出默认目录：`~/wechat-exports/`（可用 `WECHAT_READ_EXPORT_DIR` 覆盖；目录 `700`、文件 `600`，**`cleanup` 不会删除此目录**）
- 权限说明：脚本需要读取用户主目录下的微信数据目录与密钥目录；若运行在受限沙箱环境，需授予对应路径读取权限或允许在沙箱外执行。
- 性能机制：底层对主库明文做 `.base` 缓存；微信运行期间 `-wal` 频繁更新但主 `.db` 未变时，仅增量覆写 WAL 页，避免重复全量解密。

## 常用命令

### 1. 一键查最近活跃会话或待回复来信

```bash
# 按标签、新加好友、群聊一键巡检待回复会话及上下文（默认只输出未读或已读未回）
python3 scripts/wechat_read.py inbox \
  --label "VIP" --label "FollowUp" \
  --groups-query "Product Group" --include-new --days 1

# 连续跟进时直接传上次查询时间点 --since（优先于 --minutes/--days，支持 HH:MM、YYYY-MM-DD 或 YYYY-MM-DD HH:MM[:SS]）
python3 scripts/wechat_read.py inbox \
  --label "VIP" --groups-query "Product Group" --include-new --since "21:00"

# 查看最近活跃私聊（含已读未回复与未读；加 --include-groups 含群聊）
python3 scripts/wechat_read.py recent --limit 15

# 查看微信置顶私聊（默认近 30 天；加 --messages 10 拉取上下文，加 --query 按关键词筛选）
python3 scripts/wechat_read.py pinned --days 30
python3 scripts/wechat_read.py pinned --days 30 --messages 15 --query "invoice"

# 一句命令直接查最近一条活跃私聊的标签、最近 20 条消息与对应本地截图（默认自动精确解密消息中的全部图片）
python3 scripts/wechat_read.py context --latest

# 一句命令同时查多个联系人/群聊的标签、最近消息与对应本地截图/表情包（--images / --stickers 均支持 -1 全部、0 关闭、正数 K 最近 K 个）
python3 scripts/wechat_read.py context "<目标1>" "<目标2>" --limit 20
```

### 2. 查看未读会话

```bash
# 默认近 7 天未读私聊（不含群聊与系统号）
python3 scripts/wechat_read.py unread --days 7

# 包含群聊或查看全部历史未读
python3 scripts/wechat_read.py unread --days 7 --include-groups
python3 scripts/wechat_read.py unread --all --json
```

### 3. 查看微信标签与检索联系人

```bash
# 列出所有非空标签及人数
python3 scripts/wechat_read.py labels

# 按精确标签名列出联系人（支持 --exclude-label 排除标签、--wechat-sort 按微信 A–Z → # 顺序排列）
python3 scripts/wechat_read.py contacts --label "VIP" --limit 50
python3 scripts/wechat_read.py contacts --label "Leads" --exclude-label "VIP" --wechat-sort --json

# 仅列出双向个人好友 / 单向添加（对方加了我但我未加回）/ 无任何标签的双向好友
python3 scripts/wechat_read.py contacts --friends-only --limit 50
python3 scripts/wechat_read.py contacts --one-way --limit 50
python3 scripts/wechat_read.py contacts --unlabeled --wechat-sort --limit 50

# 搜索群聊（获取同名群的精确备注或 username）
python3 scripts/wechat_read.py contacts --groups --query "Product Group"
```

### 4. 查看单个会话消息与关键词搜索

```bash
# 查看最近 30 条消息（默认同时带出本地图片、文件和音视频附件路径）
python3 scripts/wechat_read.py messages "Product Group" --limit 30

# 输出 JSON，消息外附 attachments.files、attachments.images 和 attachments.media
python3 scripts/wechat_read.py messages "Alice" --limit 20 --json

# 只看文字，不扫描本地附件（--no-attachments 与 --text-only 等价）
python3 scripts/wechat_read.py messages "Alice" --text-only

# 按起始日期查看全部消息（--limit 0 表示不限条数）
python3 scripts/wechat_read.py messages "1234567890@chatroom" --since 2026-09-01 --limit 0

# 按关键词在指定标签/群聊/无标签好友/单向联系人/会话中搜索消息及上下文（--only-me 仅搜自己的回复）
python3 scripts/wechat_read.py search "release notes" --label "VIP" --groups-query "Product Group" --only-me --days 60 --limit 10
python3 scripts/wechat_read.py search "meeting" --unlabeled --one-way --days 180 --limit 20
```

### 5. 解密联系人本地截图与查看表情包贴图

```bash
# 解密最近 3 张图（若原图为 wxgf/HEVC，自动回退同目录 _t.dat 缩略图 JPEG）
python3 scripts/wechat_read.py images "<备注/昵称/username>" --limit 3

# 查看并下载/缓存最近 5 个表情包贴图（结合 emoticon.db 释义与 CDN/加密链接，缓存至 read_cache/stickers/）
python3 scripts/wechat_read.py stickers "<备注/昵称/username>" --limit 5

# 仅查本地缓存与 emoticon.db 释义，不联网下载
python3 scripts/wechat_read.py stickers "<备注/昵称/username>" --limit 5 --no-download
```

解密/下载后会输出本地图片路径（分别在 `<state_dir>/read_cache/images/` 与 `<state_dir>/read_cache/stickers/`），可直接读取查看内容。若在无网络沙箱中运行，未命中本地缓存的表情包会自动提示 `(表情包下载失败，可能无网络)`，需在允许联网的环境中执行下载。

### 6. 定位本地文件附件

`files` 读取会话表中的 `appmsg` 文件消息，按消息时间和文件名定位微信已经下载到 `msg/file/YYYY-MM/` 的附件，支持 DOCX、PDF、Markdown、压缩包等文件类型。命令只读数据库和文件路径，不触发下载。

```bash
# 查看最近收到的文件及本地路径
python3 scripts/wechat_read.py files "Alice"

# 输出机器可读 JSON
python3 scripts/wechat_read.py files "Alice" --json
```

如果 `exists` 为 `false`，说明消息记录存在但附件尚未落地，需先在微信客户端打开或下载后再查询。

### 7. 持久化导出聊天记录（JSONL）

`export` 按消息分片一次扫描并导出，每行一个会话 JSON 对象（含 `username`、`alias`、`display`、`relation`、`is_group`、`labels`、`message_count`、`first_time`、`last_time`、`messages`），默认写入 `~/wechat-exports/`：

```bash
# 导出名称/备注匹配关键词的全部群聊
python3 scripts/wechat_read.py export --groups-query "Product Group" \
  --out ~/wechat-exports/groups.jsonl

# 导出指定标签下所有联系人的私聊全量记录
python3 scripts/wechat_read.py export --label "VIP" \
  --out ~/wechat-exports/vip_chats.jsonl

# 导出全部无标签双向好友或单向添加联系人的私聊记录
python3 scripts/wechat_read.py export --unlabeled --out ~/wechat-exports/unlabeled_friends.jsonl
python3 scripts/wechat_read.py export --one-way --out ~/wechat-exports/one_way_contacts.jsonl

# 仅导出指定日期之后或最近 N 天的记录
python3 scripts/wechat_read.py export --label "VIP" --since 2026-06-01
python3 scripts/wechat_read.py export --target "1234567890@chatroom" --days 90
```

### 8. 清理临时明文缓存

```bash
# 仅清理 read_cache，不影响密钥文件与 ~/wechat-exports/ 下的持久化导出
python3 scripts/wechat_read.py cleanup
```

## 安全与隐私红线

1. **严格只读**：绝不关闭、修改或写入微信原始数据目录与运行进程。
2. **敏感信息不入 Git**：严禁将 `all_keys.json`、`image_key.json`、联系人微信号/手机号/邮箱或原始聊天记录提交至任何 Git 仓库。
3. **缓存与导出分离**：临时查询后的明文缓存可按需 `cleanup`；持久化导出记录统一放在 `~/wechat-exports/`（目录 `700`、文件 `600`）。

## 常见异常排查

- **数据库 HMAC 校验失败**：通常因微信重装、重新建库、新增分片或换号导致缓存密钥失效，需重新提取更新 `all_keys.json`。
- **匹配到多个联系人/群聊**：先运行 `contacts --query <关键词>` 或 `contacts --groups --query <关键词>` 获取唯一 `username`（如 `1234567890@chatroom`），再传给 `messages` / `images` / `export --target`。
- **群消息发送人显示 `wxid_xxx`**：脚本已自动剥离群聊非本人消息的 `wxid:\n` 前缀；若仍显示 `wxid_xxx`，说明该群成员不在通讯录缓存中，属正常现象。
- **图片附件与消息对齐**：`messages` / `context` / `inbox` 已通过 `packed_info_data` 哈希将每条 `[图片]` 消息与本地解密图片精确绑定并内联输出路径；若标注 `(本地未落盘)` 说明原图尚未下载到本地，标注 `(缺少 image_key.json 未解密)` 说明尚未配置图片密钥，标注 `(非V2格式未解密)` 说明非 V2 加密格式。
- **链接卡片与视频号解析**：`messages` / `context` / `inbox` / `search` / `export` 会自动提取公众号/网页卡片（如 `sub=5`）中的真实 `<url>`（反转义 HTML 实体并剥离 CDATA，内联输出为 `标题 | URL`，并在 `--json`/JSONL 中附带 `url` 字段）；对视频号卡片（`sub=51`）自动解析 `<finderFeed>` 作者与文案输出为 `[视频号] 作者: 文案`，过滤微信占位升级链接。
