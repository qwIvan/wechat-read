#!/usr/bin/env python3
"""Read-only CLI for querying and exporting local Linux WeChat 4.x data.

Reads locally extracted key files (default: ~/.local/share/wxextract/, matching
wxextract's default workspace; configurable via WECHAT_READ_STATE_DIR or
WXE_WORKSPACE):
- all_keys.json: SQLCipher 4 database keys and `_db_dir`
- image_key.json: V2 image AES-128-ECB key and XOR byte (only required for image decryption)

This tool strictly opens original WeChat data files read-only and never modifies
or closes the running WeChat process. Decrypted plaintext caches are stored in
`<state_dir>/read_cache` (mode 700) and can be removed at any time via `cleanup`.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import html
import json
import os
import re
import shutil
import socket
import sqlite3
import struct
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    from Crypto.Cipher import AES
    from Crypto.Util import Padding
except ImportError as exc:
    raise SystemExit(
        "缺少 pycryptodome 依赖，请先安装: pip install pycryptodome zstandard"
    ) from exc

try:
    import zstandard as zstd
    _ZSTD = zstd.ZstdDecompressor()
except ImportError:
    _ZSTD = None

__version__ = "0.1.0"

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"
V2_MAGIC = b"\x07\x08V2\x08\x07"


def _xdg_data_home() -> Path:
    raw = os.environ.get("XDG_DATA_HOME")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".local" / "share"


def resolve_default_state_dir() -> Path:
    for env_name in ("WECHAT_READ_STATE_DIR", "WXE_WORKSPACE"):
        env_dir = os.environ.get(env_name)
        if env_dir:
            return Path(env_dir).expanduser()
    return _xdg_data_home() / "wxextract"


DEFAULT_STATE_DIR = resolve_default_state_dir()
DEFAULT_KEYS_FILE = Path(os.environ.get("WECHAT_READ_KEYS", str(DEFAULT_STATE_DIR / "all_keys.json"))).expanduser()
DEFAULT_IMAGE_KEY_FILE = Path(
    os.environ.get("WECHAT_READ_IMAGE_KEY", str(DEFAULT_STATE_DIR / "image_key.json"))
).expanduser()
DEFAULT_CACHE_DIR = Path(
    os.environ.get("WECHAT_READ_CACHE_DIR", str(DEFAULT_STATE_DIR / "read_cache"))
).expanduser()
DEFAULT_EXPORT_DIR = Path(
    os.environ.get("WECHAT_READ_EXPORT_DIR", str(Path.home() / "wechat-exports"))
).expanduser()

SYSTEM_SESSIONS = {
    "brandsessionholder",
    "brandservicesessionholder",
    "mphelper",
    "weixinguanhaozhushou",
    "filehelper",
    "fmessage",
    "floatbottle",
    "medianote",
    "newsapp",
    "qqmail",
    "qmessage",
    "tmessage",
    "weixin",
}

TYPE_LABELS = {
    3: "[图片]",
    34: "[语音]",
    43: "[视频]",
    47: "[表情包]",
    50: "[通话]",
}


def load_keys_config(keys_file: Path) -> tuple[Path, Path, str, dict[str, bytes]]:
    if not keys_file.is_file():
        raise SystemExit(f"密钥文件不存在: {keys_file}")
    raw = json.loads(keys_file.read_text(encoding="utf-8"))
    db_dir_str = raw.get("_db_dir")
    if not db_dir_str:
        raise SystemExit(f"密钥文件缺少 _db_dir 字段: {keys_file}")
    db_dir = Path(db_dir_str)
    if not db_dir.is_dir():
        raise SystemExit(f"微信数据库目录不存在: {db_dir}")
    account_dir = db_dir.parent
    my_wxid = account_dir.name
    enc_keys: dict[str, bytes] = {}
    for rel, entry in raw.items():
        if rel.startswith("_") or not isinstance(entry, dict) or "enc_key" not in entry:
            continue
        enc_keys[rel] = bytes.fromhex(entry["enc_key"])
    return db_dir, account_dir, my_wxid, enc_keys


def get_db_key(enc_keys: dict[str, bytes], rel_path: str) -> bytes:
    key = enc_keys.get(rel_path)
    if key is None:
        raise SystemExit(f"密钥文件中缺少 {rel_path} 的密钥，请检查 all_keys.json")
    return key


def load_image_key(image_key_file: Path) -> tuple[bytes, int]:
    if not image_key_file.is_file():
        raise SystemExit(f"图片密钥文件不存在: {image_key_file}")
    data = json.loads(image_key_file.read_text(encoding="utf-8"))
    return bytes.fromhex(data["aes_key_hex"]), int(data["xor_key"])


def verify_page1_hmac(enc_key: bytes, page1: bytes) -> bool:
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    hmac_data = page1[SALT_SZ : PAGE_SZ - RESERVE_SZ + IV_SZ]
    stored_hmac = page1[PAGE_SZ - HMAC_SZ : PAGE_SZ]
    digest = hmac.new(mac_key, hmac_data + struct.pack("<I", 1), hashlib.sha512).digest()
    return hmac.compare_digest(digest, stored_hmac)


def decrypt_page(enc_key: bytes, page: bytes, pgno: int) -> bytes:
    iv = page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - HMAC_SZ]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if pgno == 1:
        plain = cipher.decrypt(page[SALT_SZ : PAGE_SZ - RESERVE_SZ])
        return SQLITE_HDR + plain + b"\x00" * RESERVE_SZ
    plain = cipher.decrypt(page[: PAGE_SZ - RESERVE_SZ])
    return plain + b"\x00" * RESERVE_SZ


def _file_sig(path: Path) -> list[int] | None:
    if not path.is_file():
        return None
    st = path.stat()
    return [st.st_size, st.st_mtime_ns]


def decrypt_db_cached(db_dir: Path, rel_path: str, enc_key: bytes, cache_dir: Path) -> Path:
    src = db_dir / rel_path
    if not src.is_file():
        raise SystemExit(f"源数据库不存在: {src}")
    wal = Path(str(src) + "-wal")
    db_sig = _file_sig(src)
    sig = {"db": db_sig, "wal": _file_sig(wal)}

    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.chmod(0o700)
    safe_name = rel_path.replace("/", "__")
    out_path = cache_dir / safe_name
    meta_path = cache_dir / f"{safe_name}.meta.json"
    base_path = cache_dir / f"{safe_name}.base"
    base_meta_path = cache_dir / f"{safe_name}.base.meta.json"

    if out_path.is_file() and meta_path.is_file():
        if json.loads(meta_path.read_text(encoding="utf-8")) == sig:
            return out_path

    base_hit = (
        base_path.is_file()
        and base_meta_path.is_file()
        and json.loads(base_meta_path.read_text(encoding="utf-8")) == db_sig
    )
    if not base_hit:
        with open(src, "rb") as f:
            page1 = f.read(PAGE_SZ)
        if len(page1) < PAGE_SZ or not verify_page1_hmac(enc_key, page1):
            raise SystemExit(f"数据库 HMAC 校验失败（密钥可能已失效）: {rel_path}")

        sz = src.stat().st_size
        total_pages = (sz + PAGE_SZ - 1) // PAGE_SZ
        workers = min(8, os.cpu_count() or 4)
        chunk_sz = max(1, (total_pages + workers - 1) // workers)

        def _decrypt_range(start_pg: int, end_pg: int) -> tuple[int, bytes]:
            buf = bytearray((end_pg - start_pg) * PAGE_SZ)
            with open(src, "rb") as fin:
                fin.seek((start_pg - 1) * PAGE_SZ)
                raw = fin.read((end_pg - start_pg) * PAGE_SZ)
            for idx in range(end_pg - start_pg):
                pgno = start_pg + idx
                page = raw[idx * PAGE_SZ : (idx + 1) * PAGE_SZ]
                if len(page) < PAGE_SZ:
                    page = page + b"\x00" * (PAGE_SZ - len(page))
                buf[idx * PAGE_SZ : (idx + 1) * PAGE_SZ] = decrypt_page(enc_key, page, pgno)
            return start_pg, bytes(buf)

        ranges = [
            (w * chunk_sz + 1, min(total_pages + 1, (w + 1) * chunk_sz + 1))
            for w in range(workers)
            if w * chunk_sz + 1 < min(total_pages + 1, (w + 1) * chunk_sz + 1)
        ]

        base_tmp = cache_dir / f"{safe_name}.base.tmp.{os.getpid()}"
        with ThreadPoolExecutor(max_workers=len(ranges)) as pool:
            chunks = list(pool.map(lambda r: _decrypt_range(*r), ranges))
        chunks.sort(key=lambda x: x[0])

        with open(base_tmp, "wb") as fout:
            for _, buf in chunks:
                fout.write(buf)
        base_tmp.chmod(0o600)
        os.replace(base_tmp, base_path)
        base_meta_path.write_text(json.dumps(db_sig), encoding="utf-8")
        base_meta_path.chmod(0o600)

    tmp_path = cache_dir / f"{safe_name}.tmp.{os.getpid()}"
    shutil.copyfile(base_path, tmp_path)

    if wal.is_file() and wal.stat().st_size > 32:
        wal_bytes = wal.read_bytes()
        _, _, pg_sz, _, salt1, salt2, _, _ = struct.unpack(">IIIIIIII", wal_bytes[:32])
        if pg_sz == PAGE_SZ:
            pos = 32
            pending: list[tuple[int, bytes]] = []
            valid_pages: dict[int, bytes] = {}
            final_db_pages: int | None = None
            while pos + 24 + pg_sz <= len(wal_bytes):
                pgno, db_sz, fs1, fs2, _, _ = struct.unpack(">IIIIII", wal_bytes[pos : pos + 24])
                if fs1 != salt1 or fs2 != salt2:
                    break
                pending.append((pgno, wal_bytes[pos + 24 : pos + 24 + pg_sz]))
                if db_sz > 0:
                    for p_no, p_data in pending:
                        valid_pages[p_no] = p_data
                    final_db_pages = db_sz
                    pending.clear()
                pos += 24 + pg_sz
            if valid_pages:
                with open(tmp_path, "r+b") as f_rw:
                    for p_no, p_data in valid_pages.items():
                        f_rw.seek((p_no - 1) * PAGE_SZ)
                        f_rw.write(decrypt_page(enc_key, p_data, p_no))
                    if final_db_pages is not None:
                        f_rw.truncate(final_db_pages * PAGE_SZ)

    tmp_path.chmod(0o600)
    os.replace(tmp_path, out_path)
    meta_path.write_text(json.dumps(sig), encoding="utf-8")
    meta_path.chmod(0o600)
    return out_path


def _parse_label_ids(extra_buffer: object) -> list[int]:
    if not isinstance(extra_buffer, (bytes, bytearray)) or not extra_buffer:
        return []
    buf = bytes(extra_buffer)
    i = 0
    n = len(buf)
    while i < n:
        tag = 0
        shift = 0
        while i < n:
            b = buf[i]
            i += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fnum = tag >> 3
        wtype = tag & 7
        if wtype == 0:
            while i < n:
                b = buf[i]
                i += 1
                if not (b & 0x80):
                    break
        elif wtype == 2:
            ln = 0
            shift = 0
            while i < n:
                b = buf[i]
                i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            val = buf[i : i + ln]
            i += ln
            if fnum == 30:
                s = val.decode("utf-8", errors="ignore").strip()
                if s:
                    return [int(x) for x in s.split(",") if x.isdigit()]
                return []
        elif wtype == 5:
            i += 4
        elif wtype == 1:
            i += 8
        else:
            break
    return []


def load_labels(contact_db: Path) -> dict[int, str]:
    conn = sqlite3.connect(str(contact_db))
    try:
        rows = conn.execute("SELECT label_id_, label_name_ FROM contact_label ORDER BY sort_order_, label_id_").fetchall()
    finally:
        conn.close()
    return {int(lid): (name or "") for lid, name in rows}


def _classify_relation(username: str, local_type: int, flag: int) -> str:
    if "@chatroom" in username or username.endswith("@im.chatroom"):
        return "group"
    if username.startswith("gh_"):
        return "official"
    if username.endswith("@openim"):
        return "openim"
    if local_type == 1 and (flag & 1) == 1:
        return "friend"
    if local_type == 2:
        return "one_way"
    if local_type == 3:
        return "group_member"
    return "other"


def load_contacts(contact_db: Path) -> dict[str, dict[str, object]]:
    conn = sqlite3.connect(str(contact_db))
    try:
        rows = conn.execute(
            "SELECT username, remark, nick_name, alias, extra_buffer, flag, local_type, "
            "small_head_url, big_head_url, head_img_md5, "
            "remark_quan_pin, remark_pin_yin_initial, quan_pin, pin_yin_initial "
            "FROM contact"
        ).fetchall()
    finally:
        conn.close()
    contacts: dict[str, dict[str, object]] = {}
    for (
        username,
        remark,
        nick_name,
        alias,
        extra_buffer,
        flag,
        local_type,
        small_head_url,
        big_head_url,
        head_img_md5,
        remark_quan_pin,
        remark_pin_yin_initial,
        quan_pin,
        pin_yin_initial,
    ) in rows:
        flg = int(flag or 0)
        lt = int(local_type or 0)
        contacts[username] = {
            "username": username,
            "remark": remark or "",
            "nick_name": nick_name or "",
            "alias": alias or "",
            "display": remark or nick_name or alias or username,
            "label_ids": _parse_label_ids(extra_buffer),
            "pinned": bool(flg & 2048),
            "local_type": lt,
            "relation": _classify_relation(username, lt, flg),
            "small_head_url": small_head_url or "",
            "big_head_url": big_head_url or "",
            "head_img_md5": head_img_md5 or "",
            "remark_quan_pin": remark_quan_pin or "",
            "remark_pin_yin_initial": remark_pin_yin_initial or "",
            "quan_pin": quan_pin or "",
            "pin_yin_initial": pin_yin_initial or "",
        }
    return contacts


def wechat_sort_key(contact: dict[str, object]) -> tuple[int, str, str, str]:
    remark = str(contact["remark"])
    if remark:
        qp = str(contact["remark_quan_pin"]) or remark
        ini = str(contact["remark_pin_yin_initial"])
        disp = remark
    else:
        disp = str(contact["nick_name"]) or str(contact["display"])
        qp = str(contact["quan_pin"]) or disp
        ini = str(contact["pin_yin_initial"])
    qp_stripped = qp.lstrip()
    first = (ini[:1] or qp_stripped[:1]).upper()
    if "A" <= first <= "Z":
        return (0, first, qp_stripped.lower(), disp.lower())
    return (1, "#", qp_stripped.lower(), disp.lower())


def resolve_contact(query: str, contacts: dict[str, dict[str, str]]) -> dict[str, str]:
    if query in contacts:
        return contacts[query]
    q_lower = query.lower()
    exact = [
        c for c in contacts.values()
        if q_lower in (c["remark"].lower(), c["nick_name"].lower(), c["alias"].lower())
    ]
    if len(exact) == 1:
        return exact[0]
    partial = [
        c for c in contacts.values()
        if q_lower in c["remark"].lower()
        or q_lower in c["nick_name"].lower()
        or q_lower in c["alias"].lower()
        or q_lower in c["username"].lower()
    ]
    if len(partial) == 1:
        return partial[0]
    if not partial:
        raise SystemExit(f"未找到匹配联系人: {query}")
    lines = [f"找到多个匹配联系人，请使用更精确的名称或 username:"]
    for c in partial[:15]:
        lines.append(f"  - {c['display']} (username={c['username']})")
    raise SystemExit("\n".join(lines))


def decompress_content(blob: object, ct: int) -> str:
    if blob is None:
        return ""
    if ct == 4 and isinstance(blob, (bytes, bytearray)):
        if _ZSTD is None:
            raise SystemExit("缺少 zstandard 库，无法解压微信消息内容")
        return _ZSTD.decompress(blob, max_output_size=8 * 1024 * 1024).decode("utf-8", errors="replace")
    if isinstance(blob, (bytes, bytearray)):
        return blob.decode("utf-8", errors="replace")
    return str(blob)


_UPGRADE_PLACEHOLDER_URL = "support.weixin.qq.com/security/readtemplate?t=w_security_center_website/upgrade"


def _extract_xml_tag(xml_text: str, tag: str) -> str:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", xml_text, re.S)
    if not m:
        return ""
    val = m.group(1).strip()
    if val.startswith("<![CDATA[") and val.endswith("]]>"):
        val = val[9:-3].strip()
    return html.unescape(val).strip()


def _parse_appmsg_meta(text: str, t_high: int) -> dict[str, str]:
    title = _extract_xml_tag(text, "title")
    url = _extract_xml_tag(text, "url")
    if _UPGRADE_PLACEHOLDER_URL in url or not url.startswith(("http://", "https://")):
        url = ""
    meta: dict[str, str] = {"title": title, "url": url}
    if t_high == 51:
        m_feed = re.search(r"<finderFeed>(.*?)</finderFeed>", text, re.S)
        if m_feed:
            feed_xml = m_feed.group(1)
            meta["finder_nickname"] = _extract_xml_tag(feed_xml, "nickname")
            meta["finder_desc"] = re.sub(r"\s+", " ", _extract_xml_tag(feed_xml, "desc")).strip()
    return meta


def format_message(ltype: int, text: str) -> str:
    t_low, t_high = ltype & 0xFFFFFFFF, ltype >> 32
    if t_low == 1:
        return text.replace("\n", " ")
    if t_low == 49 and t_high == 57:
        m_title = re.search(r"<title>(.*?)</title>", text, re.S)
        m_ref = re.search(r"<refermsg>.*?<content>(.*?)</content>.*?</refermsg>", text, re.S)
        body = m_title.group(1).strip() if m_title else text[:160]
        ref = m_ref.group(1).strip()[:80] if m_ref else ""
        return f"[引用: {ref}] {body}" if ref else f"[引用回复] {body}"
    if t_low == 49:
        meta = _parse_appmsg_meta(text, t_high)
        if t_high == 51 and (meta.get("finder_nickname") or meta.get("finder_desc")):
            nick = meta.get("finder_nickname", "")
            desc = meta.get("finder_desc", "")[:160]
            if nick and desc:
                return f"[视频号] {nick}: {desc}"
            return f"[视频号] {nick or desc}"
        title = (meta["title"] if meta["title"] else text)[:120]
        if meta["url"]:
            return f"[卡片/文件 sub={t_high}] {title} | {meta['url']}"
        return f"[卡片/文件 sub={t_high}] {title}"
    if t_low == 10000:
        return f"[系统] {text[:160]}"
    return TYPE_LABELS.get(t_low, f"[type={t_low}/{t_high}]")


def detect_image_ext(head: bytes) -> str:
    if head[:3] == b"\xff\xd8\xff":
        return "jpg"
    if head[:4] == b"\x89PNG":
        return "png"
    if head[:4] == b"GIF8":
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[:4] == b"wxgf":
        return "hevc"
    return "bin"


def decrypt_v2_image(dat_path: Path, aes_key: bytes, xor_key: int) -> tuple[bytes, str]:
    data = dat_path.read_bytes()
    if len(data) < 15 or data[:6] != V2_MAGIC:
        raise ValueError(f"非 V2 图片格式: {dat_path.name}")
    aes_size, xor_size = struct.unpack_from("<LL", data, 6)
    aligned = aes_size - (~(~aes_size % 16))
    offset = 15
    cipher = AES.new(aes_key[:16], AES.MODE_ECB)
    dec_aes = Padding.unpad(cipher.decrypt(data[offset : offset + aligned]), AES.block_size)
    offset += aligned
    raw_end = len(data) - xor_size
    raw = data[offset:raw_end] if offset < raw_end else b""
    dec_xor = bytes(b ^ xor_key for b in data[raw_end:])
    out = dec_aes + raw + dec_xor
    return out, detect_image_ext(out[:16])


def _query_sessions(sess_db: Path, contacts: dict[str, dict[str, object]], *, unread_only: bool, cutoff: int, include_groups: bool, limit: int = 0, pinned_only: bool = False) -> list[dict[str, object]]:
    conn = sqlite3.connect(str(sess_db))
    try:
        where = "unread_count > 0 AND is_hidden = 0" if unread_only else "is_hidden = 0"
        rows = conn.execute(
            f"SELECT username, unread_count, last_timestamp, summary, draft "
            f"FROM SessionTable WHERE {where} ORDER BY last_timestamp DESC"
        ).fetchall()
    finally:
        conn.close()

    items = []
    for username, unread_count, ts, summary, draft in rows:
        if cutoff and ts < cutoff:
            continue
        if username in SYSTEM_SESSIONS or username.startswith(("gh_", "@", "ww_")):
            continue
        if not include_groups and "@chatroom" in username:
            continue
        c = contacts.get(username)
        if pinned_only and not (c and c.get("pinned")):
            continue
        items.append({
            "username": username,
            "name": str(c["display"]) if c else username,
            "unread": unread_count,
            "timestamp": ts,
            "time": datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "",
            "summary": (summary or "").replace("\n", " ")[:120],
            "draft": draft or "",
        })
        if limit > 0 and len(items) >= limit:
            break
    return items


def cmd_unread(args: argparse.Namespace) -> None:
    db_dir, _, _, enc_keys = load_keys_config(args.keys)
    sess_db = decrypt_db_cached(db_dir, "session/session.db", get_db_key(enc_keys, "session/session.db"), args.cache_dir)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)

    cutoff = 0 if args.all else int(time.time()) - args.days * 86400
    items = _query_sessions(sess_db, contacts, unread_only=True, cutoff=cutoff, include_groups=args.include_groups)

    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return

    print(f"未读会话共 {len(items)} 个（范围: {'全部' if args.all else f'近 {args.days} 天'}）：")
    for idx, it in enumerate(items, 1):
        draft_part = f" | 草稿={it['draft']}" if it["draft"] else ""
        print(f"{idx}. [{it['time']}] {it['name']} (unread={it['unread']}, {it['username']}) | {it['summary']}{draft_part}")


def cmd_recent(args: argparse.Namespace) -> None:
    db_dir, _, _, enc_keys = load_keys_config(args.keys)
    sess_db = decrypt_db_cached(db_dir, "session/session.db", get_db_key(enc_keys, "session/session.db"), args.cache_dir)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)

    items = _query_sessions(
        sess_db, contacts, unread_only=False, cutoff=0, include_groups=args.include_groups, limit=args.limit
    )

    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return

    scope = "全部会话" if args.include_groups else "私聊"
    print(f"最近活跃{scope}共 {len(items)} 个：")
    for idx, it in enumerate(items, 1):
        draft_part = f" | 草稿={it['draft']}" if it["draft"] else ""
        print(f"{idx}. [{it['time']}] {it['name']} (unread={it['unread']}, {it['username']}) | {it['summary']}{draft_part}")


def cmd_pinned(args: argparse.Namespace) -> None:
    db_dir, _, my_wxid, enc_keys = load_keys_config(args.keys)
    sess_db = decrypt_db_cached(db_dir, "session/session.db", get_db_key(enc_keys, "session/session.db"), args.cache_dir)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)

    cutoff = int(time.time()) - args.days * 86400 if args.days > 0 else 0
    items = _query_sessions(
        sess_db,
        contacts,
        unread_only=False,
        cutoff=cutoff,
        include_groups=args.include_groups,
        limit=args.limit if not args.query else 0,
        pinned_only=True,
    )

    q = args.query.lower() if args.query else ""
    if args.messages > 0 or q:
        msg_limit = args.messages if args.messages > 0 else 20
        filtered = []
        for it in items:
            c = contacts.get(str(it["username"]), {"username": it["username"], "display": it["name"]})
            msgs = _fetch_messages(db_dir, my_wxid, enc_keys, args.cache_dir, contacts, c, msg_limit, 0)
            if q:
                hit = q in str(it["name"]).lower() or q in str(it["summary"]).lower() or any(q in str(m["text"]).lower() for m in msgs)
                if not hit:
                    continue
            if args.messages > 0:
                it["messages"] = msgs
            filtered.append(it)
            if args.limit > 0 and len(filtered) >= args.limit:
                break
        items = filtered

    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return

    scope = "全部置顶会话" if args.include_groups else "置顶私聊"
    days_desc = f"近 {args.days} 天" if args.days > 0 else "全部时间"
    print(f"{days_desc}{scope}共 {len(items)} 个：")
    for idx, it in enumerate(items, 1):
        draft_part = f" | 草稿={it['draft']}" if it["draft"] else ""
        print(f"{idx}. [{it['time']}] {it['name']} (unread={it['unread']}, {it['username']}) | {it['summary']}{draft_part}")
        for msg in it.get("messages", []):
            print(f"    [{msg['time']}] {msg['sender']}: {msg['text']}")


def strip_group_sender_prefix(is_group: bool, is_me: bool, sender_u: str, txt: str) -> str:
    if is_group and not is_me and sender_u:
        prefix = f"{sender_u}:\n"
        if txt.startswith(prefix):
            return txt[len(prefix) :]
    return txt


def parse_since_ts(since: str | None, days: int | None) -> int:
    if since:
        s = since.strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                return int(datetime.datetime.strptime(s, fmt).timestamp())
            except ValueError:
                pass
        for fmt in ("%H:%M:%S", "%H:%M"):
            try:
                t = datetime.datetime.strptime(s, fmt).time()
                return int(datetime.datetime.combine(datetime.date.today(), t).timestamp())
            except ValueError:
                pass
        raise SystemExit(f"无效的 --since 时间格式: {since}（支持 YYYY-MM-DD、YYYY-MM-DD HH:MM[:SS] 或 HH:MM[:SS]）")
    if days is not None and days > 0:
        return int(time.time()) - days * 86400
    return 0


def cmd_labels(args: argparse.Namespace) -> None:
    db_dir, _, _, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    labels = load_labels(cont_db)
    contacts = load_contacts(cont_db)
    counts: dict[int, int] = {lid: 0 for lid in labels}
    for c in contacts.values():
        for lid in c["label_ids"]:
            if lid in counts:
                counts[lid] += 1
    items = [{"label_id": lid, "name": name, "count": counts[lid]} for lid, name in labels.items()]
    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return
    print(f"共 {len(items)} 个微信标签：")
    for it in items:
        if it["count"] > 0 or args.all:
            print(f"  - [{it['label_id']}] {it['name']} ({it['count']} 人)")


def cmd_contacts(args: argparse.Namespace) -> None:
    db_dir, _, _, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    labels = load_labels(cont_db)
    contacts = load_contacts(cont_db)

    target_lid: int | None = None
    if args.label:
        matched_lids = [lid for lid, name in labels.items() if name == args.label]
        if not matched_lids:
            raise SystemExit(f"未找到微信标签: {args.label}")
        target_lid = matched_lids[0]

    exclude_lids: set[int] = set()
    for ex_name in args.exclude_label or []:
        matched_ex = [lid for lid, name in labels.items() if name == ex_name]
        if not matched_ex:
            raise SystemExit(f"未找到微信标签: {ex_name}")
        exclude_lids.add(matched_ex[0])

    q_lower = args.query.lower() if args.query else ""
    matched_contacts: list[dict[str, object]] = []
    for c in contacts.values():
        u = str(c["username"])
        rel = str(c["relation"])
        if args.groups and "@chatroom" not in u:
            continue
        if args.friends_only and rel != "friend":
            continue
        if args.one_way and rel != "one_way":
            continue
        if args.unlabeled:
            if c["label_ids"]:
                continue
            if not args.groups and not args.one_way and rel != "friend":
                continue
        if target_lid is not None and target_lid not in c["label_ids"]:
            continue
        if exclude_lids and any(lid in exclude_lids for lid in c["label_ids"]):
            continue
        if q_lower and not (
            q_lower in str(c["remark"]).lower()
            or q_lower in str(c["nick_name"]).lower()
            or q_lower in str(c["alias"]).lower()
            or q_lower in u.lower()
        ):
            continue
        matched_contacts.append(c)

    if args.wechat_sort:
        matched_contacts.sort(key=wechat_sort_key)

    items = []
    for c in matched_contacts:
        u = str(c["username"])
        items.append({
            "username": u,
            "display": c["display"],
            "remark": c["remark"],
            "nick_name": c["nick_name"],
            "alias": c["alias"],
            "is_group": "@chatroom" in u,
            "relation": c["relation"],
            "local_type": c["local_type"],
            "labels": [labels[lid] for lid in c["label_ids"] if lid in labels],
            "sort_group": wechat_sort_key(c)[1],
            "small_head_url": c["small_head_url"],
            "big_head_url": c["big_head_url"],
            "head_img_md5": c["head_img_md5"],
        })

    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return
    print(f"匹配联系人/群聊共 {len(items)} 个：")
    for idx, it in enumerate(items[: args.limit], 1):
        lbl = f" | 标签={','.join(it['labels'])}" if it["labels"] else ""
        grp = f"[{it['sort_group']}] " if args.wechat_sort else ""
        alias_part = f"alias={it['alias']}, " if it["alias"] else ""
        print(f"{idx}. {grp}{it['display']} ({alias_part}username={it['username']}, nick={it['nick_name']}){lbl}")
    if len(items) > args.limit:
        print(f"... 其余 {len(items) - args.limit} 个已省略（可用 --limit 或 --json 查看全部）")


def _fetch_messages(
    db_dir: Path,
    my_wxid: str,
    enc_keys: dict[str, bytes],
    cache_dir: Path,
    contacts: dict[str, dict[str, object]],
    contact: dict[str, object],
    limit: int,
    since_ts: int,
    *,
    include_sticker_meta: bool = False,
) -> list[dict[str, object]]:
    username = str(contact["username"])
    is_group = "@chatroom" in username
    table_name = "Msg_" + hashlib.md5(username.encode()).hexdigest()

    shard_rels = sorted(
        [rel for rel in enc_keys if re.fullmatch(r"message/message_\d+\.db", rel)],
        key=lambda s: int(re.search(r"(\d+)\.db$", s).group(1)),
        reverse=True,
    )
    if not shard_rels:
        raise SystemExit("密钥文件中未找到 message/message_*.db")

    collected: list[dict[str, object]] = []
    my_prefix = my_wxid.rsplit("_", 1)[0]
    for rel in shard_rels:
        msg_db = decrypt_db_cached(db_dir, rel, enc_keys[rel], cache_dir)
        conn = sqlite3.connect(str(msg_db))
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table_name,)
            ).fetchone()
            if not exists:
                continue
            name2id = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
            ct_col = "WCDB_CT_message_content" if "WCDB_CT_message_content" in cols else "0"
            packed_col = "packed_info_data" if "packed_info_data" in cols else "NULL"
            if limit > 0:
                rows = conn.execute(
                    f"SELECT local_id, create_time, real_sender_id, local_type, message_content, {ct_col}, {packed_col} "
                    f"FROM {table_name} WHERE create_time >= ? ORDER BY create_time DESC, local_id DESC LIMIT ?",
                    (since_ts, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT local_id, create_time, real_sender_id, local_type, message_content, {ct_col}, {packed_col} "
                    f"FROM {table_name} WHERE create_time >= ? ORDER BY create_time DESC, local_id DESC",
                    (since_ts,),
                ).fetchall()
        finally:
            conn.close()

        for lid, ts, sid, ltype, content, ct, packed in rows:
            sender_u = name2id.get(sid, "")
            is_me = sender_u == my_wxid or sender_u.startswith(my_prefix)
            sender_label = "我" if is_me else (
                str(contacts[sender_u]["display"]) if sender_u in contacts else (sender_u or str(contact["display"]))
            )
            txt = strip_group_sender_prefix(is_group, is_me, sender_u, decompress_content(content, ct))
            msg_item: dict[str, object] = {
                "local_id": lid,
                "timestamp": ts,
                "time": datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                "sender": sender_label,
                "is_me": is_me,
                "type": ltype & 0xFFFFFFFF,
                "text": format_message(ltype, txt),
            }
            if (ltype & 0xFFFFFFFF) == 3 and isinstance(packed, (bytes, bytearray)):
                m_hash = re.search(rb"[0-9a-f]{32}", packed)
                if m_hash:
                    msg_item["image_hash"] = m_hash.group(0).decode("ascii")
            elif (ltype & 0xFFFFFFFF) == 47:
                s_meta = _parse_emoji_xml(txt)
                if s_meta.get("md5"):
                    msg_item["sticker_md5"] = s_meta["md5"]
                if include_sticker_meta and s_meta:
                    msg_item["_sticker_meta"] = s_meta
            elif (ltype & 0xFFFFFFFF) == 49 and (ltype >> 32) != 57:
                app_meta = _parse_appmsg_meta(txt, ltype >> 32)
                if app_meta.get("url"):
                    msg_item["url"] = app_meta["url"]
            collected.append(msg_item)
        if limit > 0 and len(collected) >= limit:
            break

    collected.sort(key=lambda x: (x["timestamp"], x["local_id"]))
    if limit > 0:
        collected = collected[-limit :]
    return collected


def _fetch_files(
    db_dir: Path,
    account_dir: Path,
    enc_keys: dict[str, bytes],
    cache_dir: Path,
    contact: dict[str, object],
    limit: int,
) -> list[dict[str, object]]:
    """Locate locally cached appmsg file attachments for one conversation."""
    username = str(contact["username"])
    table_name = "Msg_" + hashlib.md5(username.encode()).hexdigest()
    shard_rels = sorted(
        [rel for rel in enc_keys if re.fullmatch(r"message/message_\d+\.db", rel)],
        key=lambda s: int(re.search(r"(\d+)\.db$", s).group(1)),
        reverse=True,
    )
    results: list[dict[str, object]] = []
    for rel in shard_rels:
        msg_db = decrypt_db_cached(db_dir, rel, enc_keys[rel], cache_dir)
        conn = sqlite3.connect(str(msg_db))
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table_name,)
            ).fetchone()
            if not exists:
                continue
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
            ct_col = "WCDB_CT_message_content" if "WCDB_CT_message_content" in cols else "0"
            rows = conn.execute(
                f"SELECT local_id, server_id, create_time, message_content, {ct_col} "
                f"FROM {table_name} WHERE (local_type & 4294967295) = 49 "
                f"AND (local_type >> 32) = 6 ORDER BY create_time DESC, local_id DESC"
            ).fetchall()
        finally:
            conn.close()

        for local_id, server_id, ts, content, ct in rows:
            raw = decompress_content(content, ct)
            try:
                root = ET.fromstring(raw)
            except ET.ParseError:
                continue
            app = root.find(".//appmsg")
            attach = app.find("appattach") if app is not None else None
            title = (app.findtext("title") if app is not None else "") or ""
            ext = (attach.findtext("fileext") if attach is not None else "") or ""
            if not title:
                continue
            dt = datetime.datetime.fromtimestamp(ts)
            path = account_dir / "msg" / "file" / dt.strftime("%Y-%m") / title
            item = {
                "local_id": local_id,
                "server_id": server_id,
                "time": dt.strftime("%Y-%m-%d %H:%M:%S"),
                "filename": title,
                "extension": ext,
                "path": str(path),
                "exists": path.is_file(),
                "bytes": path.stat().st_size if path.is_file() else None,
            }
            results.append(item)
            if limit > 0 and len(results) >= limit:
                return results
    return results


def cmd_files(args: argparse.Namespace) -> None:
    db_dir, account_dir, _, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)
    contact = resolve_contact(args.query, contacts)
    files = _fetch_files(db_dir, account_dir, enc_keys, args.cache_dir, contact, args.limit)
    if args.json:
        print(json.dumps({"contact": contact, "files": files}, ensure_ascii=False, indent=2))
        return
    print(f"=== {contact['display']} 本地文件 {len(files)} 个 ===")
    for item in files:
        state = "已找到" if item["exists"] else "未落地"
        print(f"[{item['time']}] {item['filename']} | {state} | {item['path']}")


def _index_conv_image_dats(account_dir: Path, username: str) -> tuple[str, dict[str, dict[str, Path]], list[str]]:
    conv_hash = hashlib.md5(username.encode()).hexdigest()
    attach_dir = account_dir / "msg" / "attach" / conv_hash
    if not attach_dir.is_dir():
        return conv_hash, {}, []
    all_dats = sorted(attach_dir.rglob("Img/*.dat"), key=lambda p: -p.stat().st_mtime)
    by_base: dict[str, dict[str, Path]] = {}
    order: list[str] = []
    for p in all_dats:
        stem = p.stem
        is_thumb = stem.endswith("_t")
        base = stem[:-2] if is_thumb else (stem[:-2] if stem.endswith("_h") else stem)
        if base not in by_base:
            by_base[base] = {}
            order.append(base)
        slot = "thumb" if is_thumb else ("high" if stem.endswith("_h") else "full")
        by_base[base].setdefault(slot, p)
    return conv_hash, by_base, order


def _decrypt_one_image(
    variants: dict[str, Path],
    base: str,
    aes_key: bytes,
    xor_key: int,
    out_dir: Path,
    *,
    allow_empty: bool = False,
) -> dict[str, object] | None:
    primary = variants.get("high") or variants.get("full") or variants.get("thumb")
    if primary is None:
        return None
    try:
        data, ext = decrypt_v2_image(primary, aes_key, xor_key)
        used = primary
        if ext == "hevc" and "thumb" in variants:
            data, ext = decrypt_v2_image(variants["thumb"], aes_key, xor_key)
            used = variants["thumb"]
    except ValueError:
        if allow_empty:
            return None
        raise
    mtime_ts = used.stat().st_mtime
    mtime_compact = datetime.datetime.fromtimestamp(mtime_ts).strftime("%Y%m%d_%H%M%S")
    out_file = out_dir / f"{mtime_compact}_{base[:8]}.{ext}"
    if not out_file.is_file() or out_file.stat().st_size != len(data):
        out_file.write_bytes(data)
        out_file.chmod(0o600)
    return {
        "path": str(out_file),
        "ext": ext,
        "bytes": len(data),
        "mtime": datetime.datetime.fromtimestamp(mtime_ts).strftime("%Y-%m-%d %H:%M:%S"),
        "source": used.name,
        "hash": base,
    }


def _bind_message_images(
    account_dir: Path,
    cache_dir: Path,
    image_key_file: Path,
    username: str,
    messages: list[dict[str, object]],
    limit: int = -1,
) -> list[dict[str, object]]:
    """Bind each [图片] message to its exact local decrypted image via packed_info_data hash.

    limit < 0: decrypt all [图片] messages; limit == 0: skip; limit > 0: decrypt latest K [图片] messages.
    """
    if limit == 0:
        return []
    img_msgs = [m for m in messages if m.get("type") == 3 or "[图片]" in str(m.get("text", ""))]
    if not img_msgs:
        return []
    targets = img_msgs[-limit:] if limit > 0 else img_msgs
    conv_hash, by_base, _ = _index_conv_image_dats(account_dir, username)
    out_dir = cache_dir / "images" / conv_hash
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o700)

    aes_key: bytes | None = None
    xor_key: int = 0
    resolved: list[dict[str, object]] = []
    for msg in targets:
        img_hash = str(msg.get("image_hash") or "")
        if not img_hash:
            msg["image"] = {"status": "unlinked"}
            continue
        variants = by_base.get(img_hash)
        if not variants:
            msg["image"] = {"status": "missing", "hash": img_hash}
            continue
        if aes_key is None:
            if not image_key_file.is_file():
                msg["image"] = {"status": "no_key", "hash": img_hash}
                continue
            aes_key, xor_key = load_image_key(image_key_file)
        info = _decrypt_one_image(variants, img_hash, aes_key, xor_key, out_dir, allow_empty=True)
        if info is None:
            msg["image"] = {"status": "unsupported", "hash": img_hash}
            continue
        info["status"] = "ok"
        msg["image"] = info
        resolved.append(info)
    return resolved


def _parse_emoji_xml(xml_text: str) -> dict[str, str]:
    """Extract sticker/emoticon attributes from a type=47 <msg><emoji .../></msg> payload."""
    if not xml_text:
        return {}
    elem: ET.Element | None = None
    try:
        root = ET.fromstring(xml_text)
        elem = root if root.tag == "emoji" else root.find(".//emoji")
    except ET.ParseError:
        elem = None

    attrs: dict[str, str] = {}
    if elem is not None:
        for key in ("md5", "cdnurl", "encrypturl", "aeskey", "thumburl", "productid", "desc", "attachedtext", "width", "height"):
            val = (elem.attrib.get(key) or "").strip()
            if val:
                attrs[key] = val
    else:
        for key in ("md5", "cdnurl", "encrypturl", "aeskey", "thumburl", "productid", "desc", "attachedtext"):
            m = re.search(rf'{key}="([^"]*)"', xml_text)
            if m and m.group(1).strip():
                attrs[key] = m.group(1).strip().replace("&amp;", "&")

    if "md5" in attrs:
        attrs["md5"] = attrs["md5"].lower()
    if "aeskey" in attrs:
        attrs["aeskey"] = attrs["aeskey"].lower()
    return attrs


def _load_emoticon_index(db_dir: Path, enc_keys: dict[str, bytes], cache_dir: Path) -> dict[str, dict[str, str]]:
    """Load offline sticker captions, package names, and fallback URLs from emoticon/emoticon.db."""
    if "emoticon/emoticon.db" not in enc_keys:
        return {}
    try:
        edb = decrypt_db_cached(db_dir, "emoticon/emoticon.db", enc_keys["emoticon/emoticon.db"], cache_dir)
    except Exception:
        return {}

    index: dict[str, dict[str, str]] = {}
    conn = sqlite3.connect(str(edb))
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        packages: dict[str, str] = {}
        if "kStoreEmoticonPackageTable" in tables:
            for pid, pname in conn.execute("SELECT package_id_, package_name_ FROM kStoreEmoticonPackageTable"):
                if pid and pname:
                    packages[str(pid)] = str(pname).strip()

        if "kStoreEmoticonCaptionsTable" in tables:
            lang_rank = {"zh_cn": 0, "zh_hans": 1, "default": 2, "zh_tw": 3, "zh_hk": 4}
            best_rank: dict[str, int] = {}
            for pid, md5_val, lang, caption in conn.execute(
                "SELECT package_id_, md5_, language_, caption_ FROM kStoreEmoticonCaptionsTable"
            ):
                md5 = str(md5_val or "").strip().lower()
                if not md5:
                    continue
                entry = index.setdefault(md5, {})
                if pid and str(pid) in packages and "package" not in entry:
                    entry["package"] = packages[str(pid)]
                cap = str(caption or "").strip()
                if cap:
                    rk = lang_rank.get(str(lang or "").strip().lower(), 10)
                    if md5 not in best_rank or rk < best_rank[md5]:
                        best_rank[md5] = rk
                        entry["caption"] = cap

        if "kNonStoreEmoticonTable" in tables:
            for md5_val, caption, pid, aes_key, thumb_url, cdn_url, encrypt_url in conn.execute(
                "SELECT md5, caption, product_id, aes_key, thumb_url, cdn_url, encrypt_url FROM kNonStoreEmoticonTable"
            ):
                md5 = str(md5_val or "").strip().lower()
                if not md5:
                    continue
                entry = index.setdefault(md5, {})
                if caption and "caption" not in entry:
                    entry["caption"] = str(caption).strip()
                if pid and str(pid) in packages and "package" not in entry:
                    entry["package"] = packages[str(pid)]
                for k, v in (("aeskey", aes_key), ("thumburl", thumb_url), ("cdnurl", cdn_url), ("encrypturl", encrypt_url)):
                    if v and k not in entry:
                        entry[k] = str(v).strip()
    finally:
        conn.close()
    return index


STICKER_EXTS = ("gif", "png", "jpg", "webp")


def _find_cached_sticker(out_dir: Path, md5: str) -> Path | None:
    for ext in STICKER_EXTS:
        cand = out_dir / f"{md5}.{ext}"
        if cand.is_file() and cand.stat().st_size > 0:
            return cand
    return None


def _fetch_url_bytes(url: str, timeout: float = 6.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "MicroMessenger Client"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _decrypt_encrypted_sticker(data: bytes, aes_key_hex: str) -> bytes:
    key = bytes.fromhex(aes_key_hex)
    if len(key) != 16 or not data or len(data) % 16 != 0:
        raise ValueError("无效的加密表情包数据或密钥")
    plain = AES.new(key, AES.MODE_CBC, key).decrypt(data)
    try:
        return Padding.unpad(plain, AES.block_size)
    except ValueError:
        return plain


def _is_network_unreachable(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (socket.gaierror, TimeoutError, ConnectionRefusedError, OSError)):
            return True
    if isinstance(exc, (socket.gaierror, TimeoutError, OSError)):
        return True
    return False


def _resolve_one_sticker(
    meta: dict[str, str],
    out_dir: Path,
    *,
    download: bool,
    timeout: float = 6.0,
) -> tuple[dict[str, object], bool]:
    """Resolve one sticker from cache or CDN/encrypted URL. Returns (sticker_info, network_down)."""
    md5 = meta.get("md5", "")
    base_info: dict[str, object] = {}
    if md5:
        base_info["md5"] = md5
    caption = meta.get("caption") or meta.get("desc") or meta.get("attachedtext") or ""
    if caption:
        base_info["caption"] = caption
    if meta.get("package"):
        base_info["package"] = meta["package"]

    if not md5:
        return {**base_info, "status": "no_url"}, False

    cached = _find_cached_sticker(out_dir, md5)
    if cached is not None:
        return {
            **base_info,
            "status": "ok",
            "path": str(cached),
            "ext": cached.suffix.lstrip("."),
            "bytes": cached.stat().st_size,
            "cached": True,
        }, False

    if not download:
        return {**base_info, "status": "not_downloaded"}, False

    candidates: list[tuple[str, str]] = []
    if meta.get("cdnurl"):
        candidates.append(("cdn", meta["cdnurl"]))
    if meta.get("encrypturl") and meta.get("aeskey"):
        candidates.append(("encrypt", meta["encrypturl"]))
    if meta.get("thumburl"):
        candidates.append(("thumb", meta["thumburl"]))
    if not candidates:
        return {**base_info, "status": "no_url"}, False

    last_err = ""
    net_down = False
    for kind, url in candidates:
        try:
            raw = _fetch_url_bytes(url, timeout=timeout)
            if kind == "encrypt":
                raw = _decrypt_encrypted_sticker(raw, meta["aeskey"])
            ext = detect_image_ext(raw[:16])
            if ext not in STICKER_EXTS:
                last_err = f"unsupported format: {ext}"
                continue
            out_file = out_dir / f"{md5}.{ext}"
            out_file.write_bytes(raw)
            out_file.chmod(0o600)
            return {
                **base_info,
                "status": "ok",
                "path": str(out_file),
                "ext": ext,
                "bytes": len(raw),
                "cached": False,
                "source": kind,
            }, False
        except Exception as exc:
            last_err = str(exc)
            if _is_network_unreachable(exc):
                net_down = True
                break

    return {**base_info, "status": "download_failed", "error": last_err}, net_down


def _bind_message_stickers(
    db_dir: Path,
    enc_keys: dict[str, bytes],
    cache_dir: Path,
    messages: list[dict[str, object]],
    limit: int = -1,
    *,
    download: bool = True,
    out_dir_opt: str | None = None,
) -> list[dict[str, object]]:
    """Bind each [表情包] message to its local emoticon caption and cached/downloaded sticker image.

    limit < 0: resolve all [表情包] messages; limit == 0: skip; limit > 0: resolve latest K [表情包] messages.
    """
    sticker_msgs = [m for m in messages if m.get("type") == 47]
    raw_metas: dict[int, dict[str, str]] = {}
    for m in sticker_msgs:
        meta = m.pop("_sticker_meta", None)
        if isinstance(meta, dict):
            raw_metas[id(m)] = meta

    if limit == 0 or not sticker_msgs:
        return []

    targets = sticker_msgs[-limit:] if limit > 0 else sticker_msgs
    emoticon_idx = _load_emoticon_index(db_dir, enc_keys, cache_dir)
    out_dir = Path(out_dir_opt) if out_dir_opt else (cache_dir / "stickers")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o700)

    resolved: list[dict[str, object]] = []
    network_down = False
    for msg in targets:
        meta = dict(raw_metas.get(id(msg), {}))
        md5 = meta.get("md5") or str(msg.get("sticker_md5") or "")
        if md5:
            meta["md5"] = md5.lower()
            db_entry = emoticon_idx.get(meta["md5"])
            if db_entry:
                for k, v in db_entry.items():
                    meta.setdefault(k, v)

        info, net_err = _resolve_one_sticker(meta, out_dir, download=download and not network_down)
        if net_err:
            network_down = True
        msg["sticker"] = info
        if info.get("status") == "ok":
            resolved.append(info)
    return resolved


def _format_msg_line(msg: dict[str, object]) -> str:
    line = f"[{msg['time']}] {msg['sender']}: {msg['text']}"
    img = msg.get("image")
    if isinstance(img, dict):
        st = img.get("status")
        if st == "ok":
            line += f" -> {img['path']} ({img['ext']}, {img['bytes']} bytes, src={img['source']})"
        elif st == "missing":
            line += " (本地未落盘)"
        elif st == "unsupported":
            line += " (非V2格式未解密)"
        elif st == "no_key":
            line += " (缺少 image_key.json 未解密)"
    stk = msg.get("sticker")
    if isinstance(stk, dict):
        cap = stk.get("caption")
        if cap:
            line += f" [{cap}]"
        st = stk.get("status")
        if st == "ok":
            line += f" -> {stk['path']} ({stk['ext']}, {stk['bytes']} bytes)"
        elif st == "download_failed":
            line += " (表情包下载失败，可能无网络)"
        elif st == "not_downloaded":
            line += " (表情包未下载)"
        elif st == "no_url":
            line += " (无表情包下载链接)"
    return line


def _decrypt_recent_images(
    account_dir: Path,
    cache_dir: Path,
    image_key_file: Path,
    username: str,
    limit: int,
    out_dir_opt: str | None = None,
    allow_empty: bool = False,
) -> list[dict[str, object]]:
    conv_hash, by_base, order = _index_conv_image_dats(account_dir, username)
    if not order:
        attach_dir = account_dir / "msg" / "attach" / conv_hash
        if allow_empty:
            return []
        raise SystemExit(f"该联系人目录中未找到 .dat 图片: {attach_dir}")

    aes_key, xor_key = load_image_key(image_key_file)
    out_dir = Path(out_dir_opt) if out_dir_opt else (cache_dir / "images" / conv_hash)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o700)

    results = []
    for base in order[:limit]:
        info = _decrypt_one_image(by_base[base], base, aes_key, xor_key, out_dir, allow_empty=allow_empty)
        if info is not None:
            results.append(info)
    return results


def _list_local_media(account_dir: Path, username: str, limit: int) -> list[dict[str, object]]:
    """List recent locally cached non-image media for a conversation."""
    root = account_dir / "msg" / "attach" / hashlib.md5(username.encode()).hexdigest()
    if not root.is_dir():
        return []
    allowed = {".mp4", ".mov", ".mkv", ".avi", ".m4a", ".mp3", ".amr", ".silk", ".wav", ".wxgf"}
    files = sorted(
        (p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in allowed),
        key=lambda p: -p.stat().st_mtime,
    )
    results = []
    for path in files[:limit]:
        relative = path.relative_to(root)
        category = "video" if path.suffix.lower() in {".mp4", ".mov", ".mkv", ".avi", ".wxgf"} else (
            "audio" if path.suffix.lower() in {".m4a", ".mp3", ".amr", ".silk", ".wav"} else "media"
        )
        results.append({"category": category, "path": str(path), "bytes": path.stat().st_size, "relative": str(relative)})
    return results


def cmd_messages(args: argparse.Namespace) -> None:
    db_dir, account_dir, my_wxid, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)
    contact = resolve_contact(args.query, contacts)
    since_ts = parse_since_ts(args.since, None)
    want_stickers = bool(args.attachments and args.stickers != 0)
    collected = _fetch_messages(
        db_dir, my_wxid, enc_keys, args.cache_dir, contacts, contact, args.limit, since_ts,
        include_sticker_meta=want_stickers,
    )
    files = _fetch_files(db_dir, account_dir, enc_keys, args.cache_dir, contact, args.limit) if args.attachments else []
    images = []
    stickers = []
    media = []
    if args.attachments:
        images = _bind_message_images(account_dir, args.cache_dir, args.image_key, str(contact["username"]), collected, args.images)
        stickers = _bind_message_stickers(db_dir, enc_keys, args.cache_dir, collected, args.stickers)
        media = _list_local_media(account_dir, str(contact["username"]), args.images if args.images > 0 else 5)

    if args.json:
        print(json.dumps({"contact": contact, "messages": collected, "attachments": {"files": files, "images": images, "stickers": stickers, "media": media}}, ensure_ascii=False, indent=2))
        return

    print(f"=== {contact['display']} ({contact['username']}) 共 {len(collected)} 条 ===")
    for item in collected:
        print(_format_msg_line(item))
    for item in files:
        print(f"[文件] {item['filename']} | {item['path']}")
    for item in media:
        print(f"[{item['category']}] {item['path']}")


def cmd_context(args: argparse.Namespace) -> None:
    queries: list[str] = args.query or []
    if not queries and not args.latest:
        raise SystemExit("请指定联系人/群聊名称，或使用 --latest 查询最近一条活跃会话")

    db_dir, account_dir, my_wxid, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    labels = load_labels(cont_db)
    contacts = load_contacts(cont_db)

    targets: list[dict[str, object]] = []
    if args.latest:
        sess_db = decrypt_db_cached(db_dir, "session/session.db", get_db_key(enc_keys, "session/session.db"), args.cache_dir)
        recent = _query_sessions(sess_db, contacts, unread_only=False, cutoff=0, include_groups=args.include_groups, limit=1)
        if not recent:
            raise SystemExit("未找到最近活跃会话")
        u = str(recent[0]["username"])
        targets.append(contacts.get(u, {"username": u, "remark": "", "nick_name": "", "alias": "", "display": u, "label_ids": []}))
    for q in queries:
        targets.append(resolve_contact(q, contacts))

    since_ts = parse_since_ts(args.since, None)
    results = []
    for contact in targets:
        collected = _fetch_messages(
            db_dir, my_wxid, enc_keys, args.cache_dir, contacts, contact, args.limit, since_ts,
            include_sticker_meta=(args.stickers != 0),
        )
        imgs = _bind_message_images(account_dir, args.cache_dir, args.image_key, str(contact["username"]), collected, args.images)
        stks = _bind_message_stickers(db_dir, enc_keys, args.cache_dir, collected, args.stickers)
        lbl_names = [labels[lid] for lid in contact.get("label_ids", []) if lid in labels]
        results.append({
            "contact": {**contact, "labels": lbl_names},
            "messages": collected,
            "images": imgs,
            "stickers": stks,
        })

    if args.json:
        payload = results[0] if len(results) == 1 else results
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    for idx, res in enumerate(results):
        if idx > 0:
            print()
        contact = res["contact"]
        lbl_names = contact["labels"]
        collected = res["messages"]
        lbl_part = f" | 标签={','.join(lbl_names)}" if lbl_names else ""
        print(f"=== {contact['display']} ({contact['username']}){lbl_part} 最近 {len(collected)} 条 ===")
        for item in collected:
            print(_format_msg_line(item))


def _select_conversations(
    contacts: dict[str, dict[str, object]],
    labels: dict[int, str],
    *,
    label_names: list[str] | None,
    unlabeled: bool,
    one_way: bool,
    targets: list[str] | None,
    groups_query: str | None,
) -> dict[str, dict[str, object]]:
    selected: dict[str, dict[str, object]] = {}
    for lbl_name in label_names or []:
        matched_lids = [lid for lid, name in labels.items() if name == lbl_name]
        if not matched_lids:
            raise SystemExit(f"未找到微信标签: {lbl_name}")
        target_lid = matched_lids[0]
        for u, c in contacts.items():
            if target_lid in c["label_ids"] and "@chatroom" not in u:
                selected[u] = c

    if unlabeled:
        for u, c in contacts.items():
            if c["relation"] == "friend" and not c["label_ids"]:
                selected[u] = c

    if one_way:
        for u, c in contacts.items():
            if c["relation"] == "one_way":
                selected[u] = c

    for q in targets or []:
        c = resolve_contact(q, contacts)
        selected[str(c["username"])] = c

    if groups_query:
        gq = groups_query.lower()
        for u, c in contacts.items():
            if "@chatroom" not in u:
                continue
            if gq in str(c["remark"]).lower() or gq in str(c["nick_name"]).lower():
                selected[u] = c

    return selected


def cmd_export(args: argparse.Namespace) -> None:
    if not args.label and not args.target and not args.groups_query and not args.unlabeled and not args.one_way:
        raise SystemExit("请至少指定 --label、--target、--groups-query、--unlabeled 或 --one-way 之一")

    db_dir, _, my_wxid, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    labels = load_labels(cont_db)
    contacts = load_contacts(cont_db)

    selected = _select_conversations(
        contacts,
        labels,
        label_names=args.label,
        unlabeled=args.unlabeled,
        one_way=args.one_way,
        targets=args.target,
        groups_query=args.groups_query,
    )
    if not selected:
        raise SystemExit("未匹配到任何可导出的联系人或群聊")

    since_ts = parse_since_ts(args.since, args.days)
    shard_rels = sorted(
        [rel for rel in enc_keys if re.fullmatch(r"message/message_\d+\.db", rel)],
        key=lambda s: int(re.search(r"(\d+)\.db$", s).group(1)),
    )
    if not shard_rels:
        raise SystemExit("密钥文件中未找到 message/message_*.db")

    table_to_user = {
        "Msg_" + hashlib.md5(u.encode()).hexdigest(): u for u in selected
    }
    msgs_by_user: dict[str, list[dict[str, object]]] = {u: [] for u in selected}
    my_prefix = my_wxid.rsplit("_", 1)[0]

    for rel in shard_rels:
        msg_db = decrypt_db_cached(db_dir, rel, enc_keys[rel], args.cache_dir)
        conn = sqlite3.connect(str(msg_db))
        try:
            existing = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'").fetchall()
            }
            hit_tables = [t for t in table_to_user if t in existing]
            if not hit_tables:
                continue
            name2id = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
            for tbl in hit_tables:
                u = table_to_user[tbl]
                c = selected[u]
                is_group = "@chatroom" in u
                cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                ct_col = "WCDB_CT_message_content" if "WCDB_CT_message_content" in cols else "0"
                rows = conn.execute(
                    f"SELECT local_id, create_time, real_sender_id, local_type, message_content, {ct_col} "
                    f"FROM {tbl} WHERE create_time >= ? ORDER BY create_time ASC, local_id ASC",
                    (since_ts,),
                ).fetchall()
                bucket = msgs_by_user[u]
                for lid, ts, sid, ltype, content, ct in rows:
                    sender_u = name2id.get(sid, "")
                    is_me = sender_u == my_wxid or sender_u.startswith(my_prefix)
                    sender_label = "我" if is_me else (
                        str(contacts[sender_u]["display"]) if sender_u in contacts else (sender_u or str(c["display"]))
                    )
                    txt = strip_group_sender_prefix(is_group, is_me, sender_u, decompress_content(content, ct))
                    rec_item: dict[str, object] = {
                        "local_id": lid,
                        "timestamp": ts,
                        "time": datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                        "sender": sender_label,
                        "sender_username": sender_u,
                        "is_me": is_me,
                        "type": ltype & 0xFFFFFFFF,
                        "text": format_message(ltype, txt),
                    }
                    if (ltype & 0xFFFFFFFF) == 49 and (ltype >> 32) != 57:
                        app_meta = _parse_appmsg_meta(txt, ltype >> 32)
                        if app_meta.get("url"):
                            rec_item["url"] = app_meta["url"]
                    bucket.append(rec_item)
        finally:
            conn.close()

    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        DEFAULT_EXPORT_DIR.mkdir(parents=True, exist_ok=True)
        DEFAULT_EXPORT_DIR.chmod(0o700)
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = DEFAULT_EXPORT_DIR / f"export_{stamp}.jsonl"

    exported_convs = 0
    exported_msgs = 0
    tmp_out = out_path.with_suffix(out_path.suffix + f".tmp.{os.getpid()}")
    with open(tmp_out, "w", encoding="utf-8") as fout:
        for u, msgs in msgs_by_user.items():
            if not msgs:
                continue
            msgs.sort(key=lambda x: (x["timestamp"], x["local_id"]))
            c = selected[u]
            rec = {
                "username": u,
                "alias": c["alias"],
                "display": c["display"],
                "remark": c["remark"],
                "nick_name": c["nick_name"],
                "relation": c["relation"],
                "is_group": "@chatroom" in u,
                "labels": [labels[lid] for lid in c["label_ids"] if lid in labels],
                "message_count": len(msgs),
                "first_time": msgs[0]["time"],
                "last_time": msgs[-1]["time"],
                "messages": msgs,
            }
            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            exported_convs += 1
            exported_msgs += len(msgs)
    tmp_out.chmod(0o600)
    os.replace(tmp_out, out_path)

    summary = {
        "out_path": str(out_path),
        "matched_targets": len(selected),
        "exported_conversations": exported_convs,
        "exported_messages": exported_msgs,
        "since": args.since or (f"last {args.days} days" if args.days else "all"),
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return
    print(
        f"导出完成: {out_path}\n"
        f"  匹配目标: {len(selected)} | 有消息会话: {exported_convs} | 总消息数: {exported_msgs} | 范围: {summary['since']}"
    )


def cmd_search(args: argparse.Namespace) -> None:
    if not args.label and not args.groups_query and not args.target and not args.unlabeled and not args.one_way:
        raise SystemExit("请至少指定 --label、--groups-query、--target、--unlabeled 或 --one-way 之一")

    q_lower = args.query.strip().lower()
    if not q_lower:
        raise SystemExit("搜索关键词不能为空")

    db_dir, _, my_wxid, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    labels = load_labels(cont_db)
    contacts = load_contacts(cont_db)

    selected = _select_conversations(
        contacts,
        labels,
        label_names=args.label,
        unlabeled=args.unlabeled,
        one_way=args.one_way,
        targets=args.target,
        groups_query=args.groups_query,
    )
    if not selected:
        raise SystemExit("未匹配到任何可搜索的联系人或群聊")

    since_ts = parse_since_ts(args.since, args.days)
    shard_rels = sorted(
        [rel for rel in enc_keys if re.fullmatch(r"message/message_\d+\.db", rel)],
        key=lambda s: int(re.search(r"(\d+)\.db$", s).group(1)),
    )
    if not shard_rels:
        raise SystemExit("密钥文件中未找到 message/message_*.db")

    table_to_user = {
        "Msg_" + hashlib.md5(u.encode()).hexdigest(): u for u in selected
    }
    msgs_by_user: dict[str, list[dict[str, object]]] = {u: [] for u in selected}
    my_prefix = my_wxid.rsplit("_", 1)[0]

    for rel in shard_rels:
        msg_db = decrypt_db_cached(db_dir, rel, enc_keys[rel], args.cache_dir)
        conn = sqlite3.connect(str(msg_db))
        try:
            existing = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'").fetchall()
            }
            hit_tables = [t for t in table_to_user if t in existing]
            if not hit_tables:
                continue
            name2id = {r[0]: r[1] for r in conn.execute("SELECT rowid, user_name FROM Name2Id").fetchall()}
            for tbl in hit_tables:
                u = table_to_user[tbl]
                c = selected[u]
                is_group = "@chatroom" in u
                cols = {r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                ct_col = "WCDB_CT_message_content" if "WCDB_CT_message_content" in cols else "0"
                rows = conn.execute(
                    f"SELECT local_id, create_time, real_sender_id, local_type, message_content, {ct_col} "
                    f"FROM {tbl} WHERE create_time >= ? ORDER BY create_time ASC, local_id ASC",
                    (since_ts,),
                ).fetchall()
                bucket = msgs_by_user[u]
                for lid, ts, sid, ltype, content, ct in rows:
                    sender_u = name2id.get(sid, "")
                    is_me = sender_u == my_wxid or sender_u.startswith(my_prefix)
                    sender_label = "我" if is_me else (
                        str(contacts[sender_u]["display"]) if sender_u in contacts else (sender_u or str(c["display"]))
                    )
                    txt = strip_group_sender_prefix(is_group, is_me, sender_u, decompress_content(content, ct))
                    hit_item: dict[str, object] = {
                        "local_id": lid,
                        "timestamp": ts,
                        "time": datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                        "sender": sender_label,
                        "is_me": is_me,
                        "type": ltype & 0xFFFFFFFF,
                        "text": format_message(ltype, txt),
                    }
                    if (ltype & 0xFFFFFFFF) == 49 and (ltype >> 32) != 57:
                        app_meta = _parse_appmsg_meta(txt, ltype >> 32)
                        if app_meta.get("url"):
                            hit_item["url"] = app_meta["url"]
                    bucket.append(hit_item)
        finally:
            conn.close()

    ctx_n = max(0, args.context)
    hits: list[dict[str, object]] = []
    for u, msgs in msgs_by_user.items():
        if not msgs:
            continue
        msgs.sort(key=lambda x: (x["timestamp"], x["local_id"]))
        c = selected[u]
        lbl_names = [labels[lid] for lid in c["label_ids"] if lid in labels]
        for idx, m in enumerate(msgs):
            if args.only_me and not bool(m["is_me"]):
                continue
            if q_lower not in str(m["text"]).lower():
                continue
            start = max(0, idx - ctx_n)
            end = min(len(msgs), idx + ctx_n + 1)
            hits.append({
                "username": u,
                "alias": str(c["alias"]),
                "name": str(c["display"]),
                "relation": str(c["relation"]),
                "is_group": "@chatroom" in u,
                "labels": lbl_names,
                "timestamp": m["timestamp"],
                "time": m["time"],
                "hit_index": idx - start,
                "match": m,
                "context": msgs[start:end],
            })

    hits.sort(key=lambda x: int(x["timestamp"]), reverse=True)
    total_hits = len(hits)
    if args.limit > 0:
        hits = hits[:args.limit]

    if args.json:
        print(json.dumps({"query": args.query, "total_hits": total_hits, "results": hits}, ensure_ascii=False, indent=2))
        return

    print(f"关键词「{args.query}」共命中 {total_hits} 条（展示最新 {len(hits)} 条）：")
    for idx, h in enumerate(hits, 1):
        tag_str = ",".join(h["labels"]) if h["labels"] else ("群聊" if h["is_group"] else "")
        print(f"\n=== {idx}. {h['name']} ({h['username']}) | {tag_str} | {h['time']} ===")
        hit_i = int(h["hit_index"])
        for ci, m in enumerate(h["context"]):
            prefix = ">>> " if ci == hit_i else "    "
            print(f"{prefix}[{m['time']}] {m['sender']}: {m['text']}")


def cmd_images(args: argparse.Namespace) -> None:
    db_dir, account_dir, _, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)
    contact = resolve_contact(args.query, contacts)
    results = _decrypt_recent_images(
        account_dir, args.cache_dir, args.image_key, str(contact["username"]), args.limit, args.out_dir, allow_empty=False
    )

    if args.json:
        print(json.dumps({"contact": contact, "images": results}, ensure_ascii=False, indent=2))
        return

    print(f"=== {contact['display']} ({contact['username']}) 最近 {len(results)} 张图 ===")
    for r in results:
        print(f"[{r['mtime']}] {r['path']} ({r['ext']}, {r['bytes']} bytes, src={r['source']})")


def cmd_stickers(args: argparse.Namespace) -> None:
    db_dir, _, my_wxid, enc_keys = load_keys_config(args.keys)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    contacts = load_contacts(cont_db)
    contact = resolve_contact(args.query, contacts)
    since_ts = parse_since_ts(args.since, None)
    # Scan recent messages (0 = unlimited when filtering by --since, else generous window)
    scan_limit = 0 if since_ts > 0 else max(args.limit * 20, 200)
    msgs = _fetch_messages(
        db_dir, my_wxid, enc_keys, args.cache_dir, contacts, contact, scan_limit, since_ts,
        include_sticker_meta=True,
    )
    sticker_msgs = [m for m in msgs if m.get("type") == 47]
    if args.limit > 0:
        sticker_msgs = sticker_msgs[-args.limit:]
    _bind_message_stickers(
        db_dir, enc_keys, args.cache_dir, sticker_msgs, -1,
        download=not args.no_download, out_dir_opt=args.out_dir,
    )

    items = []
    for m in sticker_msgs:
        stk = dict(m.get("sticker") or {})
        items.append({
            "local_id": m["local_id"],
            "time": m["time"],
            "sender": m["sender"],
            "is_me": m["is_me"],
            **stk,
        })

    if args.json:
        print(json.dumps({"contact": contact, "stickers": items}, ensure_ascii=False, indent=2))
        return

    print(f"=== {contact['display']} ({contact['username']}) 最近 {len(items)} 个表情包 ===")
    for m in sticker_msgs:
        print(_format_msg_line(m))


NEW_FRIEND_MARKERS = ("刚刚把你添加到通讯录", "以上是打招呼的消息", "你已添加了")


def _last_non_auto_msg(msgs: list[dict[str, object]]) -> dict[str, object] | None:
    for i in range(len(msgs) - 1, -1, -1):
        msg = msgs[i]
        if int(msg.get("type", 0)) == 10000:
            continue
        if (
            bool(msg.get("is_me"))
            and str(msg.get("text", "")).startswith("我是")
            and i > 0
            and "你已添加了" in str(msgs[i - 1].get("text", ""))
        ):
            continue
        return msg
    return None


def cmd_inbox(args: argparse.Namespace) -> None:
    if not args.label and not args.groups_query and not args.include_new:
        raise SystemExit("请至少指定 --label、--groups-query 或 --include-new 之一")

    db_dir, account_dir, my_wxid, enc_keys = load_keys_config(args.keys)
    sess_db = decrypt_db_cached(db_dir, "session/session.db", get_db_key(enc_keys, "session/session.db"), args.cache_dir)
    cont_db = decrypt_db_cached(db_dir, "contact/contact.db", get_db_key(enc_keys, "contact/contact.db"), args.cache_dir)
    labels = load_labels(cont_db)
    contacts = load_contacts(cont_db)

    target_lids: set[int] = set()
    for lbl_name in args.label or []:
        matched = [lid for lid, name in labels.items() if name == lbl_name]
        if not matched:
            raise SystemExit(f"未找到微信标签: {lbl_name}")
        target_lids.add(matched[0])

    gq = args.groups_query.lower() if args.groups_query else ""
    if args.since:
        cutoff = parse_since_ts(args.since, None)
        window_desc = f"自 {args.since} 起"
    elif args.minutes is not None:
        cutoff = int(time.time()) - args.minutes * 60 if args.minutes > 0 else 0
        window_desc = f"近 {args.minutes} 分钟" if args.minutes > 0 else "全部"
    else:
        cutoff = int(time.time()) - args.days * 86400 if args.days > 0 else 0
        window_desc = f"近 {args.days} 天" if args.days > 0 else "全部"
    sessions = _query_sessions(sess_db, contacts, unread_only=False, cutoff=cutoff, include_groups=bool(gq))

    matched_items: list[dict[str, object]] = []
    for s in sessions:
        u = str(s["username"])
        is_group = "@chatroom" in u
        c = contacts.get(u, {"username": u, "remark": "", "nick_name": "", "alias": "", "display": s["name"], "label_ids": []})
        lids: list[int] = list(c.get("label_ids", []))

        reason = ""
        if is_group:
            if gq and (gq in str(c["remark"]).lower() or gq in str(c["nick_name"]).lower()):
                reason = "group"
            else:
                continue
        else:
            if target_lids and any(lid in target_lids for lid in lids):
                reason = "label"
            elif args.include_new and not lids:
                reason = "new_candidate"
            else:
                continue

        msgs = _fetch_messages(
            db_dir, my_wxid, enc_keys, args.cache_dir, contacts, c, args.messages, 0,
            include_sticker_meta=(args.stickers != 0),
        )
        if reason == "new_candidate":
            is_new = any(any(m in str(msg["text"]) for m in NEW_FRIEND_MARKERS) for msg in msgs)
            if not is_new:
                continue
            reason = "new"

        if is_group:
            has_recent_other = any(
                not bool(m["is_me"]) and int(m["timestamp"]) >= cutoff and int(m.get("type", 0)) != 10000
                for m in msgs
            )
            pending = int(s["unread"]) > 0 or has_recent_other
        else:
            last_msg = _last_non_auto_msg(msgs)
            pending = int(s["unread"]) > 0 or (last_msg is not None and not bool(last_msg["is_me"]))
        if not args.all and not pending:
            continue

        imgs = _bind_message_images(account_dir, args.cache_dir, args.image_key, u, msgs, args.images)
        stks = _bind_message_stickers(db_dir, enc_keys, args.cache_dir, msgs, args.stickers)
        lbl_names = [labels[lid] for lid in lids if lid in labels]
        matched_items.append({
            "username": u,
            "name": str(c["display"]),
            "is_group": is_group,
            "reason": reason,
            "labels": lbl_names,
            "unread": int(s["unread"]),
            "pending": pending,
            "time": s["time"],
            "messages": msgs,
            "images": imgs,
            "stickers": stks,
        })

    if args.json:
        print(json.dumps(matched_items, ensure_ascii=False, indent=2))
        return

    scope_desc = "全部匹配" if args.all else "待回复"
    print(f"{window_desc}{scope_desc}会话共 {len(matched_items)} 个：")
    for idx, it in enumerate(matched_items, 1):
        status = f"未读({it['unread']})" if it["unread"] > 0 else ("已读未回" if it["pending"] else "已回复")
        tag_str = ",".join(it["labels"]) if it["labels"] else ("群聊" if it["is_group"] else "新加好友")
        print(f"\n=== {idx}. [{status}] {it['name']} ({it['username']}) | {tag_str} | 最新 {it['time']} ===")
        for msg in it["messages"]:
            print(_format_msg_line(msg))


def cmd_cleanup(args: argparse.Namespace) -> None:
    if args.cache_dir.exists():
        shutil.rmtree(args.cache_dir)
        print(f"已清理临时解密缓存: {args.cache_dir}")
    else:
        print(f"无缓存可清理: {args.cache_dir}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="只读查询与导出本机 Linux 微信 4.x 消息、联系人、图片与附件")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--keys", type=Path, default=DEFAULT_KEYS_FILE, help="all_keys.json 路径（也可用 WECHAT_READ_KEYS 设置）")
    p.add_argument("--image-key", type=Path, default=DEFAULT_IMAGE_KEY_FILE, help="image_key.json 路径（也可用 WECHAT_READ_IMAGE_KEY 设置）")
    p.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR, help="临时解密缓存目录（也可用 WECHAT_READ_CACHE_DIR 设置）")
    sub = p.add_subparsers(dest="command", required=True)

    p_unread = sub.add_parser("unread", help="查看未读会话（默认近 7 天私聊）")
    p_unread.add_argument("--days", type=int, default=7, help="仅显示最近 N 天（默认 7）")
    p_unread.add_argument("--all", action="store_true", help="显示所有历史未读，不限天数")
    p_unread.add_argument("--include-groups", action="store_true", help="包含群聊")
    p_unread.add_argument("--json", action="store_true", help="输出 JSON")
    p_unread.set_defaults(func=cmd_unread)

    p_recent = sub.add_parser("recent", help="按最新消息时间查看最近活跃会话（含已读未回复）")
    p_recent.add_argument("--limit", type=int, default=15, help="返回最近 N 个会话（默认 15）")
    p_recent.add_argument("--include-groups", action="store_true", help="包含群聊")
    p_recent.add_argument("--json", action="store_true", help="输出 JSON")
    p_recent.set_defaults(func=cmd_recent)

    p_pinned = sub.add_parser("pinned", help="查看微信置顶会话（contact.flag & 2048）")
    p_pinned.add_argument("--days", type=int, default=30, help="仅显示最近 N 天活跃的置顶会话（默认 30，0 表示全部）")
    p_pinned.add_argument("--limit", type=int, default=50, help="最多返回 N 个置顶会话（默认 50，0 表示不限）")
    p_pinned.add_argument("--include-groups", action="store_true", help="包含置顶群聊")
    p_pinned.add_argument("--messages", type=int, default=0, help="附带每个置顶会话最近 M 条消息（默认 0 不拉取）")
    p_pinned.add_argument("--query", help="按联系人、摘要或最近消息关键词筛选")
    p_pinned.add_argument("--json", action="store_true", help="输出 JSON")
    p_pinned.set_defaults(func=cmd_pinned)

    p_ctx = sub.add_parser("context", help="一键查看一个或多个会话的标签、最近消息与本地截图（支持 --latest）")
    p_ctx.add_argument("query", nargs="*", help="一个或多个联系人备注、昵称或 username（省略时配合 --latest）")
    p_ctx.add_argument("--latest", action="store_true", help="自动查询最近一条活跃私聊（加 --include-groups 含群聊）")
    p_ctx.add_argument("--include-groups", action="store_true", help="配合 --latest 时包含群聊")
    p_ctx.add_argument("--limit", type=int, default=20, help="返回最近 N 条消息（默认 20，0 表示不限）")
    p_ctx.add_argument("--images", type=int, default=-1, help="精确解密消息中关联的本地图片（默认 -1 表示全部，0 表示不解图，正数表示最多最近 K 张）")
    p_ctx.add_argument("--stickers", type=int, default=-1, help="解析并缓存/下载消息中的表情包（默认 -1 表示全部，0 表示不解析，正数表示最多最近 K 个）")
    p_ctx.add_argument("--since", help="起始日期 YYYY-MM-DD（含）")
    p_ctx.add_argument("--json", action="store_true", help="输出 JSON")
    p_ctx.set_defaults(func=cmd_context)

    p_labels = sub.add_parser("labels", help="列出微信联系人标签及人数")
    p_labels.add_argument("--all", action="store_true", help="包含 0 人标签")
    p_labels.add_argument("--json", action="store_true", help="输出 JSON")
    p_labels.set_defaults(func=cmd_labels)

    p_contacts = sub.add_parser("contacts", help="按标签、群聊、好友关系或关键词查询联系人")
    p_contacts.add_argument("--label", help="按精确标签名筛选")
    p_contacts.add_argument("--exclude-label", action="append", help="排除包含该精确标签名的联系人（可重复）")
    p_contacts.add_argument("--groups", action="store_true", help="仅列出群聊")
    p_contacts.add_argument("--friends-only", action="store_true", help="仅列出双向个人好友（排除同群非好友、公众号、企微）")
    p_contacts.add_argument("--one-way", action="store_true", help="仅列出单向添加联系人（对方加了我但我未加回）")
    p_contacts.add_argument("--unlabeled", action="store_true", help="仅列出无任何标签的联系人（未指定 --groups/--one-way 时默认仅限双向个人好友）")
    p_contacts.add_argument("--query", help="按备注、昵称、微信号或 username 模糊筛选")
    p_contacts.add_argument("--wechat-sort", action="store_true", help="按微信通讯录原生拼音顺序（A–Z → #）排序")
    p_contacts.add_argument("--limit", type=int, default=50, help="文本输出最多显示条数（默认 50）")
    p_contacts.add_argument("--json", action="store_true", help="输出 JSON")
    p_contacts.set_defaults(func=cmd_contacts)

    p_msg = sub.add_parser("messages", help="查看指定联系人/群聊的最近消息")
    p_msg.add_argument("query", help="联系人备注、昵称或 username")
    p_msg.add_argument("--limit", type=int, default=20, help="返回最近 N 条消息（默认 20，0 表示不限）")
    p_msg.add_argument("--since", help="起始日期 YYYY-MM-DD（含）")
    p_msg.add_argument("--json", action="store_true", help="输出 JSON")
    p_msg.add_argument("--images", type=int, default=-1, help="精确解密消息中关联的本地图片（默认 -1 表示全部，0 表示不解图，正数表示最多最近 K 张）")
    p_msg.add_argument("--stickers", type=int, default=-1, help="解析并缓存/下载消息中的表情包（默认 -1 表示全部，0 表示不解析，正数表示最多最近 K 个）")
    p_msg.add_argument("--no-attachments", "--text-only", dest="attachments", action="store_false", help="只输出纯文本消息，不附带本地附件")
    p_msg.set_defaults(attachments=True)
    p_msg.set_defaults(func=cmd_messages)

    p_exp = sub.add_parser("export", help="按标签/群聊/无标签好友/单向联系人/指定会话持久化导出 JSONL 聊天记录")
    p_exp.add_argument("--label", action="append", help="按微信标签导出全部私聊（可重复）")
    p_exp.add_argument("--target", action="append", help="导出指定联系人或群聊（备注/昵称/username，可重复）")
    p_exp.add_argument("--groups-query", help="导出名称或备注包含该关键词的所有群聊")
    p_exp.add_argument("--unlabeled", action="store_true", help="导出全部无标签双向个人好友的私聊")
    p_exp.add_argument("--one-way", action="store_true", help="导出全部单向添加联系人的私聊")
    p_exp.add_argument("--since", help="起始日期 YYYY-MM-DD（含）")
    p_exp.add_argument("--days", type=int, help="仅导出最近 N 天")
    p_exp.add_argument("--out", help="输出 JSONL 文件路径（默认写入 ~/wechat-exports/）")
    p_exp.add_argument("--json", action="store_true", help="输出摘要 JSON")
    p_exp.set_defaults(func=cmd_export)

    p_search = sub.add_parser("search", help="按关键词在指定标签/群聊/无标签好友/单向联系人/会话的实时微信库中搜索消息及上下文")
    p_search.add_argument("query", help="搜索关键词（不区分大小写）")
    p_search.add_argument("--label", action="append", help="按精确标签名筛选私聊（可重复）")
    p_search.add_argument("--target", action="append", help="搜索指定联系人或群聊（备注/昵称/username，可重复）")
    p_search.add_argument("--groups-query", help="搜索名称或备注包含该关键词的所有群聊")
    p_search.add_argument("--unlabeled", action="store_true", help="搜索全部无标签双向个人好友的私聊")
    p_search.add_argument("--one-way", action="store_true", help="搜索全部单向添加联系人的私聊")
    p_search.add_argument("--since", help="起始日期 YYYY-MM-DD（含）")
    p_search.add_argument("--days", type=int, help="仅搜索最近 N 天")
    p_search.add_argument("--only-me", action="store_true", help="仅匹配我发出的消息")
    p_search.add_argument("--context", type=int, default=2, help="每条命中前后附带上下文条数（默认 2）")
    p_search.add_argument("--limit", type=int, default=20, help="最多显示最新 N 条命中（默认 20，0 表示不限）")
    p_search.add_argument("--json", action="store_true", help="输出 JSON")
    p_search.set_defaults(func=cmd_search)

    p_img = sub.add_parser("images", help="解密指定联系人最近的图片")
    p_img.add_argument("query", help="联系人备注、昵称或 username")
    p_img.add_argument("--limit", type=int, default=3, help="解密最近 N 张图（默认 3）")
    p_img.add_argument("--out-dir", help="可选输出目录（默认写入临时缓存目录）")
    p_img.add_argument("--json", action="store_true", help="输出 JSON")
    p_img.set_defaults(func=cmd_images)

    p_stk = sub.add_parser("stickers", help="查看并下载指定联系人/群聊最近的表情包贴图")
    p_stk.add_argument("query", help="联系人备注、昵称或 username")
    p_stk.add_argument("--limit", type=int, default=5, help="查看最近 N 个表情包（默认 5，0 表示不限）")
    p_stk.add_argument("--since", help="起始日期 YYYY-MM-DD（含）")
    p_stk.add_argument("--out-dir", help="可选输出目录（默认写入临时缓存目录 stickers/）")
    p_stk.add_argument("--no-download", action="store_true", help="仅查本地缓存与 emoticon.db 释义，不联网下载")
    p_stk.add_argument("--json", action="store_true", help="输出 JSON")
    p_stk.set_defaults(func=cmd_stickers)

    p_files = sub.add_parser("files", help="定位指定联系人收到的本地文件附件")
    p_files.add_argument("query", help="联系人备注、昵称或 username")
    p_files.add_argument("--limit", type=int, default=20, help="返回最近 N 个文件（默认 20，0 表示不限）")
    p_files.add_argument("--json", action="store_true", help="输出 JSON")
    p_files.set_defaults(func=cmd_files)

    p_inbox = sub.add_parser("inbox", help="按标签、新加好友、群聊一键巡检待回复会话及上下文")
    p_inbox.add_argument("--label", action="append", help="按精确标签名筛选私聊（可重复）")
    p_inbox.add_argument("--groups-query", help="按群名/备注关键词筛选群聊")
    p_inbox.add_argument("--include-new", action="store_true", help="包含近 N 天内无标签的新加好友私聊")
    p_inbox.add_argument("--days", type=int, default=3, help="扫描最近 N 天活跃会话（默认 3）")
    p_inbox.add_argument("--minutes", type=int, help="扫描最近 N 分钟活跃会话（优先于 --days）")
    p_inbox.add_argument("--since", help="起始时间点（优先于 --minutes/--days，支持 HH:MM、YYYY-MM-DD 或 YYYY-MM-DD HH:MM[:SS]）")
    p_inbox.add_argument("--messages", type=int, default=10, help="每个会话附带最近 M 条消息（默认 10）")
    p_inbox.add_argument("--images", type=int, default=-1, help="精确解密消息中关联的本地图片（默认 -1 表示全部，0 表示不解图，正数表示最多最近 K 张）")
    p_inbox.add_argument("--stickers", type=int, default=-1, help="解析并缓存/下载消息中的表情包（默认 -1 表示全部，0 表示不解析，正数表示最多最近 K 个）")
    p_inbox.add_argument("--all", action="store_true", help="输出范围内全部匹配会话（默认仅输出未读或已读未回）")
    p_inbox.add_argument("--json", action="store_true", help="输出 JSON")
    p_inbox.set_defaults(func=cmd_inbox)

    p_clean = sub.add_parser("cleanup", help="清理临时明文数据库与图片缓存")
    p_clean.set_defaults(func=cmd_cleanup)
    return p


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
