from __future__ import annotations

import datetime
import struct
from pathlib import Path

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Padding

import wechat_read as wr


def test_resolve_default_state_dir_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WECHAT_READ_STATE_DIR", raising=False)
    monkeypatch.delenv("WXE_WORKSPACE", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    # Default matches wxextract workspace under XDG_DATA_HOME
    assert wr.resolve_default_state_dir() == tmp_path / "wxextract"

    # WXE_WORKSPACE overrides default
    wxe_ws = tmp_path / "wxe-custom"
    monkeypatch.setenv("WXE_WORKSPACE", str(wxe_ws))
    assert wr.resolve_default_state_dir() == wxe_ws

    # Explicit WECHAT_READ_STATE_DIR wins over WXE_WORKSPACE
    custom = tmp_path / "custom-state"
    monkeypatch.setenv("WECHAT_READ_STATE_DIR", str(custom))
    assert wr.resolve_default_state_dir() == custom


def test_get_db_key_missing_raises_friendly_error() -> None:
    keys = {"contact/contact.db": b"\x11" * 32}
    assert wr.get_db_key(keys, "contact/contact.db") == b"\x11" * 32
    with pytest.raises(SystemExit, match="session/session.db"):
        wr.get_db_key(keys, "session/session.db")


def test_parse_since_ts_formats() -> None:
    ts = wr.parse_since_ts("2026-09-01 12:30:45", None)
    expected = int(datetime.datetime(2026, 9, 1, 12, 30, 45).timestamp())
    assert ts == expected

    ts_date = wr.parse_since_ts("2026-09-01", None)
    assert ts_date == int(datetime.datetime(2026, 9, 1, 0, 0, 0).timestamp())

    ts_time = wr.parse_since_ts("08:15", None)
    assert ts_time == int(datetime.datetime.combine(datetime.date.today(), datetime.time(8, 15)).timestamp())

    with pytest.raises(SystemExit, match="无效的 --since"):
        wr.parse_since_ts("not-a-date", None)


def test_parse_label_ids_protobuf() -> None:
    # Field 30, wire type 2 => tag = (30 << 3) | 2 = 242 => varint bytes: 0xf2, 0x01
    payload = b"1,12,345"
    buf = bytes([0xF2, 0x01, len(payload)]) + payload
    assert wr._parse_label_ids(buf) == [1, 12, 345]
    assert wr._parse_label_ids(b"") == []
    assert wr._parse_label_ids(None) == []


def test_format_message_and_strip_prefix() -> None:
    assert wr.format_message(1, "hello\nworld") == "hello world"
    assert wr.format_message(3, "") == "[图片]"
    assert wr.format_message(10000, "系统提示") == "[系统] 系统提示"

    quote_xml = "<msg><appmsg><title>收到</title><refermsg><content>原消息</content></refermsg></appmsg></msg>"
    assert wr.format_message((57 << 32) | 49, quote_xml) == "[引用: 原消息] 收到"

    file_xml = "<msg><appmsg><title>report.pdf</title></appmsg></msg>"
    assert wr.format_message((6 << 32) | 49, file_xml) == "[卡片/文件 sub=6] report.pdf"

    article_xml = (
        "<msg><appmsg><title>测试文章</title>"
        "<url>https://mp.weixin.qq.com/s?__biz=abc&amp;mid=123#rd</url>"
        "</appmsg></msg>"
    )
    assert (
        wr.format_message((5 << 32) | 49, article_xml)
        == "[卡片/文件 sub=5] 测试文章 | https://mp.weixin.qq.com/s?__biz=abc&mid=123#rd"
    )
    assert wr._parse_appmsg_meta(article_xml, 5)["url"] == "https://mp.weixin.qq.com/s?__biz=abc&mid=123#rd"

    cdata_xml = "<msg><appmsg><title><![CDATA[CDATA 标题]]></title><url><![CDATA[https://example.com/a?x=1&y=2]]></url></appmsg></msg>"
    assert wr.format_message((5 << 32) | 49, cdata_xml) == "[卡片/文件 sub=5] CDATA 标题 | https://example.com/a?x=1&y=2"

    finder_xml = (
        "<msg><appmsg><title>当前版本不支持展示该内容，请升级至最新版本。</title>"
        "<url>https://support.weixin.qq.com/security/readtemplate?t=w_security_center_website/upgrade</url>"
        "<finderFeed><nickname>测试号主</nickname><desc>第一行\n第二行</desc></finderFeed>"
        "</appmsg></msg>"
    )
    assert wr.format_message((51 << 32) | 49, finder_xml) == "[视频号] 测试号主: 第一行 第二行"
    assert wr._parse_appmsg_meta(finder_xml, 51)["url"] == ""

    assert wr.strip_group_sender_prefix(True, False, "wxid_abc", "wxid_abc:\nhello") == "hello"
    assert wr.strip_group_sender_prefix(True, True, "wxid_me", "wxid_me:\nhello") == "wxid_me:\nhello"


def test_decrypt_v2_image_roundtrip(tmp_path: Path) -> None:
    aes_key = bytes.fromhex("00112233445566778899aabbccddeeff")
    xor_key = 0x5A
    plain_head = b"\x89PNG\r\n\x1a\n" + b"A" * 20
    plain_mid = b"MIDDLE_RAW_BYTES"
    plain_tail = b"TAIL_BYTES"

    cipher = AES.new(aes_key, AES.MODE_ECB)
    enc_head = cipher.encrypt(Padding.pad(plain_head, AES.block_size))
    enc_tail = bytes(b ^ xor_key for b in plain_tail)

    dat = wr.V2_MAGIC + struct.pack("<LL", len(plain_head), len(plain_tail)) + b"\x00" + enc_head + plain_mid + enc_tail
    dat_file = tmp_path / "sample.dat"
    dat_file.write_bytes(dat)

    decrypted, ext = wr.decrypt_v2_image(dat_file, aes_key, xor_key)
    assert ext == "png"
    assert decrypted == plain_head + plain_mid + plain_tail

    bad_file = tmp_path / "bad.dat"
    bad_file.write_bytes(b"not-v2-magic")
    with pytest.raises(ValueError, match="非 V2 图片格式"):
        wr.decrypt_v2_image(bad_file, aes_key, xor_key)


def test_wechat_sort_key_ordering() -> None:
    contacts = [
        {"remark": "", "nick_name": "999", "display": "999", "remark_quan_pin": "", "remark_pin_yin_initial": "", "quan_pin": "999", "pin_yin_initial": ""},
        {"remark": "Bob", "nick_name": "b", "display": "Bob", "remark_quan_pin": "Bob", "remark_pin_yin_initial": "B", "quan_pin": "b", "pin_yin_initial": "B"},
        {"remark": "Alice", "nick_name": "a", "display": "Alice", "remark_quan_pin": "Alice", "remark_pin_yin_initial": "A", "quan_pin": "a", "pin_yin_initial": "A"},
    ]
    ordered = [c["display"] for c in sorted(contacts, key=wr.wechat_sort_key)]
    assert ordered == ["Alice", "Bob", "999"]


def test_select_conversations_filters() -> None:
    labels = {1: "VIP"}
    contacts = {
        "wxid_vip": {"username": "wxid_vip", "remark": "Alice", "nick_name": "A", "alias": "alice", "display": "Alice", "label_ids": [1], "relation": "friend"},
        "wxid_plain": {"username": "wxid_plain", "remark": "", "nick_name": "Bob", "alias": "", "display": "Bob", "label_ids": [], "relation": "friend"},
        "wxid_oneway": {"username": "wxid_oneway", "remark": "", "nick_name": "Carl", "alias": "", "display": "Carl", "label_ids": [], "relation": "one_way"},
        "123456@chatroom": {"username": "123456@chatroom", "remark": "Product Group", "nick_name": "", "alias": "", "display": "Product Group", "label_ids": [], "relation": "group"},
    }
    selected = wr._select_conversations(
        contacts,
        labels,
        label_names=["VIP"],
        unlabeled=True,
        one_way=True,
        targets=None,
        groups_query="product",
    )
    assert set(selected.keys()) == {"wxid_vip", "wxid_plain", "wxid_oneway", "123456@chatroom"}

    with pytest.raises(SystemExit, match="未找到微信标签"):
        wr._select_conversations(
            contacts,
            labels,
            label_names=["Missing"],
            unlabeled=False,
            one_way=False,
            targets=None,
            groups_query=None,
        )


def test_bind_message_images_and_format_line(tmp_path: Path) -> None:
    username = "wxid_alice"
    conv_hash = wr.hashlib.md5(username.encode()).hexdigest()
    img_dir = tmp_path / "account" / "msg" / "attach" / conv_hash / "2026-12" / "Img"
    img_dir.mkdir(parents=True)

    aes_key = bytes.fromhex("00112233445566778899aabbccddeeff")
    xor_key = 0x5A
    plain_head = b"\x89PNG\r\n\x1a\n" + b"B" * 20
    cipher = AES.new(aes_key, AES.MODE_ECB)
    enc_head = cipher.encrypt(Padding.pad(plain_head, AES.block_size))
    enc_tail = bytes(b ^ xor_key for b in b"TAIL")
    dat = wr.V2_MAGIC + struct.pack("<LL", len(plain_head), 4) + b"\x00" + enc_head + enc_tail

    img_hash = "a" * 32
    (img_dir / f"{img_hash}.dat").write_bytes(dat)

    cache_dir = tmp_path / "cache"
    missing_key = tmp_path / "missing_image_key.json"
    msgs_no_key = [
        {"time": "2026-12-18 10:00:00", "sender": "Alice", "type": 3, "text": "[图片]", "image_hash": img_hash},
    ]
    assert wr._bind_message_images(tmp_path / "account", cache_dir, missing_key, username, msgs_no_key, -1) == []
    assert msgs_no_key[0]["image"]["status"] == "no_key"
    assert "(缺少 image_key.json 未解密)" in wr._format_msg_line(msgs_no_key[0])

    key_file = tmp_path / "image_key.json"
    key_file.write_text('{"aes_key_hex": "00112233445566778899aabbccddeeff", "xor_key": 90}', encoding="utf-8")
    msgs = [
        {"time": "2026-12-18 10:00:00", "sender": "Alice", "type": 3, "text": "[图片]", "image_hash": img_hash},
        {"time": "2026-12-18 10:01:00", "sender": "Alice", "type": 3, "text": "[图片]", "image_hash": "b" * 32},
        {"time": "2026-12-18 10:02:00", "sender": "Alice", "type": 3, "text": "[图片]"},
    ]
    resolved = wr._bind_message_images(tmp_path / "account", cache_dir, key_file, username, msgs, -1)
    assert len(resolved) == 1
    assert msgs[0]["image"]["status"] == "ok"
    assert msgs[1]["image"]["status"] == "missing"
    assert msgs[2]["image"]["status"] == "unlinked"
    assert " -> " in wr._format_msg_line(msgs[0])
    assert "(本地未落盘)" in wr._format_msg_line(msgs[1])


def test_parse_emoji_xml_and_decrypt_encrypted_sticker() -> None:
    xml = (
        '<msg><emoji md5="347232321FADAC102DFA50428011AE5A" '
        'cdnurl="http://example.com/a?x=1&amp;y=2" '
        'encrypturl="http://example.com/enc" '
        'aeskey="00112233445566778899AABBCCDDEEFF" '
        'desc="转人工" /></msg>'
    )
    meta = wr._parse_emoji_xml(xml)
    assert meta["md5"] == "347232321fadac102dfa50428011ae5a"
    assert meta["cdnurl"] == "http://example.com/a?x=1&y=2"
    assert meta["aeskey"] == "00112233445566778899aabbccddeeff"
    assert meta["desc"] == "转人工"

    # Malformed XML falls back to regex parsing
    broken = '<emoji md5="ABCDEF0123456789ABCDEF0123456789" cdnurl="http://x/1&amp;2">'
    meta2 = wr._parse_emoji_xml(broken)
    assert meta2["md5"] == "abcdef0123456789abcdef0123456789"
    assert meta2["cdnurl"] == "http://x/1&2"

    # AES-128-CBC encrypted sticker roundtrip
    aes_hex = "00112233445566778899aabbccddeeff"
    key = bytes.fromhex(aes_hex)
    plain = b"\x89PNG\r\n\x1a\n" + b"STICKER_PAYLOAD"
    enc = AES.new(key, AES.MODE_CBC, key).encrypt(Padding.pad(plain, AES.block_size))
    assert wr._decrypt_encrypted_sticker(enc, aes_hex) == plain


def test_bind_message_stickers_and_format_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_dir = tmp_path / "cache"
    stickers_dir = cache_dir / "stickers"
    stickers_dir.mkdir(parents=True)

    # 1. Pre-cached sticker
    md5_cached = "1" * 32
    cached_gif = stickers_dir / f"{md5_cached}.gif"
    cached_gif.write_bytes(b"GIF89a\x01\x00\x01\x00")

    # 2. Downloaded via cdnurl
    md5_cdn = "2" * 32
    # 3. Downloaded via encrypturl + aeskey
    md5_enc = "3" * 32
    aes_hex = "00112233445566778899aabbccddeeff"
    key = bytes.fromhex(aes_hex)
    plain_png = b"\x89PNG\r\n\x1a\n" + b"PNGDATA"
    enc_blob = AES.new(key, AES.MODE_CBC, key).encrypt(Padding.pad(plain_png, AES.block_size))

    # 4. Missing URL
    md5_nourl = "4" * 32

    def fake_fetch(url: str, timeout: float = 6.0) -> bytes:
        if "cdn" in url:
            return b"GIF89aFAKEGIF"
        if "enc" in url:
            return enc_blob
        raise OSError("unexpected url")

    monkeypatch.setattr(wr, "_fetch_url_bytes", fake_fetch)

    msgs = [
        {"time": "2026-12-25 13:13:37", "sender": "Alice", "type": 47, "text": "[表情包]", "sticker_md5": md5_cached, "_sticker_meta": {"md5": md5_cached, "desc": "转人工"}},
        {"time": "2026-12-25 13:13:38", "sender": "Alice", "type": 47, "text": "[表情包]", "sticker_md5": md5_cdn, "_sticker_meta": {"md5": md5_cdn, "cdnurl": "http://example.com/cdn"}},
        {"time": "2026-12-25 13:13:39", "sender": "Alice", "type": 47, "text": "[表情包]", "sticker_md5": md5_enc, "_sticker_meta": {"md5": md5_enc, "encrypturl": "http://example.com/enc", "aeskey": aes_hex}},
        {"time": "2026-12-25 13:13:40", "sender": "Alice", "type": 47, "text": "[表情包]", "sticker_md5": md5_nourl, "_sticker_meta": {"md5": md5_nourl}},
    ]
    resolved = wr._bind_message_stickers(tmp_path, {}, cache_dir, msgs, -1)
    assert len(resolved) == 3
    assert all("_sticker_meta" not in m for m in msgs)

    assert msgs[0]["sticker"]["status"] == "ok"
    assert msgs[0]["sticker"]["cached"] is True
    assert msgs[0]["sticker"]["caption"] == "转人工"
    line0 = wr._format_msg_line(msgs[0])
    assert "[转人工]" in line0 and str(cached_gif) in line0

    assert msgs[1]["sticker"]["status"] == "ok"
    assert msgs[1]["sticker"]["ext"] == "gif"
    assert Path(msgs[1]["sticker"]["path"]).read_bytes() == b"GIF89aFAKEGIF"

    assert msgs[2]["sticker"]["status"] == "ok"
    assert msgs[2]["sticker"]["ext"] == "png"
    assert Path(msgs[2]["sticker"]["path"]).read_bytes() == plain_png

    assert msgs[3]["sticker"]["status"] == "no_url"
    assert "(无表情包下载链接)" in wr._format_msg_line(msgs[3])

    # Offline / download=False mode
    md5_off = "5" * 32
    msgs_off = [
        {"time": "2026-12-25 13:14:00", "sender": "Alice", "type": 47, "text": "[表情包]", "sticker_md5": md5_off, "_sticker_meta": {"md5": md5_off, "cdnurl": "http://example.com/cdn"}},
    ]
    assert wr._bind_message_stickers(tmp_path, {}, cache_dir, msgs_off, -1, download=False) == []
    assert msgs_off[0]["sticker"]["status"] == "not_downloaded"
    assert "(表情包未下载)" in wr._format_msg_line(msgs_off[0])


