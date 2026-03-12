#!/usr/bin/env python3
import argparse
import base64
import glob
import json
import os
import plistlib
import re
import struct
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional


def align4(n: int) -> int:
    return (n + 3) & ~3


class PickleReader:
    def __init__(self, data: bytes, start: int = 0, end: Optional[int] = None):
        self.data = data
        self.off = start
        self.end = len(data) if end is None else end

    def _need(self, n: int):
        if self.off + n > self.end:
            raise ValueError(f"pickle: need {n} bytes at {self.off}, end {self.end}")

    def read_int32(self) -> int:
        self._need(4)
        v = struct.unpack_from('<i', self.data, self.off)[0]
        self.off += 4
        return v

    def read_uint32(self) -> int:
        self._need(4)
        v = struct.unpack_from('<I', self.data, self.off)[0]
        self.off += 4
        return v

    def read_bytes(self, n: int) -> bytes:
        self._need(n)
        b = self.data[self.off:self.off + n]
        self.off += n
        return b

    def align(self):
        self.off = min(align4(self.off), self.end)

    def remaining(self) -> int:
        return max(0, self.end - self.off)


def try_parse_chromium_custom_data_pickle(data: bytes, mode: str):
    """Attempt to parse Chromium ui::Clipboard custom data.

    Heuristic: base::Pickle header is uint32 payload_size, then payload.
    Payload commonly: int32 count, then repeated (string type, string data).
    mode in {"utf16", "utf8"}
    """
    if len(data) < 8:
        return None

    # base::Pickle: first 4 bytes = payload size.
    payload_size = struct.unpack_from('<I', data, 0)[0]
    if 0 < payload_size <= len(data) - 4:
        end = 4 + payload_size
        start = 4
    else:
        # fallback: treat entire buffer as payload
        start = 0
        end = len(data)

    r = PickleReader(data, start=start, end=end)
    count = r.read_int32()
    if count < 0 or count > 10_000:
        return None

    out = {}
    for _ in range(count):
        if mode == "utf16":
            n1 = r.read_int32()
            if n1 < 0 or n1 > 10_000_000:
                return None
            b1 = r.read_bytes(n1 * 2)
            t = b1.decode('utf-16le', errors='replace')
            r.align()

            n2 = r.read_int32()
            if n2 < 0 or n2 > 200_000_000:
                return None
            b2 = r.read_bytes(n2 * 2)
            v = b2.decode('utf-16le', errors='replace')
            r.align()
        elif mode == "utf8":
            n1 = r.read_int32()
            if n1 < 0 or n1 > 200_000_000:
                return None
            b1 = r.read_bytes(n1)
            t = b1.decode('utf-8', errors='replace')
            r.align()

            n2 = r.read_int32()
            if n2 < 0 or n2 > 200_000_000:
                return None
            b2 = r.read_bytes(n2)
            v = b2.decode('utf-8', errors='replace')
            r.align()
        else:
            raise ValueError("unknown mode")

        # basic sanity: type should be short-ish
        if len(t) > 4096:
            return None
        out[t] = v

    # Heuristic: key names often look like MIME-ish or custom types.
    if not out:
        return None
    return {
        "format": "chromium_base_pickle",
        "mode": mode,
        "count": count,
        "pairs": out,
        "bytes_total": len(data),
        "bytes_used": end,
        "header_payload_size": payload_size,
        "parsed_from": {"start": start, "end": end},
    }


def parse_chromium_custom_data(data: bytes):
    # Some apps may put CFPropertyList here.
    if data.startswith(b"bplist00") or data.lstrip().startswith(b"<?xml"):
        try:
            obj = plistlib.loads(data)
            return {"format": "plist", "object": obj}
        except Exception:
            pass

    # Try pickle variants.
    cand = []
    for mode in ("utf16", "utf8"):
        try:
            parsed = try_parse_chromium_custom_data_pickle(data, mode=mode)
            if parsed:
                # score based on key plausibility
                keys = list(parsed["pairs"].keys())
                score = sum(1 for k in keys if any(x in k.lower() for x in ["text/", "chrom", "notion", "web", "html", "rtf"]))
                cand.append((score, parsed))
        except Exception:
            continue
    if cand:
        cand.sort(key=lambda x: x[0], reverse=True)
        return cand[0][1]

    return {"format": "unknown", "note": "未识别为 plist 或 Chromium base::Pickle"}


def parse_webarchive(data: bytes):
    obj = plistlib.loads(data)
    summary = {
        "keys": sorted(list(obj.keys())) if isinstance(obj, dict) else None,
        "main": {},
        "subresource_count": 0,
        "subresource_mime": Counter(),
    }
    if isinstance(obj, dict):
        main = obj.get("WebMainResource")
        if isinstance(main, dict):
            summary["main"] = {
                "mime": main.get("WebResourceMIMEType"),
                "url": main.get("WebResourceURL"),
                "text_encoding": main.get("WebResourceTextEncodingName"),
                "data_len": len(main.get("WebResourceData") or b""),
            }
        subs = obj.get("WebSubresources")
        if isinstance(subs, list):
            summary["subresource_count"] = len(subs)
            for s in subs:
                if isinstance(s, dict):
                    mime = s.get("WebResourceMIMEType")
                    if mime:
                        summary["subresource_mime"][mime] += 1
    summary["subresource_mime"] = dict(summary["subresource_mime"].most_common(30))
    return obj, summary


class FeatureHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tag_count = Counter()
        self.class_count = Counter()
        self.data_attr_count = Counter()
        self.style_hints = Counter()
        self.interesting_nodes = []

    def handle_starttag(self, tag, attrs):
        self.tag_count[tag] += 1
        attrs_dict = dict(attrs)

        cls = attrs_dict.get("class")
        if cls:
            for c in re.split(r"\s+", cls.strip()):
                if c:
                    self.class_count[c] += 1

        for k in attrs_dict.keys():
            if k.startswith("data-"):
                self.data_attr_count[k] += 1

        style = attrs_dict.get("style")
        if style:
            s = style.lower()
            if "display:flex" in s or "display: flex" in s:
                self.style_hints["display:flex"] += 1
            if "grid" in s:
                self.style_hints["grid"] += 1
            if "column" in s:
                self.style_hints["column"] += 1
            if "border-left" in s:
                self.style_hints["border-left"] += 1
            if "background" in s:
                self.style_hints["background"] += 1

        if tag in {"pre", "code", "blockquote", "details", "summary", "ul", "ol", "li", "table", "td", "th"}:
            self.interesting_nodes.append({"tag": tag, "attrs": {k: v for k, v in attrs if k in {"class", "style", "data-block-id", "data-type", "data-testid"}}})


def analyze_html_text(text: str):
    p = FeatureHTMLParser()
    p.feed(text)
    return {
        "tag_count": dict(p.tag_count.most_common(60)),
        "class_count": dict(p.class_count.most_common(80)),
        "data_attr_count": dict(p.data_attr_count.most_common(80)),
        "style_hints": dict(p.style_hints.most_common(30)),
        "interesting_nodes_sample": p.interesting_nodes[:60],
    }


def run_textutil_extract_txt(rtf_path: Path, out_path: Path) -> tuple[bool, str]:
    # macOS built-in `textutil` is the simplest robust RTF extractor.
    try:
        proc = subprocess.run(
            ["/usr/bin/textutil", "-convert", "txt", "-stdout", str(rtf_path)],
            check=False,
            capture_output=True,
        )
        if proc.returncode != 0:
            return False, proc.stderr.decode('utf-8', errors='replace')
        out_path.write_bytes(proc.stdout)
        return True, "ok"
    except Exception as e:
        return False, str(e)


def append_report(report_path: Path, md: str):
    with report_path.open("a", encoding="utf-8") as f:
        f.write(md)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="clipboard_dump.swift 产生的 OUT_DIR")
    ap.add_argument("--compare", default=None, help="对比另一个 OUT_DIR（生成 COMPARE.md）")
    args = ap.parse_args()

    out_root = Path(args.out).resolve()
    raw_dir = out_root / "raw"
    decoded_dir = out_root / "decoded"
    parsed_dir = out_root / "parsed"
    parsed_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_root / "REPORT.md"

    # --- HTML analysis ---
    html_files = sorted(decoded_dir.glob("*public.html*.html"))
    html_features = {}
    for f in html_files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = f.read_bytes().decode("utf-8", errors="replace")
        html_features[f.name] = analyze_html_text(text)
    (parsed_dir / "html_features.json").write_text(json.dumps(html_features, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")

    # --- Plain text quick scan ---
    plain_files = sorted(decoded_dir.glob("*public.utf8-plain-text*.txt")) + sorted(decoded_dir.glob("*public.text*.txt"))
    plain_samples = {}
    for f in plain_files:
        t = f.read_text(encoding="utf-8", errors="replace")
        plain_samples[f.name] = {
            "len": len(t),
            "lines": t.count("\n") + 1,
            "head": t[:800],
        }
    (parsed_dir / "plain_text_samples.json").write_text(json.dumps(plain_samples, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")

    # --- RTF extraction ---
    rtf_raw_files = sorted(raw_dir.glob("*public.rtf*.rtf"))
    rtf_out_dir = parsed_dir / "rtf_text"
    rtf_out_dir.mkdir(parents=True, exist_ok=True)
    rtf_results = []
    for f in rtf_raw_files:
        out_txt = rtf_out_dir / (f.stem + ".txt")
        ok, msg = run_textutil_extract_txt(f, out_txt)
        rtf_results.append({"file": f.name, "ok": ok, "msg": msg, "out": str(out_txt.relative_to(out_root)) if ok else None})
    (parsed_dir / "rtf_extract.json").write_text(json.dumps(rtf_results, ensure_ascii=False, indent=2), encoding="utf-8")

    # --- WebArchive parse ---
    webarchive_files = sorted(raw_dir.glob("*com.apple.webarchive*.webarchive"))
    web_summaries = {}
    web_extract_dir = parsed_dir / "webarchive"
    web_extract_dir.mkdir(parents=True, exist_ok=True)
    for f in webarchive_files:
        data = f.read_bytes()
        try:
            obj, summary = parse_webarchive(data)
            web_summaries[f.name] = summary
            # Extract main resource if present.
            main = obj.get("WebMainResource") if isinstance(obj, dict) else None
            if isinstance(main, dict):
                main_data = main.get("WebResourceData")
                if isinstance(main_data, (bytes, bytearray)) and main_data:
                    mime = (main.get("WebResourceMIMEType") or "").lower()
                    if "html" in mime:
                        try:
                            html = main_data.decode("utf-8", errors="replace")
                            (web_extract_dir / (f.stem + "_main.html")).write_text(html, encoding="utf-8")
                        except Exception:
                            (web_extract_dir / (f.stem + "_main.bin")).write_bytes(main_data)
                    else:
                        (web_extract_dir / (f.stem + "_main.bin")).write_bytes(main_data)
        except Exception as e:
            web_summaries[f.name] = {"error": str(e)}
    (parsed_dir / "webarchive_summary.json").write_text(json.dumps(web_summaries, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")

    # --- Chromium custom data parse ---
    chromium_files = sorted(raw_dir.glob("*org.chromium.web-custom-data*.bin"))
    chromium_parsed = {}
    for f in chromium_files:
        data = f.read_bytes()
        chromium_parsed[f.name] = parse_chromium_custom_data(data)
    (parsed_dir / "chromium_custom_data.json").write_text(json.dumps(chromium_parsed, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")

    # --- Notion private payload (inside Chromium custom data) ---
    notion_summary = {
        "files": {},
        "block_type_count": Counter(),
        "callout_formats": [],
        "column_ratios": [],
        "detected_notion_keys": [],
    }

    def walk_values(obj):
        """Yield dicts that look like Notion 'value' blocks."""
        if isinstance(obj, dict):
            if "value" in obj and isinstance(obj.get("value"), dict) and "type" in obj["value"]:
                yield obj["value"]
            for v in obj.values():
                yield from walk_values(v)
        elif isinstance(obj, list):
            for v in obj:
                yield from walk_values(v)

    for fname, parsed in chromium_parsed.items():
        if not isinstance(parsed, dict) or parsed.get("format") != "chromium_base_pickle":
            continue
        pairs = parsed.get("pairs") or {}
        notion_keys = [k for k in pairs.keys() if "notion" in k.lower()]
        notion_summary["detected_notion_keys"].extend(notion_keys)
        file_info = {"notion_keys": notion_keys, "blocks": [], "errors": []}

        for k in notion_keys:
            v = pairs.get(k)
            if not isinstance(v, str):
                continue
            if "_notion-blocks" in k:
                try:
                    payload = json.loads(v)
                    # Pull out block "value" dicts.
                    values = list(walk_values(payload))
                    for val in values:
                        btype = val.get("type")
                        if btype:
                            notion_summary["block_type_count"][btype] += 1
                        # Capture some structured formats
                        if btype == "callout":
                            fmt = val.get("format") or {}
                            if isinstance(fmt, dict):
                                notion_summary["callout_formats"].append({
                                    "page_icon": fmt.get("page_icon"),
                                    "block_color": fmt.get("block_color"),
                                    "callout_version": fmt.get("callout_version"),
                                })
                        if btype == "column" and isinstance(val.get("format"), dict):
                            r = val["format"].get("column_ratio")
                            if isinstance(r, (int, float)):
                                notion_summary["column_ratios"].append(r)

                        # Small per-block record
                        rec = {
                            "id": val.get("id"),
                            "type": btype,
                            "parent_table": val.get("parent_table"),
                            "parent_id": val.get("parent_id"),
                        }
                        # Try extracting title text for quick diffing vs HTML/plain
                        props = val.get("properties")
                        if isinstance(props, dict) and isinstance(props.get("title"), list):
                            # Notion rich-text: [["text"], ["bold", [["b"]]]]...
                            parts = []
                            for seg in props["title"]:
                                if isinstance(seg, list) and seg and isinstance(seg[0], str):
                                    parts.append(seg[0])
                            if parts:
                                rec["title_plain"] = "".join(parts)
                        file_info["blocks"].append(rec)
                    file_info["blocks_count"] = len(values)
                except Exception as e:
                    file_info["errors"].append({"key": k, "error": str(e)})
        notion_summary["files"][fname] = file_info

    notion_summary["detected_notion_keys"] = sorted(list(dict.fromkeys(notion_summary["detected_notion_keys"])))
    notion_summary["block_type_count"] = dict(notion_summary["block_type_count"].most_common())
    (parsed_dir / "notion_blocks_summary.json").write_text(json.dumps(notion_summary, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")

    # --- Feishu/Lark docx/record payload (inside Chromium custom data) ---
    lark_summary = {
        "files": {},
        "root_snapshot_types": [],
        "block_type_count": Counter(),
        "has_grid": 0,
        "has_callout": 0,
        "has_quote_container": 0,
        "docx_keys": [],
    }

    for fname, parsed in chromium_parsed.items():
        if not isinstance(parsed, dict) or parsed.get("format") != "chromium_base_pickle":
            continue
        pairs = parsed.get("pairs") or {}
        docx_keys = [k for k in pairs.keys() if k.lower().startswith("docx/")]
        if docx_keys:
            lark_summary["docx_keys"].extend(docx_keys)
        finfo = {"docx_keys": docx_keys, "errors": [], "record_count": None}
        if "docx/record" in pairs and isinstance(pairs.get("docx/record"), str):
            try:
                obj = json.loads(pairs["docx/record"])
                rec_map = obj.get("recordMap") if isinstance(obj, dict) else None
                if isinstance(rec_map, dict):
                    finfo["record_count"] = len(rec_map)
                    for rid, rv in rec_map.items():
                        snap = (rv or {}).get("snapshot") if isinstance(rv, dict) else None
                        if isinstance(snap, dict):
                            t = snap.get("type")
                            if isinstance(t, str):
                                lark_summary["block_type_count"][t] += 1
                                if t == "grid":
                                    lark_summary["has_grid"] += 1
                                if t == "callout":
                                    lark_summary["has_callout"] += 1
                                if t == "quote_container":
                                    lark_summary["has_quote_container"] += 1
                root_id = obj.get("rootId") if isinstance(obj, dict) else None
                if isinstance(root_id, str) and isinstance(rec_map, dict):
                    root = rec_map.get(root_id)
                    if isinstance(root, dict) and isinstance(root.get("snapshot"), dict):
                        rt = root["snapshot"].get("type")
                        if isinstance(rt, str):
                            lark_summary["root_snapshot_types"].append(rt)
            except Exception as e:
                finfo["errors"].append(str(e))
        lark_summary["files"][fname] = finfo

    lark_summary["docx_keys"] = sorted(list(dict.fromkeys(lark_summary["docx_keys"])))
    lark_summary["root_snapshot_types"] = sorted(list(dict.fromkeys(lark_summary["root_snapshot_types"])))
    lark_summary["block_type_count"] = dict(lark_summary["block_type_count"].most_common())
    (parsed_dir / "lark_docx_record_summary.json").write_text(json.dumps(lark_summary, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")

    # --- Build human report additions ---
    report_text = report_path.read_text(encoding="utf-8", errors="replace") if report_path.exists() else ""

    parts = []

    if "## Step 2：结构化解析（关键格式）" not in report_text:
        md2 = "\n## Step 2：结构化解析（关键格式）\n\n"

        md2 += "### public.html\n\n"
        md2 += f"- 解析文件数：{len(html_files)}（详见 `parsed/html_features.json`）\n"
        # Aggregate tag counts across all html files
        agg_tags = Counter()
        agg_styles = Counter()
        for v in html_features.values():
            agg_tags.update(v.get("tag_count", {}))
            agg_styles.update(v.get("style_hints", {}))
        if agg_tags:
            top_tags = ", ".join([f"`{k}`={agg_tags[k]}" for k in list(dict(agg_tags.most_common(12)).keys())])
            md2 += f"- 常见标签（top12）：{top_tags}\n"
        if agg_styles:
            top_styles = ", ".join([f"`{k}`={agg_styles[k]}" for k in list(dict(agg_styles.most_common(10)).keys())])
            md2 += f"- 常见 inline style 线索（top10）：{top_styles}\n"
        md2 += "\n"

        md2 += "### public.rtf\n\n"
        md2 += f"- RTF 文件数：{len(rtf_raw_files)}（提取结果见 `parsed/rtf_extract.json`）\n"
        ok_cnt = sum(1 for r in rtf_results if r["ok"])
        md2 += f"- textutil 提取成功：{ok_cnt}/{len(rtf_results)}（输出在 `parsed/rtf_text/`）\n\n"

        md2 += "### com.apple.webarchive\n\n"
        md2 += f"- WebArchive 文件数：{len(webarchive_files)}（摘要见 `parsed/webarchive_summary.json`）\n"
        if webarchive_files:
            # show first summary
            first = web_summaries.get(webarchive_files[0].name)
            if isinstance(first, dict) and "main" in first:
                md2 += f"- 示例 main resource：mime=`{first['main'].get('mime')}` data_len={first['main'].get('data_len')}\n"
        md2 += "\n"

        md2 += "### org.chromium.web-custom-data\n\n"
        md2 += f"- 文件数：{len(chromium_files)}（解析结果见 `parsed/chromium_custom_data.json`）\n"
        # highlight parsed keys if any
        keys_preview = []
        for obj in chromium_parsed.values():
            if isinstance(obj, dict) and obj.get("format") == "chromium_base_pickle":
                keys_preview.extend(list(obj.get("pairs", {}).keys())[:20])
        if keys_preview:
            uniq = []
            for k in keys_preview:
                if k not in uniq:
                    uniq.append(k)
            md2 += "- 解析出的 key 预览（去重前 20）：" + ", ".join([f"`{k}`" for k in uniq[:20]]) + "\n"
        else:
            md2 += "- 未能稳定解析出 key/data 对；可能是非 Pickle 格式或需要不同的字符串编码策略\n"
        md2 += "\n"

        parts.append(md2)

    # Notion section only when we actually found notion keys
    if notion_summary["detected_notion_keys"] and "## Step 3：Notion 私有块数据解析" not in report_text:
        md3 = "\n## Step 3：Notion 私有块数据解析\n\n"
        md3 += "- 数据来源：`org.chromium.web-custom-data`（Chromium base::Pickle 自定义键值对）\n"
        md3 += "- 摘要文件：`parsed/notion_blocks_summary.json`\n"
        if notion_summary["detected_notion_keys"]:
            md3 += "- 检测到的 Notion key：" + ", ".join([f"`{k}`" for k in notion_summary["detected_notion_keys"]]) + "\n"
        if notion_summary["block_type_count"]:
            top_types = list(notion_summary["block_type_count"].items())[:25]
            md3 += "- block.type 计数（top25）：" + ", ".join([f"`{k}`={v}" for k, v in top_types]) + "\n"
        if notion_summary["callout_formats"]:
            ex = notion_summary["callout_formats"][0]
            md3 += f"- callout.format 示例：page_icon=`{ex.get('page_icon')}` block_color=`{ex.get('block_color')}` callout_version={ex.get('callout_version')}\n"
        if notion_summary["column_ratios"]:
            md3 += "- column.format.column_ratio 示例：" + ", ".join([str(x) for x in notion_summary["column_ratios"][:6]]) + "\n"
        md3 += "\n"
        parts.append(md3)

    if lark_summary["docx_keys"] and "## Step 3：飞书 Doc 私有数据解析" not in report_text:
        md3b = "\n## Step 3：飞书 Doc 私有数据解析\n\n"
        md3b += "- 数据来源：`org.chromium.web-custom-data` 的 `docx/*` 键（本次命中 `docx/record`）\n"
        md3b += "- 摘要文件：`parsed/lark_docx_record_summary.json`\n"
        md3b += "- 检测到的 docx key：" + ", ".join([f"`{k}`" for k in lark_summary["docx_keys"]]) + "\n"
        if lark_summary["root_snapshot_types"]:
            md3b += "- root snapshot.type：" + ", ".join([f"`{t}`" for t in lark_summary["root_snapshot_types"]]) + "\n"
        if lark_summary["block_type_count"]:
            top_types = list(lark_summary["block_type_count"].items())[:25]
            md3b += "- snapshot.type 计数（top25）：" + ", ".join([f"`{k}`={v}" for k, v in top_types]) + "\n"
        md3b += f"- grid/callout/quote_container 命中次数：grid={lark_summary['has_grid']} callout={lark_summary['has_callout']} quote_container={lark_summary['has_quote_container']}\n"
        md3b += "\n"
        parts.append(md3b)

    if "## Step 4：样式可移植性结论" not in report_text:
        md4 = "\n## Step 4：样式可移植性结论（基于本次采样）\n\n"
        md4 += "- plain text：更像 Markdown 文本；能保留标题/列表/引用/行内样式的‘语义’，但复杂布局（columns）会被拍平成顺序文本\n"
        md4 += "- public.html：能保留基础富文本标签（如 `strong`/`em`/`a`/`code`/`blockquote`/`ul`/`ol`），但 Notion 的 callout/columns 在本样本里并未以真实 HTML 结构保留（callout 以转义的 `<aside>` 文本出现）\n"
        md4 += "- org.chromium.web-custom-data：包含 Notion 私有 JSON（如 `text/_notion-blocks-v3-production`），可完整描述 block 树、block.type、format（如 callout 的 icon/color、column_ratio 等），是跨应用“高保真粘贴”的关键\n"
        md4 += "- com.apple.webarchive/public.rtf：本次剪切板未出现；若从 Notion 原生 App 或 Safari 复制，可能会出现并携带更丰富的资源/样式（需要重新采样验证）\n\n"
        parts.append(md4)

    if parts:
        append_report(report_path, "".join(parts))

    # --- Compare with another dump (types + chromium keys) ---
    if args.compare:
        other = Path(args.compare).resolve()
        other_manifest = other / "manifest.json"
        this_manifest = out_root / "manifest.json"
        compare_md = "# 剪切板采样对比\n\n"
        compare_md += f"- A：`{other}`\n"
        compare_md += f"- B：`{out_root}`\n\n"

        def load_types(manifest_path: Path):
            try:
                obj = json.loads(manifest_path.read_text(encoding="utf-8"))
                return set(obj.get("types") or [])
            except Exception:
                return set()

        a_types = load_types(other_manifest)
        b_types = load_types(this_manifest)
        compare_md += "## types 差异\n\n"
        compare_md += f"- A types 数：{len(a_types)}\n"
        compare_md += f"- B types 数：{len(b_types)}\n"
        compare_md += "- 仅 A：" + ", ".join([f"`{t}`" for t in sorted(a_types - b_types)]) + "\n"
        compare_md += "- 仅 B：" + ", ".join([f"`{t}`" for t in sorted(b_types - a_types)]) + "\n"
        compare_md += "- 交集：" + ", ".join([f"`{t}`" for t in sorted(a_types & b_types)]) + "\n\n"

        def load_chromium_keys(out_dir: Path):
            p = out_dir / "parsed" / "chromium_custom_data.json"
            if not p.exists():
                return set(), {}
            obj = json.loads(p.read_text(encoding="utf-8"))
            keys = set()
            by_file = {}
            for fname, v in obj.items():
                pairs = (v or {}).get("pairs") if isinstance(v, dict) else None
                if isinstance(pairs, dict):
                    ks = set(pairs.keys())
                    keys |= ks
                    by_file[fname] = sorted(list(ks))
            return keys, by_file

        a_keys, _ = load_chromium_keys(other)
        b_keys, _ = load_chromium_keys(out_root)
        compare_md += "## org.chromium.web-custom-data key 差异\n\n"
        compare_md += f"- A key 数：{len(a_keys)}\n"
        compare_md += f"- B key 数：{len(b_keys)}\n"
        compare_md += "- 仅 A：" + ", ".join([f"`{k}`" for k in sorted(a_keys - b_keys)]) + "\n"
        compare_md += "- 仅 B：" + ", ".join([f"`{k}`" for k in sorted(b_keys - a_keys)]) + "\n"
        compare_md += "- 交集：" + ", ".join([f"`{k}`" for k in sorted(a_keys & b_keys)]) + "\n\n"

        # High-level interpretation
        compare_md += "## 解读（针对 Notion vs 飞书 Doc）\n\n"
        compare_md += "- 若 A 含 `text/_notion-blocks-*`：说明 Notion 会把 block 树/format 放到私有 JSON（高保真来源）\n"
        compare_md += "- 若 B 含 `docx/record`：说明飞书 Doc 依赖其内部 recordMap（含 `callout`/`grid` 等）实现高保真粘贴\n"
        compare_md += "- 仅靠 `public.html`/`public.utf8-plain-text` 通常无法完整表达 columns/callout 等复杂块\n"

        (out_root / "COMPARE.md").write_text(compare_md, encoding="utf-8")


if __name__ == "__main__":
    main()
