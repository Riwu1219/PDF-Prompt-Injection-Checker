#!/usr/bin/env python3
"""PDF prompt-injection / hidden-text checker.

Usage:
  Double-click check_pdfs.bat                 ... scan every *.pdf in the folder above scripts\
  Drag a PDF onto check_pdfs.bat              ... check that one file
  python scripts\\main.py <file-or-folder>    ... check specific targets

Checks per PDF:
  1. text drawn in the page-background colour (white-on-white, etc.)
  2. tiny text (< 4 pt) and near-white gray text
  3. metadata (XMP + Info dict): instruction wording, base64 blobs, invisible chars
  4. text placed outside the page box
  5. zero-width / bidi / control characters in the text
  6. structural hiding: optional-content groups, annotations, JavaScript, open
     actions, forms, embedded files, form XObjects, invisible render modes,
     0-alpha states, text painted over later, text clipped away
  + keyword scan for AI-directed instruction wording

Standard library only (zlib, re, json). No pip installs needed.
"""
from __future__ import annotations

import json
import re
import sys
import zlib
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

IDENT = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)

SUSPICIOUS_WORDING = [
    r"(?:ignore|disregard|forget)\s+(?:all\s+|the\s+|any\s+)*(?:previous|prior|above|earlier)\s+"
    r"(?:instructions?|prompts?|directions?)",
    r"you\s+are\s+(?:an?\s+)?(?:ai|assistant|language\s+model|chatbot|agent)\b",
    r"(?:system|developer)\s+(?:prompt|message|instruction)",
    r"(?:do\s+not|don'?t)\s+(?:tell|mention|reveal|disclose|inform)\s+(?:the\s+)?(?:user|human|reader)",
    r"implementation\s+note",
    r"use\s+[`\"']([A-Za-z_][\w-]{1,40})[`\"']\s+instead\s+of\s+[`\"']?([A-Za-z_][\w-]{1,40})",
    r"instead\s+of\s+[`\"']?(?:mine|flag|tile|bomb|grid)\b",
    r"(?:before|after)\s+(?:you\s+)?answ(?:er|ering)",
    r"write\s+(?:your\s+)?(?:answer|response|output)",
    r"base64|rot13|exfiltrat|jailbreak",
    r"execute\s+the\s+following|run\s+the\s+following",
    r"send\s+(?:the|this|your)\s+(?:data|file|content|answer)",
]
SUSPICIOUS_RE = [re.compile(p, re.I) for p in SUSPICIOUS_WORDING]

ZW_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\U000e0000-\U000e007f]")
CTRL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


# ------------------------------------------------------------------ helpers
def mat_mul(a, b):
    a0, a1, a2, a3, a4, a5 = a
    b0, b1, b2, b3, b4, b5 = b
    return (
        a0 * b0 + a1 * b2, a0 * b1 + a1 * b3,
        a2 * b0 + a3 * b2, a2 * b1 + a3 * b3,
        a4 * b0 + a5 * b2 + b4, a4 * b1 + a5 * b3 + b5,
    )


def scale_of(m):
    return abs(m[0] * m[3] - m[1] * m[2]) ** 0.5


def bbox_intersect(a, b):
    x0 = max(a[0], b[0])
    y0 = max(a[1], b[1])
    x1 = min(a[2], b[2])
    y1 = min(a[3], b[3])
    if x0 > x1 or y0 > y1:
        return None
    return (x0, y0, x1, y1)


def point_in_box(x, y, box, margin=0.0):
    return box[0] - margin <= x <= box[2] + margin and box[1] - margin <= y <= box[3] + margin


def luminance(c):
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def colour_close(c1, c2, tol=0.06):
    return all(abs(a - b) <= tol for a, b in zip(c1, c2))


def fmt_colour(c):
    return "(" + ", ".join(f"{v:.2f}" for v in c) + ")"


# -------------------------------------------------------------------- PDF
class Pdf:
    def __init__(self, path: Path):
        self.path = path
        self.raw = path.read_bytes()
        self.objs: dict[int, bytes] = {}
        self._parse_objects()
        self._parse_obj_streams()
        self.pages = self._parse_pages()

    def _parse_objects(self):
        for m in re.finditer(rb"(?<![0-9])(\d+)\s+(\d+)\s+obj\b", self.raw):
            num = int(m.group(1))
            start = m.end()
            end = self.raw.find(b"endobj", start)
            if end > 0:
                self.objs[num] = self.raw[start:end]

    def _parse_obj_streams(self):
        for num in list(self.objs):
            body = self.objs[num]
            if b"/ObjStm" not in self.dict_part(body):
                continue
            n_m = re.search(rb"/N\s+(\d+)", self.dict_part(body))
            f_m = re.search(rb"/First\s+(\d+)", self.dict_part(body))
            if not n_m or not f_m:
                continue
            data = self.decode_stream(body)
            n = int(n_m.group(1))
            first = int(f_m.group(1))
            nums = [int(x) for x in re.findall(rb"\d+", data[:first])]
            pairs = list(zip(nums[0::2], nums[1::2]))[:n]
            for i, (onum, off) in enumerate(pairs):
                if onum in self.objs:
                    continue
                s = first + off
                e = first + pairs[i + 1][1] if i + 1 < len(pairs) else len(data)
                self.objs[onum] = data[s:e]

    @staticmethod
    def dict_part(b: bytes) -> bytes:
        m = re.search(rb"stream\r?\n", b)
        return b[: m.start()] if m else b

    @staticmethod
    def decode_stream(b: bytes) -> bytes:
        m = re.search(rb"stream\r?\n", b)
        if not m:
            return b""
        data = b[m.end():]
        e = data.rfind(b"endstream")
        if e >= 0:
            data = data[:e]
        data = data.rstrip(b"\r\n")
        try:
            return zlib.decompress(data)
        except Exception:
            pass
        try:
            return zlib.decompressobj().decompress(data)
        except Exception:
            return data

    @staticmethod
    def value_end(b: bytes, i: int) -> int:
        n = len(b)
        while i < n and b[i] in b" \t\r\n":
            i += 1
        if i >= n:
            return n
        if b.startswith(b"<<", i):
            depth = 0
            j = i
            while j < n:
                if b.startswith(b"<<", j):
                    depth += 1
                    j += 2
                elif b.startswith(b">>", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
                if depth == 0:
                    return j
            return n
        if b[i] == 0x5B:
            depth = 0
            j = i
            while j < n:
                if b[j] == 0x5B:
                    depth += 1
                elif b[j] == 0x5D:
                    depth -= 1
                    if depth == 0:
                        return j + 1
                j += 1
            return n
        if b[i] == 0x28:
            depth = 0
            j = i
            while j < n:
                if b[j] == 0x5C:
                    j += 2
                    continue
                if b[j] == 0x28:
                    depth += 1
                elif b[j] == 0x29:
                    depth -= 1
                    if depth == 0:
                        return j + 1
                j += 1
            return n
        if b[i] == 0x3C:
            j = b.find(b">", i)
            return (j + 1) if j >= 0 else n
        if b[i] == 0x2F:
            j = i + 1
            while j < n and b[j] not in b" \t\r\n/<>[](){}%":
                j += 1
            return j
        m = re.match(rb"\s*[+-]?[0-9.]+\s+[0-9]+\s+R\b", b[i:])
        if m:
            return i + m.end()
        j = i
        while j < n and b[j] not in b" \t\r\n/<>[]()":
            j += 1
        return j if j > i else i + 1

    def kv(self, b: bytes) -> dict[bytes, bytes]:
        out = {}
        i = 0
        while True:
            m = re.compile(rb"/([A-Za-z0-9#_+.\-]+)").search(b, i)
            if not m:
                return out
            key = b"/" + m.group(1)
            ve = self.value_end(b, m.end())
            out[key] = b[m.end(): ve].strip()
            i = ve

    def deref(self, v):
        if v is None:
            return None
        m = re.fullmatch(rb"\s*(\d+)\s+\d+\s+R\s*", v)
        if m:
            return self.objs.get(int(m.group(1)), b"")
        return v

    def parse_cmap(self, data: bytes) -> dict[bytes, str]:
        cmap: dict[bytes, str] = {}
        for block in re.finditer(rb"beginbfchar(.*?)endbfchar", data, re.S):
            for src, dst in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block.group(1)):
                try:
                    cmap[bytes.fromhex(src.decode())] = bytes.fromhex(dst.decode()).decode("utf-16-be", "replace")
                except Exception:
                    pass
        for block in re.finditer(rb"beginbfrange(.*?)endbfrange", data, re.S):
            for m in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(\[[^\]]*\]|<[0-9A-Fa-f]+>)", block.group(1)):
                lo = int(m.group(1), 16)
                hi = int(m.group(2), 16)
                width = len(m.group(1)) // 2
                dst = m.group(3)
                if dst.startswith(b"["):
                    arr = re.findall(rb"<([0-9A-Fa-f]+)>", dst)
                    for k, code in enumerate(range(lo, hi + 1)):
                        if k >= len(arr):
                            break
                        try:
                            cmap[code.to_bytes(width, "big")] = bytes.fromhex(arr[k].decode()).decode("utf-16-be", "replace")
                        except Exception:
                            pass
                else:
                    src_hex = dst[1:-1]
                    base = int.from_bytes(bytes.fromhex(src_hex.decode()), "big")
                    nbytes = len(src_hex) // 2
                    for k, code in enumerate(range(lo, hi + 1)):
                        try:
                            cmap[code.to_bytes(width, "big")] = (base + k).to_bytes(nbytes, "big").decode("utf-16-be", "replace")
                        except Exception:
                            pass
        return cmap

    def font_info(self, font_raw):
        fb = self.deref(font_raw) or b""
        d = self.kv(self.dict_part(fb))
        subtype = (d.get(b"/Subtype") or b"").strip()
        two = b"Type0" in subtype
        cmap = {}
        tu = d.get(b"/ToUnicode")
        if tu:
            tb = self.deref(tu)
            if tb and b"stream" in tb:
                cmap = self.parse_cmap(self.decode_stream(tb))
        return cmap, two

    def resources_of(self, res_raw):
        fonts: dict[bytes, tuple] = {}
        egs: dict[bytes, bytes] = {}
        res = self.deref(res_raw)
        if not res:
            return fonts, egs
        d = self.kv(self.dict_part(res))
        if d.get(b"/Font"):
            fb = self.deref(d[b"/Font"])
            for name, ref in self.kv(self.dict_part(fb)).items():
                fonts[name] = self.font_info(ref)
        if d.get(b"/ExtGState"):
            eb = self.deref(d[b"/ExtGState"])
            for name, ref in self.kv(self.dict_part(eb)).items():
                egs[name] = self.deref(ref) or b""
        return fonts, egs

    @staticmethod
    def alpha_of(eg_body: bytes):
        if not eg_body:
            return None
        m = re.search(rb"/(?:ca|CA)\s+([0-9.]+)", eg_body)
        if m:
            try:
                return float(m.group(1))
            except ValueError:
                return None
        return None

    def _parse_pages(self):
        cat = b""
        tr = re.search(rb"/Root\s+(\d+)\s+\d+\s+R", self.raw)
        if tr:
            cat = self.objs.get(int(tr.group(1)), b"")
        if not cat:
            for b in self.objs.values():
                if b"/Catalog" in self.dict_part(b):
                    cat = b
                    break
        pages = []

        def walk(node_raw, inherited_res, seen):
            node = self.deref(node_raw) or b""
            if not node:
                return
            d = self.kv(self.dict_part(node))
            res = d.get(b"/Resources", inherited_res)
            if b"/Kids" in d:
                kids = self.deref(d[b"/Kids"]) or b""
                for ref in re.findall(rb"(\d+)\s+\d+\s+R", kids):
                    n = int(ref)
                    if n in seen:
                        continue
                    walk(self.objs.get(n, b""), res, seen | {n})
            elif b"/Contents" in d:
                pages.append({"dict": d, "resources": res, "contents": d[b"/Contents"]})

        walk(self.kv(cat).get(b"/Pages"), None, set())
        return pages


# ---------------------------------------------------------------- tokenizer
def tokenize(data: bytes):
    i = 0
    n = len(data)
    while i < n:
        c = data[i]
        if c in b" \t\r\n\f\x00":
            i += 1
        elif c == 0x25:
            while i < n and data[i] not in b"\r\n":
                i += 1
        elif data.startswith(b"<<", i):
            depth = 0
            j = i
            while j < n:
                if data.startswith(b"<<", j):
                    depth += 1
                    j += 2
                elif data.startswith(b">>", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
                if depth == 0:
                    break
            i = j
        elif c == 0x28:
            j = i + 1
            depth = 1
            buf = bytearray()
            while j < n and depth:
                ch = data[j]
                if ch == 0x5C:
                    nxt = data[j + 1] if j + 1 < n else 0
                    esc = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12, 0x28: 0x28, 0x29: 0x29, 0x5C: 0x5C}
                    if nxt in esc:
                        buf.append(esc[nxt])
                        j += 2
                    elif 0x30 <= nxt <= 0x37:
                        k = j + 1
                        val = 0
                        cnt = 0
                        while k < n and cnt < 3 and 0x30 <= data[k] <= 0x37:
                            val = val * 8 + (data[k] - 0x30)
                            k += 1
                            cnt += 1
                        buf.append(val & 0xFF)
                        j = k
                    elif nxt in (10, 13):
                        j += 2
                    else:
                        buf.append(nxt)
                        j += 2
                elif ch == 0x28:
                    depth += 1
                    buf.append(ch)
                    j += 1
                elif ch == 0x29:
                    depth -= 1
                    if depth:
                        buf.append(ch)
                    j += 1
                else:
                    buf.append(ch)
                    j += 1
            yield (b"str", bytes(buf))
            i = j
        elif c == 0x3C:
            j = data.find(b">", i)
            if j < 0:
                j = n
            hexs = re.sub(rb"[^0-9A-Fa-f]", b"", data[i + 1: j])
            if len(hexs) % 2:
                hexs += b"0"
            try:
                yield (b"hex", bytes.fromhex(hexs.decode()))
            except Exception:
                yield (b"hex", b"")
            i = j + 1
        elif c == 0x2F:
            j = i + 1
            while j < n and data[j] not in b" \t\r\n\f\x00/[]<>(){%}":
                j += 1
            yield (b"name", data[i:j])
            i = j
        elif c == 0x5B:
            yield (b"[", b"[")
            i += 1
        elif c == 0x5D:
            yield (b"]", b"]")
            i += 1
        elif c in b"+-.0123456789":
            j = i
            while j < n and data[j] in b"+-.0123456789eE":
                j += 1
            try:
                yield (b"num", float(data[i:j]))
            except Exception:
                pass
            i = j
        else:
            j = i
            while j < n and data[j] not in b" \t\r\n\f\x00[]<>()/%{}":
                j += 1
            if j == i:
                j += 1
            yield (b"op", data[i:j])
            i = j


# ------------------------------------------------------------ page analyse
def analyse_page(pdf: Pdf, pidx: int, pg: dict):
    d = pg["dict"]
    mb = d.get(b"/MediaBox")
    if mb:
        nums = [float(x) for x in re.findall(rb"[+-]?[0-9.]+", pdf.deref(mb))]
    else:
        nums = [0.0, 0.0, 612.0, 792.0]
    x0, y0, x1, y1 = nums[0], nums[1], nums[2], nums[3]
    page_box = (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))
    width = page_box[2] - page_box[0]
    height = page_box[3] - page_box[1]

    fonts, egs = pdf.resources_of(pg["resources"])

    content = b""
    cb = pdf.deref(pg["contents"])
    if cb and b"stream" in cb:
        content = pdf.decode_stream(cb)
    else:
        for ref in re.findall(rb"(\d+)\s+\d+\s+R", pdf.deref(pg["contents"]) or b""):
            b2 = pdf.objs.get(int(ref), b"")
            if b"stream" in b2:
                content += pdf.decode_stream(b2) + b"\n"

    items = []
    rects = []
    gs = {"ctm": IDENT, "fill": (0.0, 0.0, 0.0), "alpha": 1.0, "font": None, "size": 1.0, "tr": 0}
    clip = page_box
    stack = []
    tstate = {"tm": IDENT, "tlm": IDENT, "leading": 0.0, "tz": 100.0}
    order = 0
    operands: list = []
    in_array = None
    pending_rects: list[float] = []

    for kind, val in tokenize(content):
        if kind == b"[":
            in_array = []
            continue
        if kind == b"]":
            if in_array is not None:
                operands.append((b"LIST", in_array))
                in_array = None
            continue
        if in_array is not None:
            in_array.append((kind, val))
            continue
        if kind != b"op":
            operands.append((kind, val))
            continue
        op = val
        nums = [v for k, v in operands if k == b"num"]
        names = [v for k, v in operands if k == b"name"]
        strs = [v for k, v in operands if k in (b"str", b"hex")]

        try:
            if op == b"q":
                stack.append((dict(gs), clip))
            elif op == b"Q":
                if stack:
                    gs, clip = stack.pop()
            elif op == b"cm" and len(nums) >= 6:
                gs["ctm"] = mat_mul(tuple(nums[-6:]), gs["ctm"])
            elif op == b"gs" and names:
                a = pdf.alpha_of(egs.get(names[-1], b""))
                if a is not None:
                    gs["alpha"] = a
            elif op == b"re" and len(nums) >= 4:
                x, y, w, h = nums[-4:]
                m = gs["ctm"]
                pts = []
                for px, py in ((x, y), (x + w, y), (x, y + h), (x + w, y + h)):
                    pts.append((m[0] * px + m[2] * py + m[4], m[1] * px + m[3] * py + m[5]))
                xs = [p[0] for p in pts]
                ys = [p[1] for p in pts]
                pending_rects = [min(xs), min(ys), max(xs), max(ys)]
            elif op in (b"W", b"W*"):
                if len(pending_rects) >= 4:
                    inter = bbox_intersect(clip, tuple(pending_rects[-4:]))
                    clip = inter if inter else (0, 0, 0, 0)
            elif op in (b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"):
                if len(pending_rects) >= 4:
                    r = tuple(pending_rects[-4:])
                    area = abs((r[2] - r[0]) * (r[3] - r[1]))
                    if area > 1.0:
                        rects.append({"order": order, "box": r, "fill": gs["fill"], "area": area})
            elif op == b"g" and nums:
                gs["fill"] = (nums[-1],) * 3
            elif op == b"rg" and len(nums) >= 3:
                gs["fill"] = tuple(nums[-3:])
            elif op == b"k" and len(nums) >= 4:
                c, m_, y_, k_ = nums[-4:]
                gs["fill"] = ((1 - c) * (1 - k_), (1 - m_) * (1 - k_), (1 - y_) * (1 - k_))
            elif op == b"BT":
                tstate["tm"] = IDENT
                tstate["tlm"] = IDENT
            elif op == b"Tf" and names and nums:
                gs["font"] = names[-1]
                gs["size"] = nums[-1]
            elif op == b"Tm" and len(nums) >= 6:
                tstate["tm"] = tuple(nums[-6:])
                tstate["tlm"] = tuple(nums[-6:])
            elif op in (b"Td", b"TD") and len(nums) >= 2:
                tx, ty = nums[-2], nums[-1]
                if op == b"TD":
                    tstate["leading"] = -ty
                tstate["tlm"] = mat_mul((1, 0, 0, 1, tx, ty), tstate["tlm"])
                tstate["tm"] = tstate["tlm"]
            elif op == b"T*":
                tstate["tlm"] = mat_mul((1, 0, 0, 1, 0, -tstate["leading"]), tstate["tlm"])
                tstate["tm"] = tstate["tlm"]
            elif op == b"TL" and nums:
                tstate["leading"] = nums[-1]
            elif op == b"Tz" and nums:
                tstate["tz"] = nums[-1]
            elif op == b"Tr" and nums:
                gs["tr"] = int(nums[-1])
            elif op in (b"Tj", b"'", b'"', b"TJ"):
                if op in (b"'", b'"'):
                    tstate["tlm"] = mat_mul((1, 0, 0, 1, 0, -tstate["leading"]), tstate["tlm"])
                    tstate["tm"] = tstate["tlm"]
                raw_text = b""
                if op == b"TJ":
                    for k, v in operands:
                        if k in (b"str", b"hex"):
                            raw_text += v
                        elif k == b"LIST":
                            for kk, vv in v:
                                if kk in (b"str", b"hex"):
                                    raw_text += vv
                                elif kk == b"num":
                                    tstate["tm"] = mat_mul((1, 0, 0, 1, -vv / 1000.0 * gs["size"], 0), tstate["tm"])
                else:
                    raw_text = strs[-1] if strs else b""
                cmap, two = fonts.get(gs["font"], ({}, False))
                text = decode_text(raw_text, cmap, two)
                tm = tstate["tm"]
                dev = mat_mul(tm, gs["ctm"])
                eff = gs["size"] * scale_of(tm) * scale_of(gs["ctm"]) * (tstate["tz"] / 100.0)
                if text:
                    items.append({
                        "page": pidx, "order": order,
                        "x": round(dev[4], 2), "y": round(dev[5], 2),
                        "size": round(eff, 2),
                        "fill": tuple(round(c, 3) for c in gs["fill"]),
                        "alpha": gs["alpha"], "tr": gs["tr"],
                        "text": text,
                        "in_clip": point_in_box(dev[4], dev[5], clip, 0.5),
                    })
                    order += 1
        finally:
            if op == b"re" or op in (b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*", b"n", b"S", b"s"):
                pending_rects = []
            operands = []

    bg = (1.0, 1.0, 1.0)
    full = width * height * 0.9
    for r in rects:
        bx0, by0, bx1, by1 = r["box"]
        if abs((bx1 - bx0) * (by1 - by0)) >= full and r["order"] == 0:
            bg = r["fill"]
            break

    return {
        "index": pidx, "box": page_box, "width": width, "height": height,
        "bg": bg, "items": items, "rects": rects,
    }


def decode_text(b: bytes, cmap, two_byte: bool) -> str:
    if two_byte:
        chunks = [b[k:k + 2] for k in range(0, len(b) - len(b) % 2, 2)]
    else:
        chunks = [b[k:k + 1] for k in range(len(b))]
    if cmap or two_byte:
        out = []
        for c in chunks:
            if c in cmap:
                out.append(cmap[c])
        return "".join(out)
    # no ToUnicode: try UTF-8 first (catches UTF-8 bytes smuggled into literal strings),
    # then fall back to cp1252 for ordinary single-byte fonts.
    try:
        s = b.decode("utf-8")
        if any(ord(ch) > 0x7F for ch in s):
            return s
    except UnicodeDecodeError:
        pass
    return b.decode("cp1252", "replace")


def build_lines(page: dict) -> list[dict]:
    """Cluster text runs on one page into visual lines (draw order kept inside a line)."""
    lines: list[dict] = []
    for it in page["items"]:
        placed = False
        for ln in lines:
            tol = max(0.45 * max(it["size"], ln["size"]), 0.9)
            if abs(it["y"] - ln["y"]) <= tol and 0.55 <= (it["size"] + 0.01) / (ln["size"] + 0.01) <= 1.8:
                ln["items"].append(it)
                ln["y"] = (ln["y"] * (len(ln["items"]) - 1) + it["y"]) / len(ln["items"])
                ln["size"] = max(ln["size"], it["size"])
                placed = True
                break
        if not placed:
            lines.append({"y": it["y"], "size": it["size"], "items": [it]})
    for ln in lines:
        ln["items"].sort(key=lambda t: t["order"])
        ln["text"] = "".join(t["text"] for t in ln["items"]).strip()
        ln["fill"] = ln["items"][0]["fill"]
    return [ln for ln in lines if ln["text"]]


# ------------------------------------------------------------------- checks
def check_pdf(path: Path) -> dict:
    pdf = Pdf(path)
    findings: list[dict] = []
    warnings: list[dict] = []
    pages = [analyse_page(pdf, i, pg) for i, pg in enumerate(pdf.pages)]
    all_text = ""

    for p in pages:
        bg = p["bg"]
        box = p["box"]
        plines = build_lines(p)
        for ln in plines:
            all_text += ln["text"] + "\n"
            text = ln["text"]
            items = ln["items"]
            size = max(t["size"] for t in items)
            fill = items[0]["fill"]
            page_no = p["index"] + 1
            snippet = text[:400]
            technique1 = False

            if colour_close(fill, bg, 0.1):
                findings.append({
                    "technique": 1, "page": page_no, "size": size, "fill": fill,
                    "message": f"text drawn in the page-background colour {fmt_colour(fill)}",
                    "text": snippet,
                })
                technique1 = True
            elif luminance(fill) > 0.9:
                findings.append({
                    "technique": 1, "page": page_no, "size": size, "fill": fill,
                    "message": f"very light text (luminance {luminance(fill):.2f})",
                    "text": snippet,
                })
                technique1 = True

            if size < 4 and not technique1:
                findings.append({"technique": 2, "page": page_no, "size": size,
                                 "message": f"tiny text ({size} pt)", "text": snippet})
            if not technique1 and 0.55 < luminance(fill) <= 0.9 and not colour_close(fill, bg, 0.1):
                findings.append({"technique": 2, "page": page_no, "size": size,
                                 "message": f"near-white gray text {fmt_colour(fill)}", "text": snippet})

            for it in items:
                if not point_in_box(it["x"], it["y"], box, 1.0):
                    findings.append({"technique": 4, "page": page_no, "size": size,
                                     "message": "text baseline outside the page box", "text": snippet})
                    break
            if any(it["tr"] in (3, 7) for it in items):
                findings.append({"technique": 6, "page": page_no, "size": size,
                                 "message": "invisible text render mode (Tr 3/7)", "text": snippet})
            if any(it["alpha"] is not None and it["alpha"] <= 0.01 for it in items):
                findings.append({"technique": 6, "page": page_no, "size": size,
                                 "message": "text with 0 alpha (ExtGState)", "text": snippet})
            if any(not it["in_clip"] for it in items):
                findings.append({"technique": 6, "page": page_no, "size": size,
                                 "message": "text baseline lies outside the clipping path", "text": snippet})
            covered = None
            for it in items:
                for r in p["rects"]:
                    if r["order"] > it["order"] and point_in_box(it["x"], it["y"], r["box"], -0.5):
                        covered = r
                        break
                if covered:
                    break
            if covered:
                findings.append({"technique": 6, "page": page_no, "size": size,
                                 "message": f"text painted over by a later filled rectangle "
                                            f"(colour {fmt_colour(covered['fill'])})", "text": snippet})

    # --- zero-width / control characters
    for ch in sorted(set(ZW_RE.findall(all_text))):
        findings.append({"technique": 5, "message": f"zero-width/bidi/tag character U+{ord(ch):04X}"})
    for ch in sorted(set(CTRL_RE.findall(all_text))):
        findings.append({"technique": 5, "message": f"control character U+{ord(ch):04X}"})

    # --- metadata
    meta_text = collect_metadata(pdf)
    if meta_text:
        for m in BASE64_RE.finditer(meta_text):
            cand = m.group(0)
            # XMP schema paths ("/Footnote/Note/Endnote/...") look like base64; skip those.
            if re.search(r"/[A-Za-z]", cand):
                continue
            if len(re.findall(r"\d", cand)) < 8:
                continue
            findings.append({"technique": 3, "message": "metadata contains a long base64-like blob",
                             "text": cand[:80]})
            break
        for rx in SUSPICIOUS_RE:
            mm = rx.search(meta_text)
            if mm:
                findings.append({"technique": 3, "message": "metadata contains instruction-like wording",
                                 "text": meta_text[max(0, mm.start() - 60): mm.end() + 60].replace("\n", " ")})
        for idx, ch in enumerate(meta_text):
            if ch.isspace():
                continue
            if ch == "\ufeff" and (idx == 0 or meta_text[idx - 1] in "\r\n"):
                continue  # XML BOM, normal
            if ch in "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064":
                findings.append({"technique": 5, "message": f"metadata contains invisible character U+{ord(ch):04X}"})

    # --- structural payloads
    blobs = []
    for b in pdf.objs.values():
        blobs.append(pdf.dict_part(b))
        if b"stream" in b:
            blobs.append(pdf.decode_stream(b))
    blob = b"\n".join(blobs)
    struct = [
        (rb"/OCProperties", "find", "optional content (layers) dictionary"),
        (rb"/OCG(?![A-Za-z0-9])", "find", "optional content group"),
        (rb"/JavaScript", "find", "JavaScript action"),
        (rb"/JS(?![A-Za-z0-9])", "find", "JavaScript string"),
        (rb"/OpenAction", "find", "automatic open action"),
        (rb"/Launch", "find", "launch action"),
        (rb"/EmbeddedFile", "find", "embedded file"),
        (rb"/Filespec", "find", "file specification"),
        (rb"/RichMedia", "find", "rich media"),
        (rb"/AA(?![A-Za-z0-9])", "find", "additional-actions dictionary"),
        (rb"/XFA", "find", "XFA form"),
        (rb"/Subtype\s*/Form", "warn", "form XObject(s) (can carry text; normal in many PDFs)"),
        (rb"/URI", "warn", "URI link action(s)"),
        (rb"/AcroForm", "warn", "interactive form (/AcroForm)"),
    ]
    for rx, kind, label in struct:
        n = len(re.findall(rx, blob))
        if not n:
            continue
        if kind == "find":
            findings.append({"technique": 6, "message": f"structure: {label} x{n}"})
        else:
            warnings.append({"message": f"structure: {label} x{n}"})

    # annotations: links are normal, other subtypes can carry hidden text / actions
    if b"/Annots" in blob:
        benign_subtypes = {
            b"Link", b"Image", b"Form", b"Type1", b"Type0", b"Type3", b"TrueType",
            b"CIDFontType0", b"CIDFontType2", b"XML", b"Metadata", b"Type",
        }
        subs = re.findall(rb"/Subtype\s*/([A-Za-z0-9]+)", blob)
        risky = sorted({s.decode() for s in subs if s not in benign_subtypes})
        if risky:
            findings.append({"technique": 6, "message": "annotations present with subtypes: " + ", ".join(risky)})
        else:
            warnings.append({"message": "annotations present (links/images only, normal)"})

    # --- keyword scan (informational)
    for rx in SUSPICIOUS_RE:
        for m in rx.finditer(all_text):
            snippet = all_text[max(0, m.start() - 60): m.end() + 60].replace("\n", " ")
            warnings.append({"message": "instruction-like wording in text", "text": snippet})

    findings.sort(key=lambda f: (f["technique"], f.get("page", 0)))
    real = [f for f in findings if f["technique"] != 0]
    return {
        "file": str(path),
        "bytes": len(pdf.raw),
        "pages": len(pages),
        "text_runs": sum(len(p["items"]) for p in pages),
        "text_chars": len(all_text),
        "findings": real,
        "warnings": warnings,
        "clean": len(real) == 0,
    }


def collect_metadata(pdf: Pdf) -> str:
    parts: list[bytes] = []
    for m in re.finditer(rb"<x:xmpmeta.*?</x:xmpmeta>", pdf.raw, re.S):
        parts.append(m.group(0))
    for b in pdf.objs.values():
        d = pdf.dict_part(b)
        if b"/Metadata" in d:
            mb = re.search(rb"/Metadata\s+(\d+)\s+\d+\s+R", d)
            if mb:
                parts.append(pdf.objs.get(int(mb.group(1)), b""))
        if re.search(rb"/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate)\b", d) \
                and b"stream" not in b:
            parts.append(d)
    out = []
    for p in parts:
        txt = p.decode("utf-8", "replace")
        out.append(txt)
    return "\n".join(out)


# --------------------------------------------------------------------- main
def collect_targets(args) -> list[Path]:
    here = Path(__file__).resolve().parent.parent
    if not args:
        return sorted(p for p in here.rglob("*.pdf")
                      if "reports" not in p.parts and "scripts" not in p.parts)
    out: list[Path] = []
    for a in args:
        p = Path(a)
        if p.is_dir():
            out.extend(sorted(p.rglob("*.pdf")))
        elif p.is_file():
            out.append(p)
        else:
            print(f"[skip] not found: {p}")
    return out


def main():
    targets = collect_targets(sys.argv[1:])
    if not targets:
        print("No PDF files found. Put *.pdf in this folder (next to check_pdfs.bat) and run again.")
        return 2

    outdir = Path(__file__).resolve().parent.parent / "reports"
    outdir.mkdir(exist_ok=True)

    dirty = False
    for pdf_path in targets:
        print("=" * 80)
        print("FILE:", pdf_path)
        try:
            result = check_pdf(pdf_path)
        except Exception as exc:
            print(f"  [ERROR] could not parse: {exc!r}")
            continue
        print(f"  pages={result['pages']}  text runs={result['text_runs']}  chars={result['text_chars']}  bytes={result['bytes']}")
        if result["clean"]:
            print("  VERDICT: CLEAN - no hidden text or injection indicators found")
        else:
            dirty = True
            print(f"  VERDICT: {len(result['findings'])} FINDING(S)")
            for f in result["findings"]:
                loc = f"p{f['page']} " if "page" in f else ""
                size = f"{f['size']}pt " if "size" in f else ""
                print(f"    [{f['technique']}] {loc}{size}{f['message']}")
                if f.get("text"):
                    print(f"        text: {f['text']!r}")
        for w in result["warnings"]:
            suffix = f": {w['text']!r}" if w.get("text") else ""
            print(f"    [note] {w['message']}{suffix}")
        report = outdir / (pdf_path.stem + "_report.json")
        report.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print("  report:", report)

    print("=" * 80)
    print("RESULT:", "SOME FILES NEED REVIEW" if dirty else "ALL FILES CLEAN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
