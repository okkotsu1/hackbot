"""Reflection context classifier.

Given a response body and a unique marker, record *where* and *how* the marker
appears: HTML text, attribute value, script/style block, comment, JSON path etc.
It records locations and encoding; it never declares XSS by itself.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, quote_plus

VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
DANGEROUS_ATTR_RE = re.compile(r"^(on[a-z]+|href|src|action|formaction|xlink:href|srcdoc|style|data|poster|background)$", re.I)
URL_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "data", "poster", "background"}
RAWTEXT = {"script", "style"}
RCDATA = {"title", "textarea"}


@dataclass
class _State:
    mode: str = "text"  # text | tag | comment | rawtext | rcdata
    tag: str = ""
    closing: bool = False
    quote: str | None = None
    attr: str | None = None
    attr_value_started: bool = False
    in_attr_value: bool = False
    comment_end: str = "-->"


def _locate(html_text: str, index: int) -> dict:
    """Walk the HTML up to index to determine the parse context at that offset."""
    st = _State()
    i = 0
    n = min(index, len(html_text))
    while i < n:
        ch = html_text[i]
        if st.mode == "text":
            if html_text.startswith("<!--", i):
                st.mode = "comment"
                i += 4
                continue
            if html_text.startswith("<!", i) or html_text.startswith("<?", i):
                j = html_text.find(">", i + 2)
                if j == -1 or j >= n:
                    return {"context": "html_declaration", "tag": None, "attr": None, "quote": None}
                i = j + 1
                continue
            if ch == "<":
                m = re.match(r"<(/?)([A-Za-z][A-Za-z0-9:-]*)", html_text[i:])
                if m:
                    st.mode = "tag"
                    st.tag = m.group(2).lower()
                    st.closing = bool(m.group(1))
                    st.attr = None
                    st.quote = None
                    st.in_attr_value = False
                    st.attr_value_started = False
                    i += m.end()
                    continue
            i += 1
            continue
        if st.mode == "comment":
            ends = []
            for marker, skip in (("-->", 3), ("--!>", 4)):
                j = html_text.find(marker, i)
                if j != -1:
                    ends.append((j, j + skip))
            if not ends:
                break
            pos, end_i = min(ends, key=lambda x: x[0])
            if end_i > n:
                break
            st.mode = "text"
            i = end_i
            continue
        if st.mode in ("rawtext", "rcdata"):
            m = re.search(r"</\s*" + re.escape(st.tag) + r"\s*>", html_text[i:], re.I)
            if not m:
                break
            endpos = i + m.start()
            if i + m.end() > n:
                break
            st.mode = "text"
            i += m.end()
            continue
        if st.mode == "tag":
            if st.quote:
                if ch == st.quote:
                    st.quote = None
                    st.in_attr_value = False
                    st.attr_value_started = False
                    st.attr = None
                i += 1
                continue
            if ch == ">":
                if not st.closing and st.tag in RAWTEXT:
                    st.mode = "rawtext"
                elif not st.closing and st.tag in RCDATA:
                    st.mode = "rcdata"
                else:
                    st.mode = "text"
                    st.tag = ""
                st.attr = None
                st.in_attr_value = False
                st.attr_value_started = False
                i += 1
                continue
            if ch == "/" and i + 1 < n and html_text[i + 1] == ">":
                st.mode = "text"
                st.tag = ""
                i += 2
                continue
            if ch in ("'", '"'):
                st.quote = ch
                st.in_attr_value = True
                st.attr_value_started = True
                i += 1
                continue
            if ch.isspace():
                # whitespace cannot appear inside a quoted value (handled above), so this ends any
                # unquoted attribute value / separates attributes.
                st.in_attr_value = False
                st.attr_value_started = False
                st.attr = None
                i += 1
                continue
            if ch == "=":
                st.attr_value_started = True
                st.in_attr_value = False
                i += 1
                continue
            if st.attr_value_started and not st.in_attr_value:
                st.in_attr_value = True
                j = i
                while j < n and html_text[j] not in " \t\r\n>":
                    j += 1
                if j >= n:
                    break
                i = j
                continue
            if not st.in_attr_value:
                m = re.match(r"[^\s=/>]+", html_text[i:])
                if m:
                    st.attr = m.group(0).lower()
                    i += len(m.group(0))
                    continue
            i += 1
            continue
    # produce context at index
    if st.mode == "comment":
        return {"context": "html_comment", "tag": None, "attr": None, "quote": None}
    if st.mode in ("rawtext", "rcdata"):
        if st.tag == "script":
            ctx = "script_block"
        elif st.tag == "style":
            ctx = "style_block"
        elif st.tag in RCDATA:
            ctx = f"{st.tag}_rcdata"
        else:
            ctx = f"{st.tag}_block"
        return {"context": ctx, "tag": st.tag, "attr": None, "quote": None}
    if st.mode == "tag":
        if st.in_attr_value and st.attr:
            return {"context": "attr_value", "tag": st.tag, "attr": st.attr, "quote": st.quote or "unquoted",
                    "dangerous_attr": bool(DANGEROUS_ATTR_RE.match(st.attr)), "url_attr": st.attr in URL_ATTRS,
                    "event_attr": st.attr.startswith("on")}
        if st.attr_value_started:
            return {"context": "attr_value_unquoted", "tag": st.tag, "attr": st.attr, "quote": "unquoted",
                    "dangerous_attr": bool(st.attr and DANGEROUS_ATTR_RE.match(st.attr)),
                    "url_attr": st.attr in URL_ATTRS, "event_attr": bool(st.attr and st.attr.startswith("on"))}
        return {"context": "tag", "tag": st.tag, "attr": st.attr, "quote": None,
                "dangerous_attr": bool(st.attr and DANGEROUS_ATTR_RE.match(st.attr))}
    return {"context": "html_text", "tag": None, "attr": None, "quote": None}


def _json_paths(obj: Any, marker: str, path: str = "$") -> list[dict]:
    found = []
    if isinstance(obj, str):
        if marker in obj:
            found.append({"context": "json_string", "path": path, "value": obj[:300]})
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if marker in str(k):
                found.append({"context": "json_key", "path": f"{path}.{k}"})
            found.extend(_json_paths(v, marker, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            found.extend(_json_paths(v, marker, f"{path}[{idx}]"))
    return found


def classify_reflection(body: str, marker: str, content_type: str = "") -> dict:
    """Classify every occurrence of marker in body. Reports observation only."""
    if not marker:
        raise ValueError("marker must be non-empty")
    occurrences: list[dict] = []
    result: dict[str, Any] = {
        "marker": marker,
        "content_type": content_type,
        "found": False,
        "encoded": False,
        "occurrences": occurrences,
        "summary": "marker not found",
        "limits": "Reflection location/encoding only; no execution test and no vulnerability claim.",
    }
    if not body:
        result["summary"] = "empty response body"
        return result

    ct = (content_type or "").lower()
    if "json" in ct:
        try:
            data = json.loads(body)
            jfound = _json_paths(data, marker)
            if jfound:
                result["found"] = True
                for j in jfound[:20]:
                    occurrences.append({**j, "escaped_as": "raw", "index": None, "snippet": j.get("value", "")[:200]})
                result["summary"] = f"marker appears in JSON body at {len(jfound)} location(s)"
                return result
        except Exception:
            pass

    # Raw occurrences in the body as-is
    raw_idx = [m.start() for m in re.finditer(re.escape(marker), body)]
    for idx in raw_idx[:30]:
        loc = _locate(body, idx)
        occ = {
            "context": loc["context"],
            "tag": loc.get("tag"),
            "attr": loc.get("attr"),
            "quote": loc.get("quote"),
            "dangerous_attr": loc.get("dangerous_attr", False),
            "url_attr": loc.get("url_attr", False),
            "event_attr": loc.get("event_attr", False),
            "escaped_as": "raw",
            "index": idx,
            "snippet": body[max(0, idx - 70): idx + len(marker) + 70].replace("\n", " "),
        }
        occurrences.append(occ)

    # Look for encoded forms if no raw form (or additionally record)
    if not occurrences:
        variants = {
            "html_escaped": html.escape(marker),
            "html_escaped_quotes": html.escape(marker, quote=True),
            "url_encoded": quote(marker, safe=""),
            "url_encoded_plus": quote_plus(marker),
            "js_unicode_escaped": "".join(f"\\u{ord(c):04x}" for c in marker),
            "js_hex_escaped": "".join(f"\\x{ord(c):02x}" for c in marker),
            "double_url_encoded": quote(quote(marker, safe=""), safe=""),
        }
        for label, variant in variants.items():
            if variant and variant != marker:
                idx = body.find(variant)
                if idx != -1:
                    occurrences.append({
                        "context": "encoded_in_body",
                        "escaped_as": label,
                        "index": idx,
                        "snippet": body[max(0, idx - 70): idx + len(variant) + 70].replace("\n", " "),
                    })
                    result["encoded"] = True
        # case-insensitive raw search as last resort
        if not occurrences:
            m = re.search(re.escape(marker), body, re.I)
            if m:
                occurrences.append({"context": "unknown_case_variant", "escaped_as": "case_changed", "index": m.start(),
                                    "snippet": body[max(0, m.start() - 70): m.start() + len(marker) + 70].replace("\n", " ")})
                result["encoded"] = True

    if occurrences:
        result["found"] = True
        raw_ctx = [o["context"] for o in occurrences if o["escaped_as"] == "raw"]
        if raw_ctx:
            result["summary"] = "raw marker reflected in: " + ", ".join(sorted(set(raw_ctx)))
            if any(o.get("context") in ("script_block", "style_block", "html_comment") for o in occurrences if o["escaped_as"] == "raw"):
                result["summary"] += " (executable/sensitive context candidate — validate, do not report from reflection alone)"
        else:
            result["summary"] = "marker present only in encoded/transformed form: " + ", ".join(
                sorted({o["escaped_as"] for o in occurrences})
            )
    return result
