"""受限 YAML 子集解析器（仅标准库），用于加载 knowledge/rules.yaml。

支持：
  - 块式映射 ``key: value`` / ``key:``（下一层缩进）
  - 块式列表 ``- item`` / ``- key: value``
  - 行内列表 ``[a, b]`` 与行内映射 ``{k: v}``（不嵌套）
  - 标量：整数、浮点、true/false/null、单引号或双引号字符串、普通字符串
  - 整行注释与行尾注释（`` #`` 之前有空格，且不在引号内）

不支持：锚点、标签、多行字符串、多个文档、制表符缩进。
遇到不支持的语法会抛出 YamlSubsetError，而不是静默忽略。
"""
from __future__ import annotations

import json
import re
from typing import Any


class YamlSubsetError(ValueError):
    pass


_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(\d+\.\d*|\.\d+)([eE][+-]?\d+)?$")


def _strip_comment(line: str) -> str:
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i]
        i += 1
    return line


def _split_top(text: str, sep: str) -> list[str]:
    parts, buf, quote, depth = [], [], None, 0
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


def _find_key_sep(text: str) -> int:
    """返回 ``key: value`` 中冒号的位置；找不到返回 -1。"""
    quote = None
    depth = 0
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            if i + 1 == len(text) or text[i + 1] == " ":
                return i
    return -1


def _scalar(text: str, lineno: int) -> Any:
    t = text.strip()
    if t == "":
        return None
    if t[0] in "[{":
        return _flow(t, lineno)
    if t[0] == "'":
        if len(t) < 2 or t[-1] != "'":
            raise YamlSubsetError(f"第 {lineno} 行：单引号未闭合")
        return t[1:-1].replace("''", "'")
    if t[0] == '"':
        try:
            return json.loads(t)
        except json.JSONDecodeError as exc:
            raise YamlSubsetError(f"第 {lineno} 行：双引号字符串不合法：{exc}") from exc
    low = t.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if _INT_RE.match(t):
        return int(t)
    if _FLOAT_RE.match(t):
        return float(t)
    if t[0] in "&*!|>%@`":
        raise YamlSubsetError(f"第 {lineno} 行：不支持的 YAML 特性：{t[:20]!r}")
    return t


def _flow(text: str, lineno: int) -> Any:
    inner = text[1:-1].strip()
    if not text.endswith(text[0] == "[" and "]" or "}"):
        raise YamlSubsetError(f"第 {lineno} 行：行内容器未闭合")
    if inner == "":
        return [] if text[0] == "[" else {}
    items = [p.strip() for p in _split_top(inner, ",")]
    if text[0] == "[":
        return [_scalar(p, lineno) for p in items]
    out: dict[str, Any] = {}
    for p in items:
        pos = _find_key_sep(p)
        if pos < 0:
            raise YamlSubsetError(f"第 {lineno} 行：行内映射缺少 ':'")
        k = str(_scalar(p[:pos], lineno))
        out[k] = _scalar(p[pos + 1:], lineno)
    return out


class _Line:
    __slots__ = ("indent", "content", "no")

    def __init__(self, indent: int, content: str, no: int):
        self.indent, self.content, self.no = indent, content, no


def _tokenize(text: str) -> list[_Line]:
    lines = []
    for no, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlSubsetError(f"第 {no} 行：缩进不能使用制表符")
        stripped = _strip_comment(raw).rstrip()
        if stripped.strip() == "" or stripped.strip() == "---":
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append(_Line(indent, stripped.strip(), no))
    return lines


def _is_seq_item(content: str) -> bool:
    return content == "-" or content.startswith("- ")


def _parse_block(lines: list[_Line], i: int, indent: int) -> tuple[Any, int]:
    if _is_seq_item(lines[i].content):
        return _parse_list(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_list(lines: list[_Line], i: int, indent: int) -> tuple[list, int]:
    out: list[Any] = []
    while i < len(lines) and lines[i].indent == indent and _is_seq_item(lines[i].content):
        ln = lines[i]
        rest = ln.content[1:].strip()
        i += 1
        if rest == "":
            if i < len(lines) and lines[i].indent > indent:
                val, i = _parse_block(lines, i, lines[i].indent)
            else:
                val = None
            out.append(val)
            continue
        if _find_key_sep(rest) >= 0 and rest[0] not in "[{\'\"":
            # "- key: value" 形式：把同一项里后续更深缩进的行并入一个映射
            item_indent = indent + 2
            sub = [_Line(item_indent, rest, ln.no)]
            while i < len(lines) and lines[i].indent > indent:
                sub.append(lines[i])
                i += 1
            val, _ = _parse_map(sub, 0, item_indent)
            out.append(val)
            continue
        out.append(_scalar(rest, ln.no))
    if i < len(lines) and lines[i].indent > indent:
        raise YamlSubsetError(f"第 {lines[i].no} 行：意外的缩进")
    return out, i


def _parse_map(lines: list[_Line], i: int, indent: int) -> tuple[dict, int]:
    out: dict[str, Any] = {}
    while i < len(lines) and lines[i].indent == indent and not _is_seq_item(lines[i].content):
        ln = lines[i]
        pos = _find_key_sep(ln.content)
        if pos < 0:
            raise YamlSubsetError(f"第 {ln.no} 行：期望 'key: value'，实际为 {ln.content!r}")
        key = str(_scalar(ln.content[:pos], ln.no))
        if key in out:
            raise YamlSubsetError(f"第 {ln.no} 行：重复的键 {key!r}")
        rest = ln.content[pos + 1:].strip()
        i += 1
        if rest != "":
            out[key] = _scalar(rest, ln.no)
        elif i < len(lines) and lines[i].indent > indent:
            out[key], i = _parse_block(lines, i, lines[i].indent)
        else:
            out[key] = None
    if i < len(lines) and lines[i].indent > indent:
        raise YamlSubsetError(f"第 {lines[i].no} 行：意外的缩进")
    return out, i


def loads(text: str) -> Any:
    lines = _tokenize(text)
    if not lines:
        return None
    value, i = _parse_block(lines, 0, lines[0].indent)
    if i != len(lines):
        raise YamlSubsetError(f"第 {lines[i].no} 行：无法解析")
    return value


def load_file(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return loads(fh.read())
