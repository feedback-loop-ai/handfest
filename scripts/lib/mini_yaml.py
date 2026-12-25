import re

def _is_escaped(text: str, pos: int) -> bool:
    bs = 0
    j = pos - 1
    while j >= 0 and text[j] == "\\":
        bs += 1
        j -= 1
    return bs % 2 == 1

def _strip_comment(line: str) -> str:
    in_s = in_d = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_d:
            if in_s and i + 1 < len(line) and line[i + 1] == "'":
                i += 2; continue
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(line, i):
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()

def _split_flow(text: str):
    parts, cur, stack = [], [], []
    in_s = in_d = False
    pairs = {"[": "]", "{": "}"}
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "'" and not in_d:
            if in_s and i + 1 < len(text) and text[i + 1] == "'":
                cur.append("''"); i += 2; continue
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(text, i):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                stack.append(pairs[ch])
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    raise ValueError(f"Unbalanced YAML flow delimiter {ch!r} in {text!r}")
                stack.pop()
            elif ch == "," and not stack:
                part = "".join(cur).strip()
                if not part:
                    raise ValueError(f"Empty item in YAML flow collection: {text!r}")
                parts.append(part); cur = []; i += 1; continue
        cur.append(ch); i += 1
    if in_s or in_d or stack:
        raise ValueError(f"Unterminated YAML flow collection or quote: {text!r}")
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts

def _verify_wrapped_flow(s: str, close_ch: str):
    if not s.endswith(close_ch):
        raise ValueError(f"Unterminated YAML flow collection: {s!r}")
    in_s = in_d = False
    stack = []
    pairs = {"[": "]", "{": "}"}
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "'" and not in_d:
            if in_s and i + 1 < len(s) and s[i + 1] == "'":
                i += 2; continue
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(s, i):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                stack.append(pairs[ch])
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    raise ValueError(f"Unbalanced YAML flow delimiter in {s!r}")
                stack.pop()
                if not stack and i != len(s) - 1:
                    raise ValueError(f"Trailing content after YAML flow collection: {s!r}")
        i += 1
    if in_s or in_d or stack:
        raise ValueError(f"Unterminated YAML flow collection: {s!r}")

def _parse_scalar(text: str):
    s = text.strip()
    if s == "" or s in ("null", "~"):
        return None
    if s == "true":
        return True
    if s == "false":
        return False
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"') or _is_escaped(s, len(s) - 1):
            raise ValueError(f"Unterminated double-quoted YAML scalar: {s!r}")
        return bytes(s[1:-1], "utf-8").decode("unicode_escape")
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise ValueError(f"Unterminated single-quoted YAML scalar: {s!r}")
        return s[1:-1].replace("''", "'")
    if s.startswith("["):
        _verify_wrapped_flow(s, "]")
        inner = s[1:-1].strip()
        return [] if not inner else [_parse_scalar(part) for part in _split_flow(inner)]
    if s.startswith("{"):
        _verify_wrapped_flow(s, "}")
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for part in _split_flow(inner):
            k, v = _split_kv(part)
            out[k] = _parse_scalar(v)
        return out
    if s[0] in "]}":
        raise ValueError(f"Unexpected YAML flow closing delimiter: {s!r}")
    if re.fullmatch(r"0[0-7]+", s) or re.fullmatch(r"0o[0-7]+", s):
        return int(s, 8)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", s):
        return int(s, 10)
    return s

def _split_kv(text: str):
    in_s = in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and not _is_escaped(text, i):
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d and (i + 1 == len(text) or text[i + 1].isspace()):
            raw_k = text[:i].strip()
            k = _parse_scalar(raw_k) if (raw_k.startswith('"') or raw_k.startswith("'")) else raw_k
            return str(k), text[i + 1 :].strip()
    raise ValueError(f"Expected YAML key: value pair, got: {text!r}")

def _has_kv(text: str) -> bool:
    try:
        _split_kv(text)
        return True
    except ValueError:
        return False

class _Parser:
    def __init__(self, raw_lines):
        self.raw_lines = raw_lines
        self.n = len(raw_lines)
        self.idx = 0

    def next_content_line(self, start: int):
        i = start
        while i < self.n:
            cleaned = _strip_comment(self.raw_lines[i])
            if cleaned.strip():
                return i, len(cleaned) - len(cleaned.lstrip(" ")), cleaned.lstrip(" ")
            i += 1
        return self.n, -1, ""

    def read_block_scalar(self, parent_indent: int):
        lines, block_indent = [], None
        while self.idx < self.n:
            raw = self.raw_lines[self.idx]
            if not raw.strip():
                lines.append(""); self.idx += 1; continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            lines.append(raw[block_indent:] if len(raw) >= block_indent else raw.lstrip(" "))
            self.idx += 1
        while lines and lines[-1] == "":
            lines.pop()
        return "\n".join(lines) + ("\n" if lines else "")

    def parse_node(self, expected_indent: int):
        i, indent, content = self.next_content_line(self.idx)
        if i >= self.n or indent < expected_indent:
            return None
        return self.parse_seq(indent) if (content == "-" or content.startswith("- ")) else self.parse_map(indent)

    def parse_seq(self, seq_indent: int):
        items = []
        while True:
            i, indent, content = self.next_content_line(self.idx)
            if i >= self.n or indent != seq_indent or not (content == "-" or content.startswith("- ")):
                break
            self.idx = i + 1
            rest = content[1:].lstrip(" ") if len(content) > 1 else ""
            if not rest:
                ni, nind, _ = self.next_content_line(self.idx)
                items.append(self.parse_node(nind) if (ni < self.n and nind > seq_indent) else None)
            elif rest in ("|", "|-", "|+", ">", ">-"):
                items.append(self.read_block_scalar(seq_indent))
            elif _has_kv(rest):
                items.append(self._parse_seq_map_item(rest, seq_indent))
            else:
                items.append(_parse_scalar(rest))
        return items

    def _parse_seq_map_item(self, rest: str, seq_indent: int):
        k, v = _split_kv(rest)
        entry = {}
        if v in ("|", "|-", "|+", ">", ">-"):
            entry[k] = self.read_block_scalar(seq_indent + 1)
        elif v == "":
            ni, nind, _ = self.next_content_line(self.idx)
            entry[k] = self.parse_node(nind) if (ni < self.n and nind > seq_indent) else None
        else:
            entry[k] = _parse_scalar(v)
        ni, nind, ncontent = self.next_content_line(self.idx)
        if ni < self.n and nind > seq_indent and not (ncontent == "-" or ncontent.startswith("- ")):
            for mk, mv in self.parse_map(nind).items():
                if mk in entry:
                    raise ValueError(f"Duplicate YAML key: {mk}")
                entry[mk] = mv
        return entry

    def parse_map(self, map_indent: int):
        mapping = {}
        while True:
            i, indent, content = self.next_content_line(self.idx)
            if i >= self.n or indent != map_indent or content == "-" or content.startswith("- "):
                break
            self.idx = i + 1
            k, v = _split_kv(content)
            if k in mapping:
                raise ValueError(f"Duplicate YAML key at indent {map_indent}: {k}")
            if v in ("|", "|-", "|+", ">", ">-"):
                mapping[k] = self.read_block_scalar(map_indent)
            elif v == "":
                ni, nind, ncontent = self.next_content_line(self.idx)
                if ni < self.n and (nind > map_indent or (nind == map_indent and (ncontent == "-" or ncontent.startswith("- ")))):
                    mapping[k] = self.parse_node(nind)
                else:
                    mapping[k] = None
            else:
                mapping[k] = _parse_scalar(v)
        return mapping

def load(text: str):
    raw_lines = text.splitlines()
    for lineno, line in enumerate(raw_lines, 1):
        if line.lstrip(" ").startswith("\t"):
            raise ValueError(f"Tab indentation forbidden in YAML at line {lineno}")
    parser = _Parser(raw_lines)
    i, indent, _ = parser.next_content_line(0)
    if i >= parser.n:
        return None
    result = parser.parse_node(indent)
    rem_i, _, rem_content = parser.next_content_line(parser.idx)
    if rem_i != parser.n:
        raise ValueError(f"Unconsumed trailing or mis-indented YAML at line {rem_i + 1}: {rem_content!r}")
    return result
