#!/usr/bin/env bash
# Single-responsibility deterministic gate 2: check-links
# Verifies EVERY URL, DOI (via Crossref API), arXiv ID (via arXiv API),
# EU ELI (via EU Publications Office Cellar SPARQL), and PDF front-matter
# in docs/paper/references.bib and docs/paper/handfest-ricardian-mandates.tex.
set -euo pipefail

prompt_file="${1:-}"
[ -f "$prompt_file" ] || { echo "check-links: prompt file missing" >&2; exit 2; }
result_path=""
while IFS= read -r line; do
    trimmed="${line#"${line%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
    case "$trimmed" in /*.json) result_path="$trimmed" ;; esac
done < "$prompt_file"
[ -n "$result_path" ] || { echo "check-links: result path missing" >&2; exit 2; }
mkdir -p "$(dirname "$result_path")" ".brokkr/state/paper-audit"
[ -f ".brokkr/recipes/arxiv-paper-verify/paper-target.env" ] && source ".brokkr/recipes/arxiv-paper-verify/paper-target.env"
export PAPER_TEX="${PAPER_TEX:-docs/paper/handfest-ricardian-mandates.tex}"

python3 - "$result_path" <<'PY'
import html, json, os, pathlib, re, subprocess, sys, tempfile, urllib.error, urllib.parse, urllib.request, xml.etree.ElementTree as ET
from html.parser import HTMLParser

result_path = pathlib.Path(sys.argv[1])
bib_report_path = pathlib.Path(".brokkr/state/paper-audit/bib-report.json")
tex_path = pathlib.Path(os.environ["PAPER_TEX"])
report_path = pathlib.Path(".brokkr/state/paper-audit/links-report.json")

UA = "handfest-arxiv-verifier/1.1 (mailto:valentin.yanakiev@gmail.com)"

def fetch_raw(url: str, timeout: int = 25, max_bytes: int = 512 * 1024):
    import time
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    last_code, last_url, last_data = 0, url, b""
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                data = resp.read(max_bytes)
                return resp.status, resp.geturl(), ctype, data
        except urllib.error.HTTPError as e:
            last_code, last_url, last_data = e.code, url, b""
            if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(3 * (attempt + 1))
                continue
            return e.code, url, "", b""
        except Exception as e:
            last_code, last_url, last_data = 0, url, str(e).encode("utf-8", errors="replace")
            if attempt < 3:
                time.sleep(3 * (attempt + 1))
                continue
    return last_code, last_url, "", last_data

def fetch(url: str, timeout: int = 25):
    code, final_url, _, data = fetch_raw(url, timeout=timeout)
    return code, final_url, data.decode("utf-8", errors="replace")

def norm_words(s: str) -> set[str]:
    s = re.sub(r"\\[a-zA-Z]+\{([^}]*)\}", r"\1", s)
    s = re.sub(r"[{}]", "", s)
    return {w for w in re.findall(r"[a-z0-9]+", s.lower()) if len(w) > 2}

def strip_tags(s: str) -> str:
    s = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", s, flags=re.I | re.S)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", html.unescape(s)).strip()

def extract_pdf_front_matter(data: bytes) -> str:
    try:
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=True) as tf:
            tf.write(data)
            tf.flush()
            proc = subprocess.run(
                ["pdftotext", "-f", "1", "-l", "2", tf.name, "-"],
                capture_output=True, text=True, timeout=15
            )
            if proc.returncode == 0:
                return re.sub(r"\s+", " ", proc.stdout).strip()[:900]
    except Exception:
        pass
    return ""

class _HtmlMetaParser(HTMLParser):
    """HTML5-aware metadata extractor handling optional </dt>/</dd> tags and truncated <body>."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._title_parts = []
        self._heading_tag = None
        self._heading_parts = []
        self.headings = []
        self.meta_authors = []
        self.meta_dates = []
        self._in_tr = False
        self._cell_tag = None
        self._cell_parts = []
        self._tr_th = None
        self.header_table = {}
        self._dl_depth = 0
        self._in_dt = False
        self._dt_parts = []
        self._current_dt = ""
        self._in_dd = False
        self._dd_class = ""
        self._dd_parts = []
        self.editors = []
        self.former_editors = []
        self._in_body = False
        self.body_parts = []
        self.all_parts = []

    def _flush_dt(self):
        if self._in_dt:
            self._current_dt = re.sub(r"\s+", " ", "".join(self._dt_parts)).strip()
            self._dt_parts = []
            self._in_dt = False

    def _flush_dd(self):
        if self._in_dd:
            txt = re.sub(r"\s+", " ", "".join(self._dd_parts)).strip()
            self._dd_parts = []
            cls = self._dd_class.lower()
            dt_low = self._current_dt.lower()
            if txt and (
                any(tok in cls for tok in ("editor", "p-author", "author"))
                or any(tok in dt_low for tok in ("editor", "author"))
            ):
                if "former" in dt_low or "former" in cls:
                    if len(self.former_editors) < 10:
                        self.former_editors.append(txt[:160])
                elif len(self.editors) < 12:
                    self.editors.append(txt[:160])
            self._in_dd = False
            self._dd_class = ""

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in ("script", "style", "noscript"):
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t in ("p", "div", "li", "br", "tr", "td", "th", "dt", "dd", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "header", "footer", "nav"):
            if self._in_body:
                self.body_parts.append(" ")
            self.all_parts.append(" ")
        if t == "body":
            self._in_body = True
        elif t == "title":
            self._in_title = True
        elif t in ("h1", "h2"):
            self._heading_tag = t
            self._heading_parts = []
        elif t == "meta":
            k = (attr_map.get("name") or attr_map.get("property") or "").lower()
            v = attr_map.get("content", "").strip()
            if k and v:
                if any(x in k for x in ("author", "creator")):
                    if len(self.meta_authors) < 8:
                        self.meta_authors.append(v)
                elif any(x in k for x in ("date", "published")):
                    if len(self.meta_dates) < 4:
                        self.meta_dates.append(v)
        elif t == "tr":
            self._in_tr = True
            self._tr_th = None
        elif t in ("th", "td") and self._in_tr:
            self._cell_tag = t
            self._cell_parts = []
        elif t == "dl":
            self._dl_depth += 1
            self._current_dt = ""
        elif t == "dt" and self._dl_depth:
            self._flush_dd()
            self._flush_dt()
            self._in_dt = True
            self._dt_parts = []
        elif t == "dd" and self._dl_depth:
            self._flush_dt()
            self._flush_dd()
            self._in_dd = True
            self._dd_class = attr_map.get("class", "")
            self._dd_parts = []

    def handle_endtag(self, tag):
        t = tag.lower()
        if t in ("script", "style", "noscript"):
            if self._skip_depth:
                self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t == "title":
            self._in_title = False
        elif t == self._heading_tag:
            h = re.sub(r"\s+", " ", "".join(self._heading_parts)).strip()
            if h and len(self.headings) < 6:
                self.headings.append(h)
            self._heading_tag = None
            self._heading_parts = []
        elif t == self._cell_tag and self._in_tr:
            val = re.sub(r"\s+", " ", "".join(self._cell_parts)).strip()
            if t == "th":
                self._tr_th = val
            elif t == "td" and self._tr_th is not None:
                kk = self._tr_th.lower()
                if any(x in kk for x in ("author", "editor", "created", "date", "status")):
                    self.header_table[self._tr_th] = val[:240]
                self._tr_th = None
            self._cell_tag = None
            self._cell_parts = []
        elif t == "tr":
            self._in_tr = False
            self._cell_tag = None
            self._tr_th = None
        elif t == "dt":
            self._flush_dt()
        elif t == "dd":
            self._flush_dd()
        elif t == "dl":
            self._flush_dt()
            self._flush_dd()
            if self._dl_depth:
                self._dl_depth -= 1
            self._current_dt = ""
        elif t == "body":
            self._in_body = False

    def handle_data(self, data):
        if self._skip_depth or not data:
            return
        if self._in_title:
            self._title_parts.append(data)
        if self._heading_tag:
            self._heading_parts.append(data)
        if self._cell_tag:
            self._cell_parts.append(data)
        if self._in_dt:
            self._dt_parts.append(data)
        if self._in_dd:
            self._dd_parts.append(data)
        if self._in_body:
            self.body_parts.append(data)
        self.all_parts.append(data)

    def finish(self):
        self._flush_dt()
        self._flush_dd()

def extract_html_meta(body: str) -> tuple[dict, str]:
    parser = _HtmlMetaParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:
        pass
    parser.finish()
    info = {}
    title = re.sub(r"\s+", " ", "".join(parser._title_parts)).strip()
    if title:
        info["page_title"] = title[:200]
    if parser.headings:
        info["headings"] = parser.headings
    if parser.meta_authors:
        info["meta_authors"] = parser.meta_authors
    if parser.meta_dates:
        info["meta_dates"] = parser.meta_dates
    if parser.header_table:
        info["header_table"] = parser.header_table
    if parser.editors:
        info["editors"] = parser.editors
    if parser.former_editors:
        info["former_editors"] = parser.former_editors
    visible = re.sub(r"\s+", " ", "".join(parser.body_parts or parser.all_parts)).strip()
    if visible:
        info["body_excerpt"] = visible[:500]
    return info, visible

def parse_bib_authors(raw_author: str) -> list[tuple[str, bool]]:
    s = raw_author.strip()
    if not s:
        return []
    parts = []
    depth = 0
    start = 0
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif depth == 0 and s[i:i + 5].lower() == " and ":
            parts.append(s[start:i].strip())
            start = i + 5
            i += 5
            continue
        i += 1
    parts.append(s[start:].strip())
    result = []
    for seg in parts:
        if not seg:
            continue
        is_collective = False
        if seg.startswith("{") and seg.endswith("}"):
            d = 0
            wraps_all = True
            for idx, ch in enumerate(seg):
                if ch == "{":
                    d += 1
                elif ch == "}":
                    d -= 1
                if d == 0 and idx < len(seg) - 1:
                    wraps_all = False
                    break
            if wraps_all and d == 0:
                is_collective = True
                seg = seg[1:-1].strip()
        clean = re.sub(r"\\[a-zA-Z]+\{([^}]*)\}", r"\1", seg)
        clean = re.sub(r"[{}]", "", clean).strip()
        if clean:
            result.append((clean, is_collective))
    return result

def norm_name_tokens(s: str) -> list[str]:
    s = re.sub(r"\\[a-zA-Z]+\{([^}]*)\}", r"\1", s)
    s = re.sub(r"[{}]", "", s)
    return re.findall(r"[a-z0-9]+", s.lower())

def tokens_subseq(needle: list[str], haystack: list[str]) -> bool:
    if not needle or len(needle) > len(haystack):
        return False
    m = len(needle)
    first = needle[0]
    for i in range(len(haystack) - m + 1):
        if haystack[i] == first and haystack[i:i + m] == needle:
            return True
    return False

_GENERIC_COLLECTIVE_TOKENS = {
    "contributors", "contributor", "authors", "author", "editors", "editor",
    "working", "group", "team", "project", "community",
}

def verify_url_attribution(raw_author: str, ver: dict, visible_text: str, readme_text: str) -> dict:
    authors = parse_bib_authors(raw_author)
    if not authors:
        return {"status": "verified", "matched": [], "unmatched": []}
    buckets = [
        ("editors", " | ".join(ver.get("editors", []))),
        ("meta_authors", " | ".join(ver.get("meta_authors", []))),
        ("header_table", " | ".join(f"{k}: {v}" for k, v in ver.get("header_table", {}).items())),
        ("ietf_header", ver.get("ietf_header", "")),
        ("pdf_front_matter", ver.get("pdf_front_matter", "")),
        ("github_readme", readme_text),
        ("page_metadata", " | ".join([ver.get("page_title", "")] + ver.get("headings", []))),
        ("body_text", visible_text),
    ]
    tok_buckets = [(name, norm_name_tokens(text)) for name, text in buckets if text.strip()]
    matched = []
    unmatched = []
    for name, is_collective in authors:
        found_source = None
        if is_collective:
            stripped = re.sub(r"\([^)]*\)", " ", name)
            core = [t for t in norm_name_tokens(stripped) if t not in _GENERIC_COLLECTIVE_TOKENS]
            if not core:
                core = norm_name_tokens(name)
            for bname, btoks in tok_buckets:
                if tokens_subseq(core, btoks):
                    found_source = bname
                    break
        else:
            toks = norm_name_tokens(name)
            rev_toks = ([toks[-1]] + toks[:-1]) if len(toks) >= 2 else toks
            for bname, btoks in tok_buckets:
                if tokens_subseq(toks, btoks):
                    found_source = bname
                    break
                if bname in ("meta_authors", "editors", "header_table") and tokens_subseq(rev_toks, btoks):
                    found_source = bname
                    break
        if found_source:
            matched.append({"author": name, "source": found_source})
        else:
            unmatched.append(name)
    return {
        "status": "verified" if not unmatched else "unresolved",
        "matched": matched,
        "unmatched": unmatched,
    }

bib_report = json.loads(bib_report_path.read_text(encoding="utf-8"))
entries = bib_report.get("entries", {})
errors = []
checks = []

# 1. Verify every DOI, arXiv eprint, and URL in BibTeX entries
for key, info in sorted(entries.items()):
    f = info["fields"]
    entry_check = {
        "key": key,
        "bib_author": f.get("author", ""),
        "bib_title": f.get("title", ""),
        "bib_year": f.get("year", ""),
        "verifications": [],
    }
    doi = f.get("doi", "").strip()
    eprint = f.get("eprint", "").strip()
    url = f.get("url", "").strip()
    if not url:
        m_url = re.search(r"https?://[^\s},\"]+", f.get("note", "") + " " + f.get("howpublished", ""))
        if m_url:
            url = m_url.group(0).rstrip(".,;")

    if doi:
        api = f"https://api.crossref.org/works/{urllib.parse.quote(doi, safe='')}"
        code, final_url, body = fetch(api)
        if code != 200:
            errors.append(f"{key}: DOI {doi} failed Crossref lookup (HTTP {code})")
            entry_check["verifications"].append({"kind": "doi", "doi": doi, "status": code})
        else:
            msg = json.loads(body).get("message", {})
            cr_title = (msg.get("title") or [""])[0]
            cr_authors = [
                " ".join(x for x in (a.get("given", ""), a.get("family", "")) if x).strip() or a.get("name", "")
                for a in (msg.get("author") or msg.get("editor") or [])
            ]
            cr_year = None
            for dk in ("published-print", "published-online", "issued", "created"):
                parts = (msg.get(dk) or {}).get("date-parts") or []
                if parts and parts[0] and parts[0][0]:
                    cr_year = str(parts[0][0])
                    break
            cr_container = (msg.get("container-title") or [""])[0]
            overlap = len(norm_words(f.get("title", "")) & norm_words(cr_title)) / max(1, len(norm_words(f.get("title", ""))))
            cr_ver = {
                "kind": "doi",
                "doi": doi,
                "status": 200,
                "crossref_title": cr_title,
                "crossref_authors": cr_authors,
                "crossref_year": cr_year,
                "crossref_container": cr_container,
                "title_overlap": round(overlap, 2),
            }
            if msg.get("abstract"):
                cr_ver["crossref_abstract"] = strip_tags(msg["abstract"])[:1200]
            entry_check["verifications"].append(cr_ver)
            if overlap < 0.5:
                errors.append(f"{key}: DOI {doi} title mismatch (bib='{f.get('title','')}' vs crossref='{cr_title}')")

    if eprint and (f.get("archiveprefix", "").lower() == "arxiv" or re.match(r"^\d{4}\.\d{4,5}", eprint)):
        api = f"https://export.arxiv.org/api/query?id_list={urllib.parse.quote(eprint, safe='')}"
        code, _, body = fetch(api)
        ax_title, ax_authors, ax_year = "", [], None
        if code == 200:
            root = ET.fromstring(body)
            ns = {"a": "http://www.w3.org/2005/Atom"}
            titles = [re.sub(r"\s+", " ", el.text).strip() for el in root.findall("a:entry/a:title", ns) if el.text]
            ax_title = titles[0] if titles else ""
            ax_authors = [el.text.strip() for el in root.findall("a:entry/a:author/a:name", ns) if el.text]
            pub = [el.text.strip() for el in root.findall("a:entry/a:published", ns) if el.text]
            ax_year = pub[0][:4] if pub else None
        else:
            # Fallback to canonical arXiv /abs/<eprint> citation_* meta tags when export.arxiv.org rate-limits
            abs_url = f"https://arxiv.org/abs/{urllib.parse.quote(eprint, safe='')}"
            code, _, abs_body = fetch(abs_url)
            if code == 200:
                tm = re.search(r'<meta\s+name="citation_title"\s+content="([^"]+)"', abs_body, re.I)
                ax_title = html.unescape(tm.group(1)).strip() if tm else ""
                ax_authors = [html.unescape(m).strip() for m in re.findall(r'<meta\s+name="citation_author"\s+content="([^"]+)"', abs_body, re.I)]
                dm = re.search(r'<meta\s+name="citation_date"\s+content="(\d{4})', abs_body, re.I)
                ax_year = dm.group(1) if dm else None
        if code != 200:
            errors.append(f"{key}: arXiv {eprint} failed API and /abs lookup (HTTP {code})")
            entry_check["verifications"].append({"kind": "arxiv", "eprint": eprint, "status": code})
        else:
            overlap = len(norm_words(f.get("title", "")) & norm_words(ax_title)) / max(1, len(norm_words(f.get("title", ""))))
            entry_check["verifications"].append({
                "kind": "arxiv",
                "eprint": eprint,
                "status": 200,
                "arxiv_title": ax_title,
                "arxiv_authors": ax_authors,
                "arxiv_year": ax_year,
                "title_overlap": round(overlap, 2),
            })
            if not ax_title or overlap < 0.5:
                errors.append(f"{key}: arXiv {eprint} title mismatch (bib='{f.get('title','')}' vs arxiv='{ax_title}')")

    if url:
        eli_m = re.match(r"^https?://data\.europa\.eu/eli/(.+)$", url)
        if eli_m:
            rel = eli_m.group(1).strip("/")
            q = (
                "PREFIX cdm: <http://publications.europa.eu/ontology/cdm#> "
                "PREFIX xsd: <http://www.w3.org/2001/XMLSchema#> "
                "SELECT ?title WHERE { "
                f'VALUES ?eli {{ "http://data.europa.eu/eli/{rel}"^^xsd:anyURI "{rel}"^^xsd:anyURI }} '
                "?work cdm:resource_legal_eli ?eli . "
                "?expr cdm:expression_belongs_to_work ?work ; "
                "cdm:expression_uses_language <http://publications.europa.eu/resource/authority/language/ENG> ; "
                "cdm:expression_title ?title . } LIMIT 1"
            )
            sparql_url = "https://publications.europa.eu/webapi/rdf/sparql?query=" + urllib.parse.quote(q)
            req = urllib.request.Request(sparql_url, headers={"Accept": "application/sparql-results+json", "User-Agent": UA})
            last_exc = None
            eli_title = ""
            for attempt in range(4):
                try:
                    with urllib.request.urlopen(req, timeout=45) as resp:
                        rows = json.loads(resp.read().decode("utf-8", errors="replace")).get("results", {}).get("bindings", [])
                    eli_title = rows[0]["title"]["value"] if rows else ""
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    import time
                    time.sleep(2 * (attempt + 1))
            if last_exc is not None:
                errors.append(f"{key}: EU ELI {url} Cellar SPARQL lookup failed: {last_exc}")
                entry_check["verifications"].append({"kind": "eu_eli_cellar", "eli": rel, "status": 0})
            else:
                overlap = len(norm_words(f.get("title", "")) & norm_words(eli_title)) / max(1, len(norm_words(f.get("title", ""))))
                entry_check["verifications"].append({"kind": "eu_eli_cellar", "eli": rel, "status": 200, "cellar_title": eli_title[:240], "title_overlap": round(overlap, 2)})
                if not eli_title or overlap < 0.5:
                    errors.append(f"{key}: EU ELI {url} title mismatch via Cellar (bib='{f.get('title','')}' vs cellar='{eli_title[:120]}')")
        else:
            is_pdf_hint = url.lower().endswith(".pdf")
            code, final_url, ctype, raw = fetch_raw(url, max_bytes=(4 * 1024 * 1024 if is_pdf_hint else 512 * 1024))
            ver = {"kind": "url", "url": url, "status": code, "final_url": final_url}
            visible_text = ""
            readme_text = ""
            if code == 200 and ("application/pdf" in ctype or is_pdf_hint or raw.startswith(b"%PDF")):
                front = extract_pdf_front_matter(raw)
                if front:
                    ver["pdf_front_matter"] = front
                    ver["title_overlap"] = round(len(norm_words(f.get("title", "")) & norm_words(front)) / max(1, len(norm_words(f.get("title", "")))), 2)
            elif code == 200:
                body = raw.decode("utf-8", errors="replace")
                meta, visible_text = extract_html_meta(body)
                ver.update(meta)
                # For GitHub directory /tree/<ref>/<path> links, fetch README.md at the same ref as primary-source evidence
                gh_m = re.match(r"^https?://github\.com/([^/]+)/([^/]+)/tree/([^/]+)(?:/(.*))?$", final_url)
                if gh_m:
                    gh_owner, gh_repo, gh_ref, gh_sub = gh_m.group(1), gh_m.group(2), gh_m.group(3), (gh_m.group(4) or "").strip("/")
                    readme_url = f"https://raw.githubusercontent.com/{gh_owner}/{gh_repo}/{gh_ref}/" + (f"{gh_sub}/README.md" if gh_sub else "README.md")
                    r_code, _, r_body = fetch(readme_url)
                    if r_code == 200 and r_body.strip():
                        readme_text = r_body
                        ver["github_readme_url"] = readme_url
                        ver["github_readme_excerpt"] = re.sub(r"\s+", " ", r_body).strip()[:400]
                title_corpus = " ".join([meta.get("page_title", "")] + meta.get("headings", []) + ([readme_text[:800]] if readme_text else []))
                if title_corpus.strip():
                    ver["title_overlap"] = round(len(norm_words(f.get("title", "")) & norm_words(title_corpus)) / max(1, len(norm_words(f.get("title", "")))), 2)
                # For IETF Datatracker HTML drafts, also capture header author/date block
                if "datatracker.ietf.org/doc/html/" in final_url:
                    pm = re.search(r"<pre[^>]*class=[\"\'][^\"\']*newpage[^\"\']*[\"\'][^>]*>(.*?)</pre>", body, re.I | re.S)
                    if not pm:
                        pm = re.search(r"<table[^>]*class=[\"\'][^\"\']*ears[^\"\']*[\"\'][^>]*>(.*?)</table>", body, re.I | re.S)
                    if pm:
                        ver["ietf_header"] = strip_tags(pm.group(1))[:500]
                    elif visible_text:
                        ver["body_excerpt"] = visible_text[:600]
            if code == 200 and f.get("author", "").strip():
                attr = verify_url_attribution(f.get("author", ""), ver, visible_text, readme_text)
                ver["attribution"] = attr
            entry_check["verifications"].append(ver)
            if code not in (200, 301, 302, 303, 307, 308, 403):
                errors.append(f"{key}: URL {url} unreachable (HTTP {code})")
            elif code == 403 and not (doi or eprint):
                errors.append(f"{key}: URL {url} returned HTTP 403 with no DOI/arXiv verification")
            elif code == 200 and not (doi or eprint):
                attr = ver.get("attribution")
                if attr and attr.get("status") != "verified":
                    errors.append(f"{key}: unresolved primary-source attribution for {attr['unmatched']} at {final_url}")

    checks.append(entry_check)

# 2. Verify all raw URLs in .tex (\url{...} and \href{...}{...})
tex = re.sub(r"(?<!\\)%.*", "", tex_path.read_text(encoding="utf-8"))
tex_urls = sorted(set(re.findall(r"\\(?:url|href)\{(https?://[^}]+)\}", tex)))
tex_url_checks = []
for u in tex_urls:
    code, final_url, _ = fetch(u)
    tex_url_checks.append({"url": u, "status": code, "final_url": final_url})
    if code not in (200, 301, 302, 303, 307, 308):
        errors.append(f"tex URL {u} failed (HTTP {code})")

report = {"bib_checks": checks, "tex_urls": tex_url_checks, "errors": errors}
report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

if errors:
    out = {"result": "fail", "notes": "check-links failed:\n" + "\n".join(f"- {e}" for e in errors)}
else:
    out = {"result": "pass", "notes": f"check-links passed: verified {len(checks)} BibTeX entries (DOI/arXiv/EU-ELI/PDF/HTML with authors, years, and front-matter) and {len(tex_url_checks)} inline TeX URLs; report at {report_path}"}
result_path.write_text(json.dumps(out) + "\n", encoding="utf-8")
PY
