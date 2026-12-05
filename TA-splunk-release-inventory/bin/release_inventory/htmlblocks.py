"""Minimal, non-executing HTML outline extraction.

Produces an ordered list of blocks (headings, paragraphs and tables) using
only ``html.parser``.  Scripts and styles are skipped, never executed.
"""

import re
from html.parser import HTMLParser

_WS = re.compile(r"\s+")

HEADING_TAGS = ("h1", "h2", "h3", "h4", "h5", "h6")
# Inline tags (b, strong, span, time, a) must NOT split paragraphs: vendor
# pages render "<b>Published:</b> 2026-02-18" as one logical field.
BLOCK_TAGS = ("p", "li", "dt", "dd", "caption", "div", "section", "article", "header", "footer", "main", "pre")
SKIP_TAGS = ("script", "style", "noscript", "template", "svg")


def clean(text):
    return _WS.sub(" ", text or "").strip()


class Block(object):
    def __init__(self, kind, text="", level=None, rows=None, header=None, links=None):
        self.kind = kind  # heading | para | table | title
        self.text = text
        self.level = level
        self.rows = rows or []  # list of list of cell text (body rows)
        self.header = header or []  # header cell text
        self.links = links or []

    def __repr__(self):  # pragma: no cover
        return "Block(%s, %r)" % (self.kind, self.text[:40] if self.text else self.header)


class _Outline(HTMLParser):
    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.blocks = []
        self.links = []  # (href, text)
        self._skip = 0
        self._text = []
        self._heading = None
        self._title = False
        self._table_depth = 0
        self._table = None
        self._row = None
        self._cell = None
        self._cell_is_header = False
        self._row_has_td = False
        self._link = None
        self._in_thead = False

    # text accumulation helpers
    def _flush_para(self):
        text = clean("".join(self._text))
        self._text = []
        if text and self._table_depth == 0 and self._heading is None:
            self.blocks.append(Block("para", text))

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in SKIP_TAGS:
            self._skip += 1
            return
        if self._skip:
            return
        attrs = dict(attrs)
        if tag == "a":
            self._link = [attrs.get("href") or "", []]
        if tag == "title":
            self._title = True
            self._text = []
            return
        if tag == "br" and self._cell is not None:
            self._cell.append("\n")
            return
        if tag == "table":
            self._flush_para()
            self._table_depth += 1
            if self._table_depth == 1:
                self._table = {"header": None, "rows": [], "caption": ""}
            return
        if self._table_depth == 1:
            if tag == "thead":
                self._in_thead = True
            elif tag == "tr":
                self._row = []
                self._row_has_td = False
            elif tag in ("td", "th"):
                self._cell = []
                self._cell_is_header = tag == "th"
                if tag == "td":
                    self._row_has_td = True
            return
        if tag in HEADING_TAGS:
            self._flush_para()
            self._heading = (int(tag[1]), [])
            return
        if tag in BLOCK_TAGS or tag == "br":
            self._flush_para()

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in SKIP_TAGS:
            if self._skip:
                self._skip -= 1
            return
        if self._skip:
            return
        if tag == "a" and self._link is not None:
            href, parts = self._link
            self.links.append((href, clean("".join(parts))))
            self._link = None
        if tag == "title" and self._title:
            self._title = False
            self.blocks.append(Block("title", clean("".join(self._text))))
            self._text = []
            return
        if tag == "table" and self._table_depth:
            self._table_depth -= 1
            if self._table_depth == 0 and self._table is not None:
                t = self._table
                self.blocks.append(Block("table", text=t["caption"], rows=t["rows"], header=t["header"] or []))
                self._table = None
            return
        if self._table_depth == 1:
            if tag in ("td", "th") and self._cell is not None:
                text = "".join(self._cell)
                text = "\n".join(clean(x) for x in text.split("\n"))
                if self._row is None:  # <td> without an open <tr> (malformed markup)
                    self._row = []
                    self._row_has_td = tag == "td"
                self._row.append(text.strip())
                self._cell = None
            elif tag == "tr" and self._row is not None:
                if self._table["header"] is None and (self._in_thead or not self._row_has_td):
                    self._table["header"] = self._row
                elif self._row:
                    self._table["rows"].append(self._row)
                self._row = None
            elif tag == "thead":
                self._in_thead = False
            return
        if self._heading is not None and tag in HEADING_TAGS:
            level, parts = self._heading
            self.blocks.append(Block("heading", clean("".join(parts)), level=level))
            self._heading = None
            return
        if tag in BLOCK_TAGS:
            self._flush_para()

    def handle_data(self, data):
        if self._skip:
            return
        if self._link is not None:
            self._link[1].append(data)
        if self._title:
            self._text.append(data)
            return
        if self._table_depth >= 1:
            if self._cell is not None:
                self._cell.append(data)
            elif self._table is not None and self._row is None:
                self._table["caption"] = clean(self._table["caption"] + " " + data)
            return
        if self._heading is not None:
            self._heading[1].append(data)
            return
        self._text.append(data)

    def close(self):
        HTMLParser.close(self)
        self._flush_para()


def parse(html_text):
    p = _Outline()
    p.feed(html_text)
    p.close()
    return p.blocks, p.links


def tables_with_context(blocks):
    """Yield (table_block, nearest_heading_text, following_paras)."""
    heading = ""
    for i, block in enumerate(blocks):
        if block.kind == "heading":
            heading = block.text
        elif block.kind == "table":
            notes = []
            j = i + 1
            while j < len(blocks) and blocks[j].kind == "para":
                notes.append(blocks[j].text)
                j += 1
            yield block, heading, notes
