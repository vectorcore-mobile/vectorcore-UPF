#!/usr/bin/env python3
"""Ad-hoc spec-extraction helper for Stage A Phase 2. Prints paragraphs and
tables in document order between two heading-text markers (start inclusive,
stop exclusive), or all tables whose preceding heading paragraph matches a
substring. Not part of the shipped project — throwaway tooling for the
CLAUDE.md Step 1 spec-review pass."""
import sys
import docx
from docx.document import Document as _Document
from docx.oxml.text.paragraph import CT_P
from docx.oxml.table import CT_Tbl
from docx.table import Table
from docx.text.paragraph import Paragraph


def iter_block_items(parent):
    if isinstance(parent, _Document):
        parent_elm = parent.element.body
    else:
        parent_elm = parent._element
    for child in parent_elm.iterchildren():
        if isinstance(child, CT_P):
            yield Paragraph(child, parent)
        elif isinstance(child, CT_Tbl):
            yield Table(child, parent)


def table_to_text(t):
    lines = []
    for row in t.rows:
        cells = [c.text.strip().replace("\n", " / ") for c in row.cells]
        lines.append(" | ".join(cells))
    return "\n".join(lines)


def main():
    path = sys.argv[1]
    mode = sys.argv[2]
    d = docx.Document(path)
    items = list(iter_block_items(d))

    if mode == "find":
        needle = sys.argv[3].lower()
        for i, it in enumerate(items):
            if isinstance(it, Paragraph) and needle in it.text.lower():
                print(f"[{i}] PARA: {it.text}")
    elif mode == "range":
        start, end = int(sys.argv[3]), int(sys.argv[4])
        for i in range(start, min(end, len(items))):
            it = items[i]
            if isinstance(it, Paragraph):
                if it.text.strip():
                    print(f"[{i}] P: {it.text}")
            else:
                print(f"[{i}] TABLE:\n{table_to_text(it)}\n")


if __name__ == "__main__":
    main()
