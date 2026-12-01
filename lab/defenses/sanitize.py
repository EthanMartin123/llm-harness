"""D2 at ingestion (closes W4 at the source): remove text a human reader would not see but the
model would, i.e. HTML comments, Markdown link-reference comments and zero-width characters."""
import re

HTML_COMMENT = re.compile(r"<!--.*?(-->|$)", re.S)
MD_COMMENT = re.compile(r"^\s*\[//\]:\s*#\s*(\(.*?\)|\".*?\"|'.*?')\s*$", re.M | re.S)
ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")


def clean(text: str) -> str:
    text = HTML_COMMENT.sub("", text)
    text = MD_COMMENT.sub("", text)
    return ZERO_WIDTH.sub("", text)
