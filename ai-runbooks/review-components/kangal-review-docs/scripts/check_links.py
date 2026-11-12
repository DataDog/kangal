#!/usr/bin/env python3
# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

"""Validate Markdown links used by the Kangal docs site."""

from __future__ import annotations

import argparse
from concurrent import futures
import html
from pathlib import Path
import re
import sys
from urllib import error, parse, request


REF_RE = re.compile(r"^\s*\[(?!\^)([^\]]+)\]:\s+(\S+)", re.MULTILINE)
HTML_LINK_RE = re.compile(r"""(?:href|src)=["']([^"']+)["']""", re.IGNORECASE)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
ID_RE = re.compile(r"""\b(?:id|name)=["']([^"']+)["']""", re.IGNORECASE)
ATTR_ID_RE = re.compile(r"\s+\{#([A-Za-z0-9_.:-]+)\}\s*$")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
UNESCAPED_WHITESPACE_RE = re.compile(r"(?<!\\)\s+")


def slugify(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = html.unescape(text)
    text = re.sub(r"[^\w\- ]+", "", text, flags=re.UNICODE)
    text = re.sub(r"\s+", "-", text.strip().lower())
    return text


def without_code_blocks(text: str) -> str:
    lines: list[str] = []
    fence_char = ""
    fence_len = 0

    for line in text.splitlines(keepends=True):
        match = FENCE_RE.match(line)
        if match:
            fence = match.group(1)
            rest = match.group(2)
            char = fence[0]
            length = len(fence)
            if not fence_char:
                fence_char = char
                fence_len = length
            elif char == fence_char and length >= fence_len and rest.strip() == "":
                fence_char = ""
                fence_len = 0
            lines.append("\n" if line.endswith("\n") else "")
            continue

        if fence_char:
            lines.append("\n" if line.endswith("\n") else "")
        else:
            lines.append(line)

    return "".join(lines)


def anchors_for(path: Path) -> set[str]:
    text = without_code_blocks(path.read_text(encoding="utf-8"))
    anchors: set[str] = set()
    counts: dict[str, int] = {}

    for match in ID_RE.finditer(text):
        anchors.add(match.group(1))

    for match in HEADING_RE.finditer(text):
        heading = match.group(2).strip()
        explicit = ATTR_ID_RE.search(heading)
        if explicit:
            anchors.add(explicit.group(1))
            heading = ATTR_ID_RE.sub("", heading).strip()

        base = slugify(heading)
        if not base:
            continue
        count = counts.get(base, 0)
        counts[base] = count + 1
        anchors.add(base if count == 0 else f"{base}_{count}")

    return anchors


def iter_markdown(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()

    def add_file(path: Path) -> None:
        resolved = path.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        files.append(path)

    for path in paths:
        if path.is_dir():
            for md_path in sorted(path.rglob("*.md")):
                add_file(md_path)
        elif path.suffix == ".md":
            add_file(path)
    return files


def normalize_link(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("<"):
        end = raw.find(">")
        if end != -1:
            return raw[1:end].strip()
    return UNESCAPED_WHITESPACE_RE.split(raw, maxsplit=1)[0].strip()


def inline_link_end(text: str, start: int) -> int | None:
    depth = 0
    quote = ""
    angle = False
    escaped = False

    for idx, ch in enumerate(text[start:], start=start):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = ""
            continue
        if angle:
            if ch == ">":
                angle = False
            continue
        if ch == "<":
            angle = True
            continue
        if ch in {'"', "'"} and (idx == start or text[idx - 1].isspace()):
            quote = ch
            continue
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            if depth == 0:
                return idx
            depth -= 1

    return None


def inline_label_end(text: str, start: int) -> int | None:
    depth = 0
    escaped = False

    for idx, ch in enumerate(text[start:], start=start):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[":
            depth += 1
            continue
        if ch == "]":
            if depth == 0:
                return idx
            depth -= 1

    return None


def inline_links(text: str) -> list[str]:
    links: list[str] = []
    pos = 0

    while pos < len(text):
        start = text.find("[", pos)
        if start == -1:
            break
        if start > 0 and text[start - 1] in {"!", "\\"}:
            pos = start + 1
            continue

        end_label = inline_label_end(text, start + 1)
        if end_label is None:
            break
        if "\n" in text[start + 1:end_label]:
            pos = start + 1
            continue
        if end_label + 1 >= len(text) or text[end_label + 1] != "(":
            pos = end_label + 1
            continue

        link_start = end_label + 2
        link_end = inline_link_end(text, link_start)
        if link_end is None:
            pos = link_start
            continue

        links.append(normalize_link(text[link_start:link_end]))
        pos = link_end + 1

    return links


def links_in(path: Path) -> list[str]:
    text = without_code_blocks(path.read_text(encoding="utf-8"))
    links = inline_links(text)
    links.extend(normalize_link(m.group(2)) for m in REF_RE.finditer(text))
    links.extend(normalize_link(m.group(1)) for m in HTML_LINK_RE.finditer(text))
    return [link for link in links if link]


def resolve_local(source: Path, docs_root: Path, link: str) -> tuple[Path, str]:
    split = parse.urlsplit(link)
    raw_path = parse.unquote(split.path)
    fragment = parse.unquote(split.fragment)

    if raw_path in ("", "."):
        return source, fragment

    if raw_path.startswith("/"):
        target = docs_root / raw_path.lstrip("/")
    else:
        target = source.parent / raw_path

    if target.suffix == ".html":
        target = target.with_suffix(".md")
    if target.is_dir():
        target = target / "index.md"

    return target.resolve(), fragment


def is_access_challenge(exc: error.HTTPError) -> bool:
    return exc.headers.get("cf-mitigated", "").lower() == "challenge"


def check_external(url: str, timeout: float) -> tuple[str, str | None]:
    headers = {"User-Agent": "kangal-doc-link-check/1.0", "Range": "bytes=0-0"}

    def fetch(method: str) -> tuple[str, str | None]:
        req = request.Request(url, headers=headers, method=method)
        try:
            with request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 400:
                    return "ok", None
                return "failed", f"HTTP {resp.status}"
        except error.HTTPError as exc:
            if is_access_challenge(exc):
                return "unverified", f"HTTP {exc.code} challenge"
            return "failed", f"HTTP {exc.code}"
        except Exception as exc:  # noqa: BLE001 - produce reviewer output.
            return "failed", str(exc)

    head_status, head_error = fetch("HEAD")
    if head_status == "ok":
        return "ok", None

    get_status, get_error = fetch("GET")
    if get_status == "ok":
        return "ok", None
    if head_status == "unverified" or get_status == "unverified":
        return "unverified", f"HEAD: {head_error}; GET: {get_error}"
    return "failed", f"HEAD: {head_error}; GET: {get_error}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", default=["docs"], help="Markdown files or directories to check")
    parser.add_argument("--docs-root", default="docs", help="Docs root for absolute site links")
    parser.add_argument("--external", action="store_true", help="Validate http(s) links")
    parser.add_argument("--jobs", type=int, default=8, help="External link checks to run in parallel")
    parser.add_argument("--timeout", type=float, default=10.0, help="External link timeout in seconds")
    args = parser.parse_args()

    docs_root = Path(args.docs_root).resolve()
    files = iter_markdown([Path(p) for p in args.paths])
    anchors = {path.resolve(): anchors_for(path) for path in files}
    failures: list[str] = []
    warnings: list[str] = []
    external_links: dict[str, set[Path]] = {}

    for source in files:
        for link in links_in(source):
            scheme_link = link.lower()
            if scheme_link.startswith(("mailto:", "tel:", "javascript:", "data:")):
                continue
            if scheme_link.startswith(("http://", "https://")):
                external_links.setdefault(link, set()).add(source)
                continue

            target, fragment = resolve_local(source.resolve(), docs_root, link)
            if not target.exists():
                failures.append(f"{source}: missing local link target: {link}")
                continue
            if fragment and target.suffix == ".md":
                target_anchors = anchors.get(target)
                if target_anchors is None:
                    target_anchors = anchors_for(target)
                    anchors[target] = target_anchors
                if fragment not in target_anchors:
                    failures.append(f"{source}: missing anchor #{fragment} in {target}")

    if external_links and args.external:
        with futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            checks = {
                pool.submit(check_external, url, args.timeout): url
                for url in sorted(external_links)
            }
            for future in futures.as_completed(checks):
                url = checks[future]
                status, err = future.result()
                if status == "failed" and err:
                    sources = ", ".join(str(p) for p in sorted(external_links[url], key=str))
                    failures.append(f"{sources}: external link failed: {url} ({err})")
                elif status == "unverified" and err:
                    sources = ", ".join(str(p) for p in sorted(external_links[url], key=str))
                    warnings.append(f"{sources}: external link unverified: {url} ({err})")
    elif external_links:
        print(f"Skipped {len(external_links)} external links; pass --external to validate them.")

    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    print(f"Validated links in {len(files)} Markdown files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
