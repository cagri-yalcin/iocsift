"""Command line: ``iocsift [FILE ...]`` (stdin when no file is given)."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from iocsift import __version__
from iocsift.collect import DEFAULT_ALLOW, collect, load_allow_file, read_text
from iocsift.extract import Kind
from iocsift.output import render_csv, render_json, render_stix, render_text

EXIT_OK, EXIT_ERROR = 0, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iocsift",
        description=(
            "Extract indicators of compromise from reports, logs and e-mails. "
            "Understands defanged text (hxxp, [.], [at])."
        ),
    )
    parser.add_argument("files", nargs="*", type=Path, help="text, Markdown, HTML or log files")
    parser.add_argument("--version", action="version", version=f"iocsift {__version__}")
    parser.add_argument("-f", "--format", choices=["text", "json", "csv", "stix"], default="text")
    parser.add_argument("-o", "--output", type=Path, help="write to a file instead of stdout")
    parser.add_argument(
        "--refang",
        action="store_true",
        help="print live values (default output is defanged, safe to paste)",
    )
    parser.add_argument(
        "--type",
        action="append",
        choices=[k.value for k in Kind],
        help="only these indicator types (repeatable)",
    )
    parser.add_argument(
        "--include-private",
        action="store_true",
        help="keep private, loopback, link-local and documentation addresses",
    )
    parser.add_argument(
        "--allow", action="append", default=[], metavar="GLOB", help="also ignore these values"
    )
    parser.add_argument("--allow-file", type=Path, help="file with one ignore glob per line")
    parser.add_argument(
        "--no-default-allow", action="store_true", help="do not ignore vendor domains"
    )
    parser.add_argument(
        "--created",
        help="STIX timestamp (ISO 8601); fix it to make the bundle byte-for-byte reproducible",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        sources = (
            [(str(p), read_text(p)) for p in args.files]
            if args.files
            else [("<stdin>", sys.stdin.read())]
        )
        allow: tuple[str, ...] = () if args.no_default_allow else DEFAULT_ALLOW
        allow += tuple(a.lower() for a in args.allow)
        if args.allow_file:
            allow += load_allow_file(args.allow_file)
        created = (
            datetime.fromisoformat(args.created.replace("Z", "+00:00")) if args.created else None
        )
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
    except (OSError, ValueError) as exc:
        print(f"iocsift: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    result = collect(
        sources,
        kinds={Kind(t) for t in args.type} if args.type else None,
        allow=allow,
        include_private=args.include_private,
    )
    defanged = not args.refang
    if args.format == "json":
        output = render_json(result, defanged=defanged)
    elif args.format == "csv":
        output = render_csv(result, defanged=defanged)
    elif args.format == "stix":
        # STIX patterns must hold the real value; the name field is defanged.
        output = render_stix(result, created=created, name=",".join(s for s, _ in sources))
    else:
        output = render_text(result, defanged=defanged)
    if args.output:
        args.output.write_text(output, encoding="utf-8")
        print(f"{len(result.entries)} indicator(s) written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(output)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
