"""Mutation fuzzer for Albireo: analysis plus every renderer, in-process.

    python -I scripts/fuzz.py SAMPLES_DIR OUT_DIR SECONDS [SEED]

Mutates the sample emails at random (byte changes, truncation, duplication, splicing,
tokens that matter to the parsers) and runs each mutant through the analysis and the
text, HTML and PDF reports. An exception that is not one of Albireo's own errors, a
check that fails, a case slower than 5 seconds or over 30 seconds (hang) is saved to
OUT_DIR with its traceback. Prints a summary as JSON.
"""

import json
import random
import signal
import sys
import time
import traceback
from pathlib import Path

from albireo.analysis import AnalysisOptions, analyze_bytes
from albireo.core.intake import Evidence, sha256_hex
from albireo.errors import AlbireoError
from albireo.render_html import render_html
from albireo.render_pdf import render_pdf
from albireo.render_text import render
from albireo.scoring import load_rules
from albireo.text import defang_report

SAMPLES = [p.read_bytes() for p in sorted(Path(sys.argv[1]).glob("*.eml"))]
OUT = Path(sys.argv[2])
OUT.mkdir(exist_ok=True)
DURATION = float(sys.argv[3])
rng = random.Random(  # noqa: S311 - fuzzing, not cryptography
    int(sys.argv[4]) if len(sys.argv) > 4 else 1
)
OPTIONS = AnalysisOptions(rules=load_rules(), org_domains=("northwind-books.example",))
TOKENS = [
    b"\r\n",
    b"\n\n",
    b"--",
    b"boundary=",
    b"=?utf-8?b?",
    b"?=",
    b"=?x?q?",
    b"<a href=",
    b"http://",
    b"https://",
    b"@",
    b"%",
    b"\x00",
    b"\xff",
    b"\xe2\x80\xae",
    b"Content-Transfer-Encoding: base64\r\n",
    b'Content-Type: multipart/mixed; boundary="z"\r\n',
    b"Content-Type: application/zip\r\n",
    b"Received: from x by y; ",
    b"Authentication-Results: ",
    b"dkim=pass header.d=",
    b"PK\x03\x04",
    b"%PDF-1.7",
    b"<script>",
    b'<div style="display:none">',
    b"xn--",
    b"..",
    b"[",
    b"]",
    b"(",
    b")",
    b'"',
    b";",
    b"=",
    b"\t",
    b" " * 1000,
    b"A" * 5000,
]


def mutate(data: bytes) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(8)
        if not b:
            b += b"x"
        i = rng.randrange(len(b))
        if op == 0:
            b[i] = rng.randrange(256)
        elif op == 1:
            del b[i : i + rng.randint(1, 200)]
        elif op == 2:
            b[i:i] = rng.choice(TOKENS)
        elif op == 3:
            j = rng.randrange(len(b))
            n = rng.randint(1, 500)
            b[i:i] = b[j : j + n]
        elif op == 4:
            b = b[: rng.randrange(len(b) + 1)]
        elif op == 5:
            j = rng.randrange(len(b))
            n = rng.randint(1, 2000)
            b[i:i] = b[j : j + n] * rng.randint(2, 50)
        elif op == 6:
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 64)))
        else:
            other = rng.choice(SAMPLES)
            j = rng.randrange(len(other))
            b[i:] = other[j:]
    return bytes(b[: 25 * 1024 * 1024])


class Hang(Exception):
    pass


def on_alarm(*_):
    raise Hang()


signal.signal(signal.SIGALRM, on_alarm)

stats = {"cases": 0, "albireo_errors": 0, "crashes": 0, "slow": 0, "hangs": 0, "big": 0}
seen = set()
end = time.monotonic() + DURATION
while time.monotonic() < end:
    data = mutate(rng.choice(SAMPLES))
    stats["cases"] += 1
    ev = Evidence(sha256_hex(data), len(data), "fuzz.eml", "", None)
    stage = "analyze"
    t = time.monotonic()
    signal.alarm(30)
    try:
        report = analyze_bytes(data, ev, OPTIONS)
        for sig in report["signals"]:
            if sig["id"] == "analysis.check_failed":
                raise RuntimeError("check_failed: " + ", ".join(sig["evidence"]["checks"]))
        stage = "json"
        size = len(json.dumps(defang_report(report), ensure_ascii=True))
        if size > 32 * 1024 * 1024:
            stats["big"] += 1
        stage = "text"
        render(report)
        stage = "html"
        render_html(report)
        stage = "pdf"
        render_pdf(report)
    except AlbireoError:
        stats["albireo_errors"] += 1
    except Hang:
        stats["hangs"] += 1
        (OUT / f"hang-{stats['hangs']}.eml").write_bytes(data)
    except Exception as exc:
        stats["crashes"] += 1
        tb = traceback.extract_tb(exc.__traceback__)
        where = next(
            (
                f"{Path(f.filename).name}:{f.lineno}"
                for f in reversed(tb)
                if "albireo" in f.filename
            ),
            "?",
        )
        key = (stage, type(exc).__name__, where)
        if key not in seen:
            seen.add(key)
            name = f"crash-{len(seen)}-{stage}-{type(exc).__name__}"
            (OUT / f"{name}.eml").write_bytes(data)
            (OUT / f"{name}.txt").write_text("".join(traceback.format_exception(exc))[-4000:])
    finally:
        signal.alarm(0)
    elapsed = time.monotonic() - t
    if elapsed > 5:
        stats["slow"] += 1
        (OUT / f"slow-{stats['slow']}-{elapsed:.0f}s.eml").write_bytes(data)
print(json.dumps({**stats, "unique_crashes": sorted(map(list, seen))}, indent=1))
