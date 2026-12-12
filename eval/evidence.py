"""完了した評価資料を新しいディレクトリに保存し、記録内容の一致を確認する。"""

import argparse
import csv
import hashlib
import io
import json
import math
import re
from pathlib import Path

FILES = ("settings.txt", "targets.tsv", "trials.tsv", "versions.txt")
KILLS = {"output", "property", "timeout", "stateful"}
OUTCOMES = KILLS | {"none", "original", "flaky", "error"}


def rows(stream):
    seen = set()
    labels = {}
    for line, row in enumerate(csv.reader(stream, delimiter="\t", quoting=csv.QUOTE_NONE), 1):
        if len(row) not in (9, 10):
            raise ValueError(f"trials.tsvの{line}行目の列数が不正です")
        target, variant, attempt, result, execs, _, _, seconds, label = row[:9]
        if not target or not variant or not label or not attempt.isdecimal() or int(attempt) < 1:
            raise ValueError(f"{line}行目の試行識別子が不正です")
        key = target, variant, int(attempt)
        if key in seen or labels.setdefault(target, label) != label:
            raise ValueError(f"{line}行目に重複またはラベルの不一致があります")
        seen.add(key)
        if result not in OUTCOMES:
            raise ValueError(f"{line}行目の結果が不明です")
        if execs not in ("?", "") and not execs.isdecimal():
            raise ValueError(f"{line}行目の回数が不正です")
        if seconds not in ("?", "") and (
            not re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)", seconds)
            or not math.isfinite(float(seconds))
        ):
            raise ValueError(f"{line}行目の秒数が不正です")
        yield row
    if not seen:
        raise ValueError("試行がありません")


def contents(path):
    if (path / "errors").exists():
        raise ValueError("実行エラーの記録があります")
    data = {name: (path / name).read_bytes() for name in FILES}
    if any(not value.strip() for value in data.values()):
        raise ValueError("空の資料があります")
    return data


def metadata(kind, dataset, revision, diff, environment, data):
    if kind not in ("B1", "B2") or not all(isinstance(v, str) and v.strip() for v in
                                           (dataset, revision, diff, environment)):
        raise ValueError("種別または実験情報が不正です")
    if not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", revision) or not re.fullmatch("clean|[0-9a-f]{64}", diff):
        raise ValueError("評価コードのリビジョンまたは差分のSHA-256が不正です")
    return dict(schema=1, benchmark=kind, dataset=dataset, revision=revision, diff=diff,
                environment=environment, sha256={k: hashlib.sha256(v).hexdigest() for k, v in data.items()})


def archive(source, dest, kind, dataset, revision, diff, environment):
    data = contents(source)
    manifest = metadata(kind, dataset, revision, diff, environment, data)
    dest.mkdir()
    for name, value in data.items():
        with (dest / name).open("xb") as stream:
            stream.write(value)
    with (dest / "manifest.json").open("x", encoding="utf8") as stream:
        json.dump(manifest, stream, indent=2, ensure_ascii=False)


def verify(path, kind):
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf8"))
    if not isinstance(manifest, dict):
        raise ValueError("マニフェストの形式が不正です")
    data = contents(path)
    expected = metadata(kind, *(manifest.get(k) for k in ("dataset", "revision", "diff", "environment")), data)
    if manifest != expected:
        raise ValueError("種別、スキーマまたは資料のハッシュが一致しません")
    return manifest["dataset"], {name: io.StringIO(value.decode("utf8")) for name, value in data.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("kind", choices=("B1", "B2"))
    for field in ("dataset", "revision", "diff", "environment"):
        parser.add_argument("--" + field, required=True)
    try:
        archive(**vars(parser.parse_args()))
    except (OSError, ValueError) as error:
        parser.error(str(error))
