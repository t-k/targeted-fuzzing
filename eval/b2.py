#!/usr/bin/env python3
"""B2（実バグ再現ベンチマーク）を同条件で実行し、evidence.py互換の評価資料を生成する。"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

EXECS_RE = re.compile(r"^stat::number_of_executed_units:\s*([0-9]+)\s*$", re.MULTILINE)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_lf_artifact(art_dir: Path) -> Path | None:
    if not art_dir.is_dir():
        return None
    for p in sorted(art_dir.iterdir()):
        if p.is_file() and (
            p.name.startswith("crash-")
            or p.name.startswith("timeout-")
            or p.name.startswith("oom-")
        ):
            return p
    return None


def _reproduce(
    binary: str,
    artifact: Path,
    env: dict[str, str],
    timeout_sec: int,
    rss_limit_mb: int,
    work: Path,
    is_tf: bool,
    expected_kind: str,
    expected_re: re.Pattern | None,
) -> tuple[bool, str]:
    """単体再生で元の障害種別が再現するか検証する。(reproduced, actual_kind)"""
    repro_art = work / "repro_art"
    repro_art.mkdir(parents=True, exist_ok=True)
    repro_summary = work / "repro_summary.json"
    cmd = [
        binary,
        f"-timeout={timeout_sec}",
        f"-rss_limit_mb={rss_limit_mb}",
        f"-artifact_prefix={repro_art}/",
    ]
    if is_tf:
        cmd.append(f"-tf_summary={repro_summary}")
    cmd.append(str(artifact))
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(work),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=max(timeout_sec + 5, 10),
        )
    except subprocess.TimeoutExpired as exc:
        # 外部タイムアウトは元もタイムアウトかつ期待診断（指定時）に一致するときだけ再現とみなす
        if expected_kind != "timeout":
            return False, "none"
        stderr_raw = exc.stderr or b""
        stderr_text = stderr_raw.decode("utf-8", errors="replace") if isinstance(stderr_raw, bytes) else str(stderr_raw)
        if expected_re is not None and not expected_re.search(stderr_text):
            return False, "timeout"
        return True, "timeout"

    stderr_text = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode == 0:
        return False, "none"

    actual_kind = "crash"
    if is_tf:
        if proc.returncode != 77:
            return False, "none"
        if repro_summary.is_file():
            try:
                sd = json.loads(repro_summary.read_text(encoding="utf-8"))
                st = str(sd.get("status", ""))
                if st not in ("crash", "timeout", "oom"):
                    return False, "none"
                actual_kind = st
            except (OSError, ValueError, TypeError):
                return False, "none"
        else:
            if "TF_FUZZER: timeout" in stderr_text:
                actual_kind = "timeout"
            elif "TF_FUZZER: oom" in stderr_text:
                actual_kind = "oom"
    else:
        # libFuzzerの引数エラー(rc=1/2)ではなくクラッシュ・タイムアウト・OOMであることを確認
        if proc.returncode == 2 and "ERROR:" not in stderr_text and "TF_FUZZER:" not in stderr_text:
            return False, "none"
        if "ERROR: libFuzzer: timeout" in stderr_text or "TF_FUZZER: timeout" in stderr_text:
            actual_kind = "timeout"
        elif "ERROR: libFuzzer: out-of-memory" in stderr_text or "TF_FUZZER: oom" in stderr_text:
            actual_kind = "oom"
        else:
            actual_kind = "crash"

    if actual_kind != expected_kind:
        return False, actual_kind
    if expected_re is not None and not expected_re.search(stderr_text):
        return False, actual_kind
    return True, actual_kind


def run_trial(
    target: dict,
    variant: str,
    attempt: int,
    cfg: dict,
    errors_dir: Path,
    artifacts_dir: Path,
) -> tuple[str, str, int, str, str, str, str]:
    """1試行を実行し (target_id, variant, attempt, result, execs, seconds, label) を返す。"""
    tid = target["id"]
    label = target["label"]
    binary = target["binaries"][variant]
    is_tf = variant.startswith("tf_") or target.get("engine_kinds", {}).get(variant) == "tf"

    runs = int(cfg["runs"])
    secs = int(cfg["secs"])
    max_len = int(cfg.get("max_len", 4096))
    timeout_sec = int(cfg.get("timeout", 10))
    rss_limit_mb = int(cfg.get("rss_limit_mb", 2048))
    expected_pat = target.get("expected_stderr_regex")
    expected_re = re.compile(expected_pat) if expected_pat else None

    env = os.environ.copy()
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:allocator_may_return_null=1")
    env.setdefault("UBSAN_OPTIONS", "halt_on_error=1")
    for k, v in target.get("env", {}).items():
        env[str(k)] = str(v)

    with tempfile.TemporaryDirectory(prefix="tf-b2-trial-") as td:
        work = Path(td)
        out_corpus = work / "corpus"
        art_dir = work / "art"
        out_corpus.mkdir()
        art_dir.mkdir()
        summary_path = work / "summary.json"

        cmd = [
            binary,
            f"-seed={attempt}",
            f"-runs={runs}",
            f"-max_total_time={secs}",
            f"-max_len={max_len}",
            f"-timeout={timeout_sec}",
            f"-rss_limit_mb={rss_limit_mb}",
            "-use_value_profile=1",
            "-print_final_stats=1",
            f"-artifact_prefix={art_dir}/",
        ]
        if is_tf:
            cmd.append(f"-tf_summary={summary_path}")
        cmd.append(str(out_corpus))
        seed_corpus = target.get("corpus")
        if seed_corpus:
            cmd.append(str(seed_corpus))

        # 両方式を同一の起点・終点（親プロセスの単調時計）で計測する
        start_ns = time.monotonic_ns()
        hard_timeout = max(secs + timeout_sec + 15, 30)
        timed_out_hard = False
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=hard_timeout,
            )
            rc = proc.returncode
            stderr_text = proc.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired as exc:
            timed_out_hard = True
            rc = -1
            stderr_text = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else ""
        elapsed_ns = max(0, time.monotonic_ns() - start_ns)

        result = "none"
        execs = "?"
        seconds_str = f"{elapsed_ns / 1e9:.6f}"
        artifact: Path | None = None
        failed = timed_out_hard
        found_kind = "crash"

        if not failed and is_tf:
            if not summary_path.is_file():
                failed = True
            else:
                try:
                    data = json.loads(summary_path.read_text(encoding="utf-8"))
                    status = str(data.get("status", ""))
                    if isinstance(data.get("execs"), int) and data["execs"] >= 0:
                        execs = str(data["execs"])
                    art_str = str(data.get("artifact_path", ""))
                    if status == "ok" and rc == 0 and not art_str:
                        result = "none"
                    elif status in ("crash", "timeout", "oom") and rc == 77 and art_str and Path(art_str).is_file():
                        artifact = Path(art_str)
                        found_kind = status
                    else:
                        failed = True
                except (OSError, ValueError, TypeError):
                    failed = True
        elif not failed:
            m = list(EXECS_RE.finditer(stderr_text))
            if m:
                execs = m[-1].group(1)
            artifact = _find_lf_artifact(art_dir)
            if rc == 0 and artifact is None:
                result = "none"
            elif rc != 0 and artifact is not None:
                if artifact.name.startswith("timeout-"):
                    found_kind = "timeout"
                elif artifact.name.startswith("oom-"):
                    found_kind = "oom"
                else:
                    found_kind = "crash"
            else:
                failed = True

        safe_tid = re.sub(r"[^A-Za-z0-9_.-]+", "_", tid)
        if failed:
            result = "error"
            errors_dir.mkdir(parents=True, exist_ok=True)
            (errors_dir / f"{safe_tid}-{variant}-{attempt}.log").write_text(
                f"rc={rc}\ncmd={' '.join(cmd)}\n{stderr_text[-4000:]}\n",
                encoding="utf-8",
            )
        elif artifact is not None:
            repro_ok, repro_kind = _reproduce(
                binary, artifact, env, timeout_sec, rss_limit_mb, work, is_tf, found_kind, expected_re
            )
            if repro_ok:
                result = "timeout" if repro_kind == "timeout" else "property"
                artifacts_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(artifact, artifacts_dir / f"{safe_tid}-{variant}-{attempt}.input")
            else:
                result = "flaky"

    return tid, variant, attempt, result, execs, seconds_str, label


def run_benchmark(config_path: Path, out_dir: Path) -> None:
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    variants = list(cfg["variants"])
    trials = int(cfg["trials"])
    runs = int(cfg["runs"])
    secs = int(cfg["secs"])
    jobs = int(cfg.get("jobs", 1))
    max_len = int(cfg.get("max_len", 4096))
    targets = list(cfg["targets"])

    if not variants or len(set(variants)) != len(variants):
        raise ValueError("variantsが不正または重複しています")
    if trials < 1 or runs < 1 or secs < 1 or jobs < 1 or max_len < 1:
        raise ValueError("予算・反復数・並列数は正の整数が必要です")
    if not targets:
        raise ValueError("評価対象がありません")

    seen_ids = set()
    for t in targets:
        tid = t.get("id", "")
        label = t.get("label", "")
        if not tid or not label or tid in seen_ids:
            raise ValueError(f"対象IDまたはラベルが不正/重複しています: {tid}")
        seen_ids.add(tid)
        bins = t.get("binaries", {})
        for v in variants:
            if v not in bins or not Path(bins[v]).is_file():
                raise ValueError(f"{tid}/{v} のバイナリが見つかりません: {bins.get(v)}")
            bins[v] = str(Path(bins[v]).resolve())
        if t.get("corpus"):
            t["corpus"] = str(Path(t["corpus"]).resolve())

    # 既存の出力ディレクトリへは上書きしない
    out_dir.mkdir(parents=False, exist_ok=False)
    errors_dir = out_dir / "errors"
    artifacts_dir = out_dir / "artifacts"

    (out_dir / "settings.txt").write_text(
        f"variants={' '.join(variants)} trials={trials} runs={runs} secs={secs} jobs={jobs} max_len={max_len}\n",
        encoding="utf-8",
    )

    with (out_dir / "targets.tsv").open("w", encoding="utf-8") as f:
        for t in targets:
            f.write(f"{t['id']}\tb2\t0\t0\t0\t0\t{t['label']}\n")

    versions_text = cfg.get("versions", "").strip()
    if not versions_text:
        lines = []
        for t in targets:
            for v in variants:
                p = Path(t["binaries"][v])
                lines.append(f"{t['id']}\t{v}\t{p}\t{_sha256_file(p)}")
        versions_text = "\n".join(lines)
    (out_dir / "versions.txt").write_text(versions_text + "\n", encoding="utf-8")

    # 同じ試行番号で方式を交互に投入して実行順の偏りを抑える
    tasks = [(t, v, attempt) for attempt in range(1, trials + 1) for t in targets for v in variants]
    results = []
    if jobs == 1:
        for t, v, attempt in tasks:
            results.append(run_trial(t, v, attempt, cfg, errors_dir, artifacts_dir))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futs = [pool.submit(run_trial, t, v, attempt, cfg, errors_dir, artifacts_dir) for t, v, attempt in tasks]
            for fut in futs:
                results.append(fut.result())

    # Deterministic order: target order, variant order, attempt ascending
    t_order = {t["id"]: i for i, t in enumerate(targets)}
    v_order = {v: i for i, v in enumerate(variants)}
    results.sort(key=lambda r: (t_order[r[0]], v_order[r[1]], r[2]))

    with (out_dir / "trials.tsv").open("w", encoding="utf-8") as f:
        for tid, variant, attempt, result, execs, seconds_str, label in results:
            f.write(f"{tid}\t{variant}\t{attempt}\t{result}\t{execs}\t?\t?\t{seconds_str}\t{label}\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True, help="B2ベンチマーク定義JSON")
    parser.add_argument("--out", type=Path, required=True, help="出力先ディレクトリ（新規作成）")
    args = parser.parse_args(argv)
    try:
        run_benchmark(args.config, args.out)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
