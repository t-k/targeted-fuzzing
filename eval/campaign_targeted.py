#!/usr/bin/env python3
"""生存変異一覧を受け取り、状態分類・近傍コーパス共有・伝播フィードバック・2段階予算配分で
総時間予算内の撃破数（回帰テスト化数）を最大化するターゲットキャンペーンオーケストレータ。"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

PROG_RE = re.compile(
    r"^TF: runs=(\d+) reached=(\d+) infected=(\d+) best=(-?\d+) i2s_hits=(\d+)"
    r"(?: i2s_pct=(\d+))?(?: prop_div=(\d+))?(?: prop_trunc=(\d+))?(?: prop_checked=(\d+))?",
    re.MULTILINE,
)

SUMMARY_MAX_BYTES = 65536
DEFAULT_PROBE_SEED_LIMIT = 64
MAX_ENGINE_LEN = 1048576
MAX_ENGINE_RUNS = (1 << 63) - 1

STATUS_KILLED_VERIFIED = "KILLED_VERIFIED"
STATUS_NOT_KILLED_WITHIN_BUDGET = "NOT_KILLED_WITHIN_BUDGET"
STATUS_NOT_RUN = "NOT_RUN"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"
STATUS_ENGINE_ERROR = "ENGINE_ERROR"
ALL_STATUSES = (
    STATUS_KILLED_VERIFIED,
    STATUS_NOT_KILLED_WITHIN_BUDGET,
    STATUS_NOT_RUN,
    STATUS_INCONCLUSIVE,
    STATUS_ENGINE_ERROR,
)

EXIT_OK = 0
EXIT_ENGINE_ERROR = 1
EXIT_INPUT_ERROR = 2
EXIT_INCOMPLETE = 3


def _merge_target_status(current: str, slice_outcome: str) -> str:
    """単調ラティスで複数スライスの標的ステータスを集約する。

    NOT_RUN < NOT_KILLED_WITHIN_BUDGET < INCONCLUSIVE < ENGINE_ERROR < KILLED_VERIFIED
    """
    if current == STATUS_KILLED_VERIFIED or slice_outcome == STATUS_KILLED_VERIFIED:
        return STATUS_KILLED_VERIFIED
    if current == STATUS_ENGINE_ERROR or slice_outcome == STATUS_ENGINE_ERROR:
        return STATUS_ENGINE_ERROR
    if current == STATUS_INCONCLUSIVE or slice_outcome == STATUS_INCONCLUSIVE:
        return STATUS_INCONCLUSIVE
    if slice_outcome == STATUS_NOT_KILLED_WITHIN_BUDGET:
        return STATUS_NOT_KILLED_WITHIN_BUDGET
    return current


def _regression_filename(mutant_id: str) -> str:
    """変異IDから安全かつ決定的な回帰入力ファイル名を生成する。"""
    stripped = mutant_id.strip()
    if not stripped or stripped in (".", ".."):
        raise ValueError(f"invalid mutant id: {mutant_id!r}")
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", stripped)
    if not safe_id or safe_id in (".", "..") or safe_id.startswith("."):
        raise ValueError(f"invalid mutant id for regression filename: {mutant_id!r}")
    return f"{safe_id}.input"


_DEC_UINT_RE = re.compile(r"^[0-9]+$")
_HEX_UINT_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]+$")


def _validate_uint_field(raw: str, *, base: int, max_val: int, field_name: str) -> None:
    """harness/tf_kill.c が受理する符号なし整数文字列と範囲を厳密に検証する。"""
    pat = _DEC_UINT_RE if base == 10 else _HEX_UINT_RE
    if not pat.match(raw):
        raise ValueError(f"invalid {field_name} value {raw!r} (expected base-{base} unsigned integer)")
    val = int(raw, base)
    if val < 0 or val > max_val:
        raise ValueError(f"{field_name} out of range: {raw!r} (max {max_val})")


def _summary_exit_code_matches(sd: dict, expected: int) -> bool:
    """サマリー JSON の exit_code が bool ではない整数で期待値と一致するか検証する。"""
    rc_val = sd.get("exit_code")
    return type(rc_val) is int and rc_val == expected


def _summary_execs_positive(sd: dict) -> bool:
    """サマリー JSON の execs が bool ではない正の整数であることを検証する。"""
    execs = sd.get("execs")
    return type(execs) is int and execs > 0


def _write_witness_exclusive(regressions_dir: Path, filename: str, data: bytes) -> Path:
    """同一ディレクトリ内の一時ファイルへ完全書き込み後、既存上書き不可の原子リンクで公開する。"""
    regressions_dir.mkdir(parents=True, exist_ok=True)
    dest = regressions_dir / filename
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(regressions_dir),
            prefix=".tmp-witness-",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(data)
            tf.flush()
        os.link(str(tmp_path), str(dest))
        return dest
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def campaign_exit_code(summary: dict) -> int:
    """キャンペーンサマリーからCLI終了コードを決定する。"""
    if summary.get("engine_errors", 0) > 0:
        return EXIT_ENGINE_ERROR
    if summary.get("inconclusive_count", 0) > 0 or summary.get("not_run_count", 0) > 0:
        return EXIT_INCOMPLETE
    return EXIT_OK


@dataclass
class MutantTarget:
    id: str
    site: str
    rule: str
    op: str
    param: str
    label: str
    file_path: str
    func_name: str
    excluded_seeds: set[str] = field(default_factory=set)
    mutant_class: str = "infection_limited"
    status: str = STATUS_NOT_RUN
    had_engine_error: bool = False
    killed: bool = False
    witness_path: str = ""
    reached: int = 0
    infected: int = 0
    best_level: int = -1
    prop_div: int = 0
    prop_trunc: int = 0
    prop_checked: int = 0
    attempts: int = 0
    elapsed_secs: float = 0.0
    notes: list[str] = field(default_factory=list)


def parse_label_location(label: str) -> tuple[str, str]:
    """'path/to/file.c:123:4 func_name: expr' から (file_path, func_name) を抽出する。"""
    parts = label.strip().split()
    file_part = parts[0].split(":", 1)[0] if parts else "unknown"
    func_part = parts[1].rstrip(":") if len(parts) >= 2 else "unknown"
    return file_part, func_part


def classify_mutant(
    mutant_id: str,
    site: str,
    survey_reach: dict[str, tuple[int, int]],
    flip_infected_sites: set[str],
    flip_killed: set[str],
) -> str:
    """survey と flip の既存結果から詰まり箇所を 4 状態に分類する。"""
    reached, infected = survey_reach.get(mutant_id, (1, 0))
    if reached == 0:
        return "unreached"
    if site in flip_infected_sites:
        if site in flip_killed:
            return "pattern_limited" if infected > 0 else "infection_limited"
        return "propagation_limited"
    return "pattern_limited" if infected > 0 else "infection_limited"


def strategy_for_class(mutant_class: str, stage: str = "exploit") -> tuple[dict[str, str], int]:
    """状態分類に応じた実行戦略 (env flags, 初期優先度) を返す。

    Stage 1 Probe では全クラスで常に TF_PROP=0（高速パス）とし、
    スローパスによる初期探索スループット低下を防ぐ。
    """
    if stage not in ("probe", "exploit"):
        raise ValueError(f"unknown stage: {stage}")
    if mutant_class == "infection_limited":
        env, prio = {"TF_FEEDBACK": "1", "TF_I2S": "1", "TF_PROP": "0"}, 100
    elif mutant_class == "pattern_limited":
        env, prio = {"TF_FEEDBACK": "1", "TF_I2S": "1", "TF_PROP": "1"}, 90
    elif mutant_class == "unreached":
        env, prio = {"TF_FEEDBACK": "1", "TF_I2S": "0", "TF_PROP": "0"}, 70
    else:
        # propagation_limited
        env, prio = {"TF_FEEDBACK": "1", "TF_I2S": "1", "TF_PROP": "1"}, 40
    if stage == "probe":
        env["TF_PROP"] = "0"
    return env, prio


def exploit_env_for_target(t: MutantTarget) -> dict[str, str]:
    """Stage 2 Exploit 用の実行環境フラグを返す。

    感染はするが未撃破と確認された標的にだけ TF_PROP=1 を有効化する。
    """
    env, _ = strategy_for_class(t.mutant_class, stage="probe")
    if t.infected > 0 and not t.killed:
        env["TF_PROP"] = "1"
    return env


def exploit_priority(t: MutantTarget, has_shared_func: bool, has_shared_file: bool) -> int:
    """Probe 後の観測結果に基づき、Exploit フェーズでの優先度スコアを算出する。"""
    if t.killed or t.status == STATUS_ENGINE_ERROR:
        return -1
    score = 0
    if t.infected > 0:
        score += 100
    if t.prop_div > 0:
        score += 80 + min(t.prop_div, 50)
    if t.best_level >= 32:
        score += 40 + (t.best_level // 2)
    elif t.reached > 0:
        score += 30
    if t.mutant_class == "infection_limited":
        score += 25
    elif t.mutant_class == "pattern_limited":
        score += 20
    elif t.mutant_class == "propagation_limited" and t.prop_checked > 0 and t.prop_div == 0 and t.prop_trunc == 0:
        # 伝播計測で完全トレースを比較しても分岐が起きない標的はオラクル不足または等価候補として下げる
        score -= 30
    if has_shared_func:
        score += 20
    elif has_shared_file:
        score += 10
    return score


def _pool_dir(root: Path, kind: str, key: str) -> Path:
    h = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    d = root / f"{kind}_{h}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _open_dir_fd(d: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    return os.open(str(d), flags)


def _read_bounded_from_dirfd(dir_fd: int, rel_name: str, max_len: int) -> bytes | None:
    """確保済みディレクトリFD配下の単一通常ファイルを、シンボリックリンク不可・非ブロッキング・上限付きで読む。"""
    if not rel_name or "/" in rel_name or "\\" in rel_name or rel_name in (".", ".."):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(rel_name, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_len:
            return None
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(max_len + 1)
            if len(data) > max_len:
                return None
            return data
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _read_bounded_json_dict(work_fd: int, rel_name: str) -> dict | None:
    raw = _read_bounded_from_dirfd(work_fd, rel_name, SUMMARY_MAX_BYTES)
    if raw is None:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _pool_count(d: Path) -> int:
    try:
        return sum(1 for p in d.iterdir() if not p.is_symlink() and p.is_file())
    except OSError:
        return 0


def _write_pool_bytes(data: bytes, dest_dirs: list[Path], max_pool_files: int = 32) -> int:
    added = 0
    name = hashlib.sha256(data).hexdigest()[:16]
    for dd in dest_dirs:
        dst = dd / name
        if dst.exists() or _pool_count(dd) >= max_pool_files:
            continue
        try:
            with dst.open("xb") as out:
                out.write(data)
            added += 1
        except (FileExistsError, OSError):
            pass
    return added


def _harvest_corpus_fd(
    corp_fd: int,
    dest_dirs: list[Path],
    max_len: int,
    deadline: float,
    max_files: int = 16,
    max_pool_files: int = 32,
) -> int:
    if time.monotonic() + 0.1 >= deadline:
        return 0
    added = 0
    try:
        names = os.listdir(corp_fd)
    except OSError:
        return 0
    candidates: list[tuple[int, str]] = []
    for name in names:
        if time.monotonic() + 0.1 >= deadline:
            break
        try:
            st = os.stat(name, dir_fd=corp_fd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_size <= max_len:
            candidates.append((st.st_size, name))
    candidates.sort(key=lambda x: x[0])
    for _, name in candidates[:max_files]:
        if time.monotonic() + 0.1 >= deadline:
            break
        data = _read_bounded_from_dirfd(corp_fd, name, max_len)
        if data is None:
            continue
        added += _write_pool_bytes(data, dest_dirs, max_pool_files=max_pool_files)
    return added


def _select_shared_dirs(func_pool: Path, file_pool: Path) -> list[Path]:
    """重複実行を避けつつ近傍コーパスディレクトリを選択する（関数プール優先）。"""
    if _pool_count(func_pool) > 0:
        return [func_pool]
    if _pool_count(file_pool) > 0:
        return [file_pool]
    return []


def _scan_seed_entries(
    seed_dir: Path | None,
    max_len: int,
    deadline: float | None = None,
) -> list[tuple[int, str]]:
    """初期シードディレクトリ内の有効な通常ファイル (size, name) をサイズ・名前昇順で返す。

    実エンジン（engine/tf_fuzzer.c）と同様にドットファイルは除外し、
    os.scandir で逐次列挙しながら deadline 超過時は即打ち切る。
    """
    if seed_dir is None or not seed_dir.is_dir():
        return []
    if deadline is not None and time.monotonic() + 0.1 >= deadline:
        return []
    entries: list[tuple[int, str]] = []
    try:
        seed_fd = _open_dir_fd(seed_dir)
    except OSError:
        return []
    try:
        with os.scandir(seed_fd) as it:
            while True:
                if deadline is not None and time.monotonic() + 0.1 >= deadline:
                    break
                entry = next(it, None)
                if entry is None:
                    break
                name = entry.name
                if name.startswith(".") or "/" in name or "\\" in name:
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size <= max_len:
                    entries.append((st.st_size, name))
    except OSError:
        pass
    finally:
        os.close(seed_fd)
    entries.sort(key=lambda x: (x[0], x[1]))
    return entries


def select_probe_seed_names(
    entries: list[tuple[int, str]],
    excluded: set[str],
    limit: int,
) -> list[str]:
    """除外シードを除いた上で、Probe 用の軽量シードサブセットを決定的に選ぶ。

    前半はサイズ最小群（高速再生）、後半は残りサイズ帯からの等間隔サンプル（多様性確保）。
    """
    kept = [(sz, name) for sz, name in entries if name not in excluded]
    if limit <= 0 or len(kept) <= limit:
        return [name for _, name in kept]
    small_n = limit // 2
    selected = [name for _, name in kept[:small_n]]
    rem = kept[small_n:]
    rem_need = limit - small_n
    for i in range(rem_need):
        idx = (i * len(rem)) // rem_need
        selected.append(rem[idx][1])
    return selected


def _load_seed_bytes(
    seed_dir: Path,
    names: list[str],
    max_len: int,
    deadline: float | None = None,
) -> list[tuple[str, bytes]]:
    if not names:
        return []
    if deadline is not None and time.monotonic() + 0.1 >= deadline:
        return []
    items: list[tuple[str, bytes]] = []
    try:
        seed_fd = _open_dir_fd(seed_dir)
    except OSError:
        return []
    try:
        for name in names:
            if deadline is not None and time.monotonic() + 0.1 >= deadline:
                break
            data = _read_bounded_from_dirfd(seed_fd, name, max_len)
            if data is None:
                continue
            items.append((name, data))
    finally:
        os.close(seed_fd)
    return items


def _write_seed_bytes(
    items: list[tuple[str, bytes]],
    dest_dir: Path,
    deadline: float | None = None,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    for name, data in items:
        if deadline is not None and time.monotonic() + 0.1 >= deadline:
            break
        try:
            (dest_dir / name).write_bytes(data)
        except OSError:
            pass
    return dest_dir


def _materialize_seed_names(
    seed_dir: Path,
    names: list[str],
    dest_dir: Path,
    max_len: int,
    deadline: float | None = None,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if not names:
        return dest_dir
    if deadline is not None and time.monotonic() + 0.1 >= deadline:
        return dest_dir
    try:
        seed_fd = _open_dir_fd(seed_dir)
    except OSError:
        return dest_dir
    try:
        for name in names:
            if deadline is not None and time.monotonic() + 0.1 >= deadline:
                break
            data = _read_bounded_from_dirfd(seed_fd, name, max_len)
            if data is None:
                continue
            try:
                (dest_dir / name).write_bytes(data)
            except OSError:
                pass
    finally:
        os.close(seed_fd)
    return dest_dir


def _prepare_seed_dir(
    seed_dir: Path | None,
    excluded: set[str],
    work: Path,
    max_len: int,
    seed_entries: list[tuple[int, str]] | None = None,
    seed_limit: int = 0,
    prebuilt_subset_bytes: list[tuple[str, bytes]] | None = None,
    deadline: float | None = None,
) -> Path | None:
    if seed_dir is None or not seed_dir.is_dir():
        return None
    if seed_limit > 0:
        # 常に独立ディレクトリへ選んだシードだけを書き出し、
        # サイズ超過ファイルによる上限すり抜けと子プロセス間の改変伝播を防ぐ
        if not excluded and prebuilt_subset_bytes is not None:
            return _write_seed_bytes(prebuilt_subset_bytes, work / "probe_seeds", deadline=deadline)
        entries = (
            seed_entries
            if seed_entries is not None
            else _scan_seed_entries(seed_dir, max_len, deadline=deadline)
        )
        names = select_probe_seed_names(entries, excluded, seed_limit)
        return _materialize_seed_names(seed_dir, names, work / "probe_seeds", max_len, deadline=deadline)
    if not excluded:
        return seed_dir
    entries = (
        seed_entries
        if seed_entries is not None
        else _scan_seed_entries(seed_dir, max_len, deadline=deadline)
    )
    names = [name for _, name in entries if name not in excluded]
    return _materialize_seed_names(seed_dir, names, work / "filtered_seeds", max_len, deadline=deadline)


def _run_target_slice(
    t: MutantTarget,
    binary: str,
    seed_dir: Path | None,
    shared_dirs: list[Path],
    env_flags: dict[str, str],
    secs: int,
    runs: int,
    max_len: int,
    regressions_dir: Path,
    share_dests: list[Path],
    seed_num: int,
    deadline: float,
    seed_entries: list[tuple[int, str]] | None = None,
    seed_limit: int = 0,
    prebuilt_subset_bytes: list[tuple[str, bytes]] | None = None,
) -> bool:
    """単一標的へ時間スライスを割り当てて実行し、再現確認できた撃破なら True を返す。"""
    rem = deadline - time.monotonic()
    if rem < 1.0:
        return False
    sl = max(1, min(int(secs), int(rem)))

    env = os.environ.copy()
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:allocator_may_return_null=1")
    env.setdefault("UBSAN_OPTIONS", "halt_on_error=1")
    env["TF_SITE"] = t.site
    env["TF_RULE"] = t.rule
    env["TF_OP"] = t.op
    env["TF_PARAM"] = t.param
    env["TF_ORIG_ONLY"] = "0"
    env["TF_MUT_ONLY"] = "0"
    env.update(env_flags)

    with tempfile.TemporaryDirectory(prefix="tf-camp-") as td:
        work = Path(td)
        out_corp = work / "corpus"
        art_dir = work / "art"
        out_corp.mkdir()
        art_dir.mkdir()
        summary_name = "summary.json"
        summary_path = work / summary_name

        # 子プロセス起動前にディレクトリFDを確保し、リンク置換・FIFOブロックを防止する
        work_fd = _open_dir_fd(work)
        corp_fd = _open_dir_fd(out_corp)
        art_fd = _open_dir_fd(art_dir)
        try:
            eff_seed_dir = _prepare_seed_dir(
                seed_dir,
                t.excluded_seeds,
                work,
                max_len,
                seed_entries=seed_entries,
                seed_limit=seed_limit,
                prebuilt_subset_bytes=prebuilt_subset_bytes,
                deadline=deadline,
            )

            engine_timeout = max(1, min(10, int(sl) // 2))
            cmd = [
                binary,
                f"-seed={seed_num}",
                f"-runs={runs}",
                f"-max_total_time={sl}",
                f"-max_len={max_len}",
                f"-timeout={engine_timeout}",
                "-use_value_profile=1",
                f"-artifact_prefix={art_dir}/",
                f"-tf_summary={summary_path}",
                str(out_corp),
            ]
            for sd in shared_dirs:
                if sd.is_dir() and _pool_count(sd) > 0:
                    cmd.append(str(sd))
            if eff_seed_dir and eff_seed_dir.is_dir():
                cmd.append(str(eff_seed_dir))

            t0 = time.monotonic()
            rem_now = deadline - t0
            if rem_now < 0.25:
                return False
            run_timeout = min(float(sl) + float(engine_timeout) + 2.0, rem_now)
            parent_timed_out = False
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(work),
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=run_timeout,
                )
                rc = proc.returncode
                stderr_text = proc.stderr.decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired as exc:
                parent_timed_out = True
                rc = -1
                stderr_text = (
                    (exc.stderr or b"").decode("utf-8", errors="replace")
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr or "")
                )
            except OSError as exc:
                t.elapsed_secs += time.monotonic() - t0
                t.attempts += 1
                t.notes.append(f"engine_oserror:{exc.errno}")
                t.had_engine_error = True
                t.status = _merge_target_status(t.status, STATUS_ENGINE_ERROR)
                return False
            dt = time.monotonic() - t0
            t.elapsed_secs += dt
            t.attempts += 1

            m = list(PROG_RE.finditer(stderr_text))
            if m:
                last = m[-1]
                t.reached = max(t.reached, int(last.group(2)))
                t.infected = max(t.infected, int(last.group(3)))
                t.best_level = max(t.best_level, int(last.group(4)))
                if last.group(7) is not None:
                    t.prop_div = max(t.prop_div, int(last.group(7)))
                if last.group(8) is not None:
                    t.prop_trunc = max(t.prop_trunc, int(last.group(8)))
                if last.group(9) is not None:
                    t.prop_checked = max(t.prop_checked, int(last.group(9)))

            if share_dests:
                _harvest_corpus_fd(corp_fd, share_dests, max_len=max_len, deadline=deadline)

            if parent_timed_out:
                t.notes.append("parent_timeout")
                t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                return False

            if rc not in (0, 77):
                t.notes.append(f"engine_rc={rc}")
                t.had_engine_error = True
                t.status = _merge_target_status(t.status, STATUS_ENGINE_ERROR)
                return False

            if rc == 0:
                sd = _read_bounded_json_dict(work_fd, summary_name)
                if sd is None:
                    t.notes.append("missing_or_invalid_explore_summary")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                exp_status = sd.get("status")
                exp_rc = sd.get("exit_code")
                if exp_status != "ok" or not _summary_exit_code_matches(sd, 0) or not _summary_execs_positive(sd):
                    t.notes.append(f"unexpected_explore_summary_status:{exp_status}:{exp_rc}")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                t.status = _merge_target_status(t.status, STATUS_NOT_KILLED_WITHIN_BUDGET)
                return False

            if rc == 77:
                sd = _read_bounded_json_dict(work_fd, summary_name)
                if sd is None:
                    t.notes.append("invalid_explore_summary")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                exp_status = sd.get("status")
                art_str = sd.get("artifact_path")
                if (
                    exp_status not in ("crash", "timeout")
                    or not _summary_exit_code_matches(sd, 77)
                    or not _summary_execs_positive(sd)
                    or not isinstance(art_str, str)
                    or not art_str
                ):
                    t.notes.append("invalid_explore_status")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False

                art_p = Path(art_str)
                if not art_p.is_absolute():
                    art_p = work / art_p
                try:
                    rel_art = art_p.relative_to(art_dir)
                except ValueError:
                    t.notes.append("artifact_rejected")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                if len(rel_art.parts) != 1:
                    t.notes.append("artifact_rejected")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                art_bytes = _read_bounded_from_dirfd(art_fd, rel_art.parts[0], max_len)
                if art_bytes is None:
                    t.notes.append("artifact_rejected")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False

                repro_input = work / "repro_input"
                repro_input.write_bytes(art_bytes)
                repro_art = work / "repro_art"
                repro_art.mkdir()

                rem_orig = deadline - time.monotonic()
                if rem_orig < 0.25:
                    t.notes.append("repro_orig_budget_exhausted")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False

                env_orig = dict(env, TF_ORIG_ONLY="1", TF_MUT_ONLY="0")
                orig_summary_name = "repro_orig.json"
                orig_summary = work / orig_summary_name
                repro_timeout = engine_timeout
                if exp_status == "timeout" and rem_orig < float(repro_timeout) + 0.25:
                    t.notes.append("repro_orig_budget_exhausted")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                try:
                    p_orig = subprocess.run(
                        [
                            binary,
                            f"-max_len={max_len}",
                            f"-timeout={repro_timeout}",
                            f"-artifact_prefix={repro_art}/",
                            f"-tf_summary={orig_summary}",
                            str(repro_input),
                        ],
                        cwd=str(work),
                        env=env_orig,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=rem_orig,
                    )
                except subprocess.TimeoutExpired:
                    t.notes.append("repro_orig_timeout")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                except OSError as exc:
                    t.notes.append(f"repro_orig_oserror:{exc.errno}")
                    t.had_engine_error = True
                    t.status = _merge_target_status(t.status, STATUS_ENGINE_ERROR)
                    return False

                if p_orig.returncode not in (0, 77):
                    t.notes.append(f"repro_orig_engine_rc={p_orig.returncode}")
                    t.had_engine_error = True
                    t.status = _merge_target_status(t.status, STATUS_ENGINE_ERROR)
                    return False

                orig_sd = _read_bounded_json_dict(work_fd, orig_summary_name)
                if (
                    p_orig.returncode != 0
                    or orig_sd is None
                    or orig_sd.get("status") != "ok"
                    or not _summary_exit_code_matches(orig_sd, 0)
                    or not _summary_execs_positive(orig_sd)
                ):
                    t.notes.append("repro_orig_failed")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False

                rem_mut = deadline - time.monotonic()
                if rem_mut < 0.25:
                    t.notes.append("repro_mut_budget_exhausted")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False

                mut_summary_name = "repro_mut.json"
                mut_summary = work / mut_summary_name
                mut_repro_timeout = engine_timeout
                if exp_status == "timeout" and rem_mut < float(mut_repro_timeout) + 0.25:
                    t.notes.append("repro_mut_budget_exhausted")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                # For timeout kills, run mutant standalone (TF_MUT_ONLY=1) under the exact same
                # per-input timeout as TF_ORIG_ONLY=1 so paired (orig + mut) overhead cannot false-trigger.
                env_mut = dict(env, TF_ORIG_ONLY="0", TF_MUT_ONLY="1") if exp_status == "timeout" else dict(env, TF_ORIG_ONLY="0", TF_MUT_ONLY="0")
                try:
                    p_mut = subprocess.run(
                        [
                            binary,
                            f"-max_len={max_len}",
                            f"-timeout={mut_repro_timeout}",
                            f"-artifact_prefix={repro_art}/",
                            f"-tf_summary={mut_summary}",
                            str(repro_input),
                        ],
                        cwd=str(work),
                        env=env_mut,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=rem_mut,
                    )
                except subprocess.TimeoutExpired:
                    t.notes.append("repro_mut_timeout")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                except OSError as exc:
                    t.notes.append(f"repro_mut_oserror:{exc.errno}")
                    t.had_engine_error = True
                    t.status = _merge_target_status(t.status, STATUS_ENGINE_ERROR)
                    return False

                if p_mut.returncode not in (0, 77):
                    t.notes.append(f"repro_mut_engine_rc={p_mut.returncode}")
                    t.had_engine_error = True
                    t.status = _merge_target_status(t.status, STATUS_ENGINE_ERROR)
                    return False

                mut_sd = _read_bounded_json_dict(work_fd, mut_summary_name)
                if (
                    p_mut.returncode != 77
                    or mut_sd is None
                    or not _summary_exit_code_matches(mut_sd, 77)
                    or not _summary_execs_positive(mut_sd)
                ):
                    t.notes.append("repro_mut_invalid")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                mut_status = mut_sd.get("status")
                if mut_status != exp_status:
                    t.notes.append(f"repro_status_mismatch:{exp_status}!={mut_status}")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False

                try:
                    dest = _write_witness_exclusive(regressions_dir, _regression_filename(t.id), art_bytes)
                except FileExistsError:
                    t.notes.append("witness_exists")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                except OSError as exc:
                    t.notes.append(f"witness_write_error:{exc.errno}")
                    t.status = _merge_target_status(t.status, STATUS_INCONCLUSIVE)
                    return False
                t.killed = True
                t.witness_path = str(dest)
                t.status = _merge_target_status(t.status, STATUS_KILLED_VERIFIED)
                if share_dests and time.monotonic() + 0.1 < deadline:
                    _write_pool_bytes(art_bytes, share_dests, max_pool_files=32)
                return True
        finally:
            os.close(art_fd)
            os.close(corp_fd)
            os.close(work_fd)
    return False


def load_targets(targets_tsv: Path, survey_tsv: Path | None, flips_tsv: Path | None) -> list[MutantTarget]:
    survey_reach: dict[str, tuple[int, int]] = {}
    if survey_tsv and survey_tsv.is_file():
        with survey_tsv.open("r", encoding="utf-8") as f:
            for row in csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
                if len(row) >= 7 and not row[0].startswith("#"):
                    try:
                        survey_reach[row[0]] = (int(row[5]), int(row[6]))
                    except (ValueError, IndexError):
                        pass

    flip_infected_sites: set[str] = set()
    flip_killed: set[str] = set()
    if flips_tsv and flips_tsv.is_file():
        with flips_tsv.open("r", encoding="utf-8") as f:
            for row in csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
                if len(row) >= 8 and not row[0].startswith("#"):
                    try:
                        site = row[1]
                        infected_cnt = int(row[6])
                        killed_cnt = int(row[7])
                        if infected_cnt > 0:
                            flip_infected_sites.add(site)
                        if killed_cnt > 0:
                            flip_killed.add(site)
                    except (ValueError, IndexError):
                        pass

    targets: list[MutantTarget] = []
    seen_ids: dict[str, int] = {}
    seen_files: dict[str, tuple[str, int]] = {}
    with targets_tsv.open("r", encoding="utf-8") as f:
        reader = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        lineno = 0
        while True:
            try:
                row = next(reader)
            except StopIteration:
                break
            except csv.Error as exc:
                raise ValueError(f"{targets_tsv}:{lineno + 1}: CSV parse error: {exc}") from exc
            lineno += 1
            if not row or all(not cell.strip() for cell in row):
                continue
            if row[0].lstrip().startswith("#"):
                continue
            if len(row) < 7:
                raise ValueError(
                    f"{targets_tsv}:{lineno}: expected at least 7 tab-separated columns, got {len(row)}"
                )
            mid = row[0].strip()
            site = row[1].strip()
            rule = row[2].strip()
            op = row[3].strip()
            param = row[4].strip()
            excl_raw = row[5].strip()
            label = row[6].strip()
            if not all((mid, site, rule, op, param, label)):
                raise ValueError(f"{targets_tsv}:{lineno}: empty required field in target row")
            try:
                _validate_uint_field(site, base=10, max_val=0xFFFFFFFF, field_name="site")
                _validate_uint_field(rule, base=10, max_val=0xFFFFFFFF, field_name="rule")
                _validate_uint_field(op, base=10, max_val=0xFFFFFFFF, field_name="op")
                _validate_uint_field(param, base=16, max_val=0xFFFFFFFFFFFFFFFF, field_name="param")
            except ValueError as exc:
                raise ValueError(f"{targets_tsv}:{lineno}: {exc}") from exc
            if mid in seen_ids:
                raise ValueError(
                    f"{targets_tsv}:{lineno}: duplicate mutant id {mid!r} (first seen at line {seen_ids[mid]})"
                )
            try:
                reg_name = _regression_filename(mid)
            except ValueError as exc:
                raise ValueError(f"{targets_tsv}:{lineno}: {exc}") from exc
            reg_key = reg_name.lower()
            if reg_key in seen_files:
                prev_id, prev_line = seen_files[reg_key]
                raise ValueError(
                    f"{targets_tsv}:{lineno}: regression filename collision {reg_name!r} "
                    f"between {mid!r} and {prev_id!r} (line {prev_line})"
                )
            seen_ids[mid] = lineno
            seen_files[reg_key] = (mid, lineno)
            fp, fn = parse_label_location(label)
            excluded = (
                {Path(s.strip()).name for s in excl_raw.split(",") if s.strip()}
                if excl_raw and excl_raw != "-"
                else set()
            )
            mc = classify_mutant(mid, site, survey_reach, flip_infected_sites, flip_killed)
            targets.append(
                MutantTarget(
                    id=mid,
                    site=site,
                    rule=rule,
                    op=op,
                    param=param,
                    label=label,
                    file_path=fp,
                    func_name=fn,
                    excluded_seeds=excluded,
                    mutant_class=mc,
                )
            )
    return targets


def run_campaign(
    targets_tsv: Path,
    binary: str,
    out_dir: Path,
    total_budget_secs: float,
    mode: str = "adaptive",
    seed_dir: Path | None = None,
    survey_tsv: Path | None = None,
    flips_tsv: Path | None = None,
    probe_secs: int = 2,
    exploit_slice_secs: int = 4,
    runs_per_slice: int = 200000,
    max_len: int = 4096,
    probe_seed_limit: int = DEFAULT_PROBE_SEED_LIMIT,
) -> dict:
    """総時間予算内で生存変異キャンペーンを実行し、サマリー辞書を返す。"""
    if not isinstance(total_budget_secs, (int, float)) or not math.isfinite(total_budget_secs) or total_budget_secs <= 0:
        raise ValueError("total_budget_secs must be a finite positive number")
    if mode not in ("adaptive", "baseline"):
        raise ValueError(f"unknown mode: {mode}")
    if probe_secs < 1:
        raise ValueError("probe_secs must be >= 1")
    if exploit_slice_secs < 1:
        raise ValueError("exploit_slice_secs must be >= 1")
    if probe_seed_limit < 0:
        raise ValueError("probe_seed_limit must be >= 0")
    if runs_per_slice < 1 or runs_per_slice > MAX_ENGINE_RUNS:
        raise ValueError(f"runs_per_slice must be in 1..{MAX_ENGINE_RUNS}")
    if max_len < 1 or max_len > MAX_ENGINE_LEN:
        raise ValueError(f"max_len must be in 1..{MAX_ENGINE_LEN}")
    binary = str(Path(binary).resolve())
    if not Path(binary).is_file():
        raise FileNotFoundError(f"binary not found: {binary}")
    if not os.access(binary, os.X_OK):
        raise ValueError(f"binary is not executable: {binary}")
    out_dir = out_dir.resolve()
    targets_tsv = targets_tsv.resolve()
    if seed_dir is not None:
        seed_dir = seed_dir.resolve()
    if survey_tsv is not None:
        survey_tsv = survey_tsv.resolve()
    if flips_tsv is not None:
        flips_tsv = flips_tsv.resolve()

    # 分類・初期化のオーバーヘッドも総予算に含める
    campaign_start = time.monotonic()
    deadline = campaign_start + total_budget_secs

    targets = load_targets(targets_tsv, survey_tsv, flips_tsv)
    if not targets:
        raise ValueError("no targets loaded")

    out_dir.mkdir(parents=False, exist_ok=False)
    regressions_dir = out_dir / "regressions"
    shared_root = out_dir / "shared"
    shared_root.mkdir()

    if mode == "baseline":
        per_budget = max(1, int(total_budget_secs / len(targets)))
        for idx, t in enumerate(targets, 1):
            rem = deadline - time.monotonic()
            if rem < 1.0:
                break
            sl = max(1, min(per_budget, int(rem)))
            _run_target_slice(
                t=t,
                binary=binary,
                seed_dir=seed_dir,
                shared_dirs=[],
                env_flags={"TF_FEEDBACK": "0", "TF_I2S": "0", "TF_PROP": "0"},
                secs=sl,
                runs=runs_per_slice,
                max_len=max_len,
                regressions_dir=regressions_dir,
                share_dests=[],
                seed_num=idx,
                deadline=deadline,
            )
    else:
        ordered = sorted(targets, key=lambda x: strategy_for_class(x.mutant_class)[1], reverse=True)
        # 前処理（シード列挙＋キャッシュ読込）は最大でも総予算の10%かつ初回Probe用に最低1.0sを残す
        prep_deadline = min(deadline - 1.0, campaign_start + max(0.5, total_budget_secs * 0.1))
        need_seed_scan = seed_dir is not None and seed_dir.is_dir() and (
            probe_seed_limit > 0 or any(t.excluded_seeds for t in targets)
        )
        seed_entries = _scan_seed_entries(seed_dir, max_len, deadline=prep_deadline) if need_seed_scan else None
        prebuilt_probe_bytes: list[tuple[str, bytes]] | None = None
        has_unexcluded = any(not t.excluded_seeds for t in targets)
        if (
            probe_seed_limit > 0
            and seed_dir is not None
            and seed_dir.is_dir()
            and seed_entries
            and has_unexcluded
            and time.monotonic() + 0.1 < prep_deadline
        ):
            base_names = select_probe_seed_names(seed_entries, set(), probe_seed_limit)
            prebuilt_probe_bytes = _load_seed_bytes(seed_dir, base_names, max_len, deadline=prep_deadline)

        # Stage 1: Probe (always fast path TF_PROP=0 + isolated lightweight seed subset)
        for idx, t in enumerate(ordered, 1):
            rem = deadline - time.monotonic()
            if rem < 1.0:
                break
            env_flags, _ = strategy_for_class(t.mutant_class, stage="probe")
            func_pool = _pool_dir(shared_root, "func", f"{t.file_path}::{t.func_name}")
            file_pool = _pool_dir(shared_root, "file", t.file_path)
            sl = max(1, min(probe_secs, int(rem)))
            _run_target_slice(
                t=t,
                binary=binary,
                seed_dir=seed_dir,
                shared_dirs=_select_shared_dirs(func_pool, file_pool),
                env_flags=env_flags,
                secs=sl,
                runs=runs_per_slice,
                max_len=max_len,
                regressions_dir=regressions_dir,
                share_dests=[func_pool, file_pool],
                seed_num=idx,
                deadline=deadline,
                seed_entries=seed_entries,
                seed_limit=probe_seed_limit,
                prebuilt_subset_bytes=prebuilt_probe_bytes,
            )

        # Stage 2: Exploit remaining budget on promising survivors
        round_idx = 1
        while time.monotonic() + 1.0 < deadline:
            candidates = []
            for t in targets:
                if t.killed or t.status == STATUS_ENGINE_ERROR:
                    continue
                func_pool = _pool_dir(shared_root, "func", f"{t.file_path}::{t.func_name}")
                file_pool = _pool_dir(shared_root, "file", t.file_path)
                has_fn = _pool_count(func_pool) > 0
                has_fl = _pool_count(file_pool) > 0
                prio = exploit_priority(t, has_fn, has_fl)
                prio -= (t.attempts - 1) * 25
                candidates.append((prio, t, func_pool, file_pool))
            if not candidates:
                break
            candidates.sort(key=lambda x: x[0], reverse=True)
            _, best_t, func_pool, file_pool = candidates[0]

            rem = deadline - time.monotonic()
            if rem < 1.0:
                break
            env_flags = exploit_env_for_target(best_t)
            sl = max(1, min(exploit_slice_secs, int(rem)))
            _run_target_slice(
                t=best_t,
                binary=binary,
                seed_dir=seed_dir,
                shared_dirs=_select_shared_dirs(func_pool, file_pool),
                env_flags=env_flags,
                secs=sl,
                runs=runs_per_slice,
                max_len=max_len,
                regressions_dir=regressions_dir,
                share_dests=[func_pool, file_pool],
                seed_num=1000 + round_idx,
                deadline=deadline,
                seed_entries=seed_entries,
                seed_limit=0,
            )
            round_idx += 1

    elapsed = time.monotonic() - campaign_start
    killed = [t for t in targets if t.killed]
    status_counts = {s: sum(1 for t in targets if t.status == s) for s in ALL_STATUSES}
    equiv_or_oracle = [
        t.id
        for t in targets
        if (
            t.status == STATUS_NOT_KILLED_WITHIN_BUDGET
            and t.prop_checked > 0
            and t.prop_div == 0
            and t.prop_trunc == 0
        )
    ]
    engine_errors = sum(1 for t in targets if t.had_engine_error or t.status == STATUS_ENGINE_ERROR)
    inconclusive_count = status_counts[STATUS_INCONCLUSIVE]
    not_run_count = status_counts[STATUS_NOT_RUN]
    not_killed_count = status_counts[STATUS_NOT_KILLED_WITHIN_BUDGET]
    if engine_errors > 0:
        campaign_status = "ENGINE_ERROR"
    elif inconclusive_count > 0 or not_run_count > 0:
        campaign_status = "INCOMPLETE"
    else:
        campaign_status = "COMPLETE"
    summary = {
        "mode": mode,
        "campaign_status": campaign_status,
        "total_budget_secs": total_budget_secs,
        "probe_seed_limit": probe_seed_limit,
        "elapsed_secs": round(elapsed, 3),
        "total_targets": len(targets),
        "killed_count": len(killed),
        "not_killed_count": not_killed_count,
        "not_run_count": not_run_count,
        "inconclusive_count": inconclusive_count,
        "engine_errors": engine_errors,
        "status_counts": status_counts,
        "killed_ids": [t.id for t in killed],
        "oracle_or_equiv_candidates": equiv_or_oracle,
        "per_target": [
            {
                "id": t.id,
                "site": t.site,
                "class": t.mutant_class,
                "file": t.file_path,
                "func": t.func_name,
                "status": t.status,
                "killed": t.killed,
                "witness": t.witness_path,
                "reached": t.reached,
                "infected": t.infected,
                "best_level": t.best_level,
                "prop_div": t.prop_div,
                "prop_trunc": t.prop_trunc,
                "prop_checked": t.prop_checked,
                "attempts": t.attempts,
                "elapsed_secs": round(t.elapsed_secs, 3),
                "notes": t.notes,
            }
            for t in targets
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", type=Path, required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--total-budget-secs", type=float, required=True)
    parser.add_argument("--mode", choices=("adaptive", "baseline"), default="adaptive")
    parser.add_argument("--seeds", type=Path, default=None)
    parser.add_argument("--survey", type=Path, default=None)
    parser.add_argument("--flips", type=Path, default=None)
    parser.add_argument("--probe-secs", type=int, default=2)
    parser.add_argument("--exploit-slice-secs", type=int, default=4)
    parser.add_argument("--probe-seed-limit", type=int, default=DEFAULT_PROBE_SEED_LIMIT)
    parser.add_argument("--runs", type=int, default=200000)
    parser.add_argument("--max-len", type=int, default=4096)
    args = parser.parse_args(argv)

    try:
        summary = run_campaign(
            targets_tsv=args.targets,
            binary=args.binary,
            out_dir=args.out,
            total_budget_secs=args.total_budget_secs,
            mode=args.mode,
            seed_dir=args.seeds,
            survey_tsv=args.survey,
            flips_tsv=args.flips,
            probe_secs=args.probe_secs,
            exploit_slice_secs=args.exploit_slice_secs,
            runs_per_slice=args.runs,
            max_len=args.max_len,
            probe_seed_limit=args.probe_seed_limit,
        )
    except (ValueError, FileNotFoundError, FileExistsError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_INPUT_ERROR

    print(
        f"campaign ({summary['mode']}, {summary['campaign_status']}): "
        f"killed {summary['killed_count']}/{summary['total_targets']}, "
        f"not_killed {summary['not_killed_count']}, "
        f"not_run {summary['not_run_count']}, "
        f"inconclusive {summary['inconclusive_count']}, "
        f"engine_errors {summary['engine_errors']} "
        f"in {summary['elapsed_secs']}s (budget {summary['total_budget_secs']}s)"
    )
    return campaign_exit_code(summary)


if __name__ == "__main__":
    raise SystemExit(main())
