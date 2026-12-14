import os
import stat
import sys
import tempfile
import time
import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable


REVIEW_EXTENSIONS = {
    ".bak", ".cache", ".class", ".dmp", ".dump", ".err", ".junk",
    ".log", ".o", ".obj", ".old", ".pyc", ".swp", ".temp", ".tmp",
}
TEMP_AGE_DAYS = 7
DEFAULT_OLD_AGE_DAYS = 30
LARGE_FILE_MIN_BYTES = 512 * 1024 * 1024
LARGE_FILE_AGE_DAYS = 90
VENV_MIN_BYTES = 128 * 1024 * 1024
VENV_AGE_DAYS = 60
SURFACE_MAX_DEPTH = 3
SURFACE_MAX_ENTRIES = 25000
LIKELY_LARGE_DIRECTORY_NAMES = {
    ".venv", "venv", "node_modules", "steam", "steamapps", "epic games",
    "xboxgames", "games", "game", "downloads", "videos", "models",
    "packages", "cache", "caches", "build", "dist", "target", "mods",
}


@dataclass(frozen=True)
class Candidate:
    path: str
    root: str
    size: int
    modified_at: float
    modified_ns: int
    device: int
    inode: int
    reason: str
    kind: str = "old_temp"
    count: int = 1
    signature: str = ""

    @property
    def age_days(self) -> int:
        return max(0, int((time.time() - self.modified_at) // 86400))


@dataclass(frozen=True)
class FolderInsight:
    path: str
    observed_bytes: int
    observed_files: int
    depth: int
    reason: str
    category: str = "folder"
    complete: bool = False


@dataclass
class ScanReport:
    roots: list[str]
    old_age_days: int
    large_file_min_bytes: int = LARGE_FILE_MIN_BYTES
    large_file_age_days: int = LARGE_FILE_AGE_DAYS
    venv_min_bytes: int = VENV_MIN_BYTES
    venv_age_days: int = VENV_AGE_DAYS
    include_review_extensions: bool = True
    include_large_files: bool = True
    include_virtualenvs: bool = True
    scanned_files: int = 0
    scanned_entries: int = 0
    surface_scan: bool = False
    scan_depth_limit: int | None = None
    scan_entry_limit: int | None = None
    scan_truncated: bool = False
    detected_environment_count: int = 0
    candidates: list[Candidate] = field(default_factory=list)
    folder_insights: list[FolderInsight] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    completed_at: str = ""
    cancelled: bool = False

    @property
    def candidate_bytes(self) -> int:
        return sum(item.size for item in self.candidates)

    def as_dict(self) -> dict:
        return {
            "completed_at": self.completed_at,
            "roots": self.roots,
            "old_age_days": self.old_age_days,
            "large_file_min_bytes": self.large_file_min_bytes,
            "large_file_age_days": self.large_file_age_days,
            "venv_min_bytes": self.venv_min_bytes,
            "venv_age_days": self.venv_age_days,
            "include_review_extensions": self.include_review_extensions,
            "include_large_files": self.include_large_files,
            "include_virtualenvs": self.include_virtualenvs,
            "scanned_files": self.scanned_files,
            "scanned_entries": self.scanned_entries,
            "surface_scan": self.surface_scan,
            "scan_depth_limit": self.scan_depth_limit,
            "scan_entry_limit": self.scan_entry_limit,
            "scan_truncated": self.scan_truncated,
            "detected_environment_count": self.detected_environment_count,
            "candidate_count": len(self.candidates),
            "candidate_bytes": self.candidate_bytes,
            "cancelled": self.cancelled,
            "candidates": [asdict(item) for item in self.candidates],
            "folder_insights": [asdict(item) for item in self.folder_insights],
            "skipped": self.skipped,
        }


@dataclass
class CleanupResult:
    moved: list[str] = field(default_factory=list)
    moved_candidates: list[Candidate] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    moved_bytes: int = 0
    processed_count: int = 0
    cancelled: bool = False


@dataclass(frozen=True)
class InstalledProgram:
    name: str
    publisher: str = ""
    version: str = ""
    install_date: str = ""
    size: int = 0
    install_location: str = ""


def default_roots() -> list[str]:
    home = os.path.expanduser("~")
    return [os.path.realpath(home)] if os.path.isdir(home) else []


def system_drive_root() -> str | None:
    if not sys.platform.startswith("win"):
        return None
    drive = os.environ.get("SystemDrive") or os.path.splitdrive(os.path.abspath(os.sep))[0]
    root = drive + os.sep if drive else ""
    return root if root and os.path.isdir(root) else None


def normalize_path(path: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.abspath(os.path.expanduser(path))))


def _is_reparse_or_link(path: str, info: os.stat_result | None = None) -> bool:
    try:
        info = info or os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & reparse_flag)


def _is_python_environment(path: str) -> bool:
    return os.path.isfile(os.path.join(path, "pyvenv.cfg")) or os.path.isfile(
        os.path.join(path, "conda-meta", "history")
    )


def _within(path: str, parent: str) -> bool:
    try:
        normalized_parent = normalize_path(parent)
        return os.path.commonpath((normalize_path(path), normalized_parent)) == normalized_parent
    except (OSError, ValueError):
        return False


def _windows_protected_roots() -> list[str]:
    if not sys.platform.startswith("win"):
        return ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc",
                "/root", "/sbin", "/sys", "/usr", "/var"]
    return [os.environ.get("WINDIR", r"C:\Windows")]


def validate_root(path: str) -> tuple[str | None, str | None]:
    if not path or not os.path.isdir(path):
        return None, "Папка не существует или недоступна."
    if _is_reparse_or_link(path):
        return None, "Символические ссылки и junction-папки нельзя сканировать."

    root = normalize_path(path)
    _, tail = os.path.splitdrive(root)
    if not tail.strip("\\/") and not sys.platform.startswith("win"):
        return None, "Корень диска нельзя выбрать для сканирования."

    for protected in _windows_protected_roots():
        if _within(root, protected) or (
            not sys.platform.startswith("win") and _within(protected, root)
        ):
            return None, "Папка Windows и её содержимое защищены."

    return root, None


def _pruned_directory(path: str, info: os.stat_result | None = None) -> bool:
    if _is_reparse_or_link(path, info):
        return True
    for protected in _windows_protected_roots():
        if _within(path, protected):
            return True
    return False


def _overlapping_roots(roots: Iterable[str]) -> tuple[list[str], list[str]]:
    accepted: list[str] = []
    skipped: list[str] = []
    for root in sorted(set(roots), key=len):
        if any(_within(root, existing) for existing in accepted):
            skipped.append(f"{root}: уже включена в одну из выбранных папок.")
        else:
            accepted.append(root)
    return accepted, skipped


def _measure_directory(
    path: str,
    cancel_event=None,
    progress: Callable[[str], None] | None = None,
) -> tuple[int, int, float, str, list[str]]:
    total_size = 0
    count = 0
    latest_mtime = 0.0
    digest = hashlib.sha256()
    errors = []
    last_progress_at = 0.0
    entries_seen = 0
    for directory, dirnames, filenames in os.walk(
        path,
        topdown=True,
        followlinks=False,
        onerror=lambda error: errors.append(str(error)),
    ):
        if cancel_event and cancel_event.is_set():
            break
        current_progress_at = time.monotonic()
        if progress and current_progress_at - last_progress_at >= 0.15:
            progress(f"Проверяю окружение: {count:,} файлов · {directory}".replace(",", " "))
            last_progress_at = current_progress_at
        dirnames[:] = sorted([
            name for name in dirnames
            if not _is_reparse_or_link(os.path.join(directory, name))
        ])
        try:
            directory_info = os.stat(directory, follow_symlinks=False)
            relative_directory = os.path.relpath(directory, path)
            digest.update(
                f"DIR\0{relative_directory}\0{directory_info.st_mtime_ns}\0"
                f"{directory_info.st_dev}\0{directory_info.st_ino}\n".encode(
                    "utf-8", errors="surrogatepass"
                )
            )
        except OSError as error:
            errors.append(str(error))
        for name in sorted(filenames):
            entries_seen += 1
            current_progress_at = time.monotonic()
            if (
                progress
                and entries_seen % 256 == 0
                and current_progress_at - last_progress_at >= 0.15
            ):
                progress(
                    f"Проверяю окружение: {count:,} файлов · {directory}".replace(",", " ")
                )
                last_progress_at = current_progress_at
            file_path = os.path.join(directory, name)
            try:
                info = os.lstat(file_path)
                if _is_reparse_or_link(file_path, info) or not stat.S_ISREG(info.st_mode):
                    continue
                relative = os.path.relpath(file_path, path)
                digest.update(
                    f"{relative}\0{info.st_size}\0{info.st_mtime_ns}\0{info.st_dev}\0{info.st_ino}\n".encode(
                        "utf-8", errors="surrogatepass"
                    )
                )
                total_size += info.st_size
                count += 1
                latest_mtime = max(latest_mtime, info.st_mtime)
            except OSError:
                errors.append(f"{file_path}: не удалось проверить файл")
                continue
    return total_size, count, latest_mtime, digest.hexdigest(), errors


def _scan_surface_root(
    report: ScanReport,
    root: str,
    cancel_event,
    progress,
    old_threshold: float,
    large_threshold: float,
    temp_threshold: float,
    temp_roots: set[str],
    old_age_days: int,
    include_review_extensions: bool,
    include_large_files: bool,
    include_virtualenvs: bool,
    large_file_min_bytes: int,
    large_file_age_days: int,
) -> None:
    directory_sizes: dict[str, list[int]] = {}
    pending = [(root, 0)]
    last_progress_at = 0.0
    while pending and not report.scan_truncated:
        if cancel_event and cancel_event.is_set():
            report.cancelled = True
            return
        directory, depth = pending.pop()
        if _pruned_directory(directory):
            continue
        directory_sizes.setdefault(directory, [depth, 0, 0])
        now = time.monotonic()
        if progress and now - last_progress_at >= 0.15:
            progress(f"Быстрый просмотр: {directory}")
            last_progress_at = now

        child_directories = []
        found_environment_marker = False
        found_conda_metadata = False
        directory_candidate_start = len(report.candidates)
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if cancel_event and cancel_event.is_set():
                        report.cancelled = True
                        return
                    if report.scanned_entries >= SURFACE_MAX_ENTRIES:
                        report.scan_truncated = True
                        break
                    report.scanned_entries += 1
                    path = entry.path
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if _is_reparse_or_link(path, info):
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if entry.name.casefold() == "conda-meta":
                                found_conda_metadata = True
                            child_depth = depth + 1
                            if child_depth <= SURFACE_MAX_DEPTH:
                                directory_sizes.setdefault(path, [child_depth, 0, 0])
                            temp_child = any(_within(path, temp) for temp in temp_roots)
                            if (
                                child_depth <= SURFACE_MAX_DEPTH
                                or (
                                    temp_child
                                    and child_depth <= SURFACE_MAX_DEPTH + 1
                                )
                            ) and not _pruned_directory(path):
                                child_directories.append((path, child_depth))
                            continue
                        if not stat.S_ISREG(info.st_mode):
                            continue
                        report.scanned_files += 1
                        if entry.name.casefold() == "pyvenv.cfg":
                            found_environment_marker = True
                        for ancestor, _ in _surface_ancestors(directory, root, depth):
                            values = directory_sizes.get(ancestor)
                            if values is not None:
                                values[1] += info.st_size
                                values[2] += 1

                        in_temp = any(_within(path, temp) for temp in temp_roots)
                        age_limit = temp_threshold if in_temp else old_threshold
                        if info.st_mtime >= age_limit:
                            continue
                        extension = Path(entry.name).suffix.lower()
                        if in_temp:
                            reason = f"Временная папка; файл не менялся {TEMP_AGE_DAYS}+ дней"
                            kind = "temporary"
                        elif include_review_extensions and extension in REVIEW_EXTENSIONS:
                            reason = f"Расширение {extension}; файл не менялся {old_age_days}+ дней"
                            kind = "old_extension"
                        elif (
                            include_large_files
                            and info.st_size >= large_file_min_bytes
                            and info.st_mtime < large_threshold
                        ):
                            reason = f"Крупный файл; не менялся {large_file_age_days}+ дней"
                            kind = "large_old_file"
                        else:
                            continue
                        candidate_info = os.lstat(path)
                        if (
                            not stat.S_ISREG(candidate_info.st_mode)
                            or _is_reparse_or_link(path, candidate_info)
                            or candidate_info.st_size != info.st_size
                            or candidate_info.st_mtime_ns != info.st_mtime_ns
                        ):
                            report.skipped.append(f"{path}: файл изменился во время проверки.")
                            continue
                        report.candidates.append(Candidate(
                            path=normalize_path(path),
                            root=root,
                            size=candidate_info.st_size,
                            modified_at=candidate_info.st_mtime,
                            modified_ns=candidate_info.st_mtime_ns,
                            device=candidate_info.st_dev,
                            inode=candidate_info.st_ino,
                            reason=reason,
                            kind=kind,
                        ))
                    except OSError as error:
                        report.skipped.append(f"{path}: {error}")
        except OSError as error:
            report.skipped.append(f"{directory}: {error}")
            continue

        if found_conda_metadata and os.path.isfile(
            os.path.join(directory, "conda-meta", "history")
        ):
            found_environment_marker = True

        if found_environment_marker and include_virtualenvs:
            report.detected_environment_count += 1
            del report.candidates[directory_candidate_start:]
            child_directories.clear()
            report.folder_insights.append(FolderInsight(
                path=normalize_path(directory),
                observed_bytes=sum(
                    entry[1] for path, entry in directory_sizes.items()
                    if path == directory or _within(path, directory)
                ),
                observed_files=sum(
                    entry[2] for path, entry in directory_sizes.items()
                    if path == directory or _within(path, directory)
                ),
                depth=depth,
                reason=(
                    "Найдено Conda-окружение; быстрый режим не обходит его целиком."
                    if found_conda_metadata
                    else "Найден pyvenv.cfg; быстрый режим не обходит окружение целиком."
                ),
                category="environment",
            ))
        pending.extend(reversed(child_directories))
        if report.scan_truncated:
            report.skipped.append(
                f"{root}: быстрый просмотр остановлен после {SURFACE_MAX_ENTRIES:,} записей."
                .replace(",", " ")
            )

    for path, (depth, observed_bytes, observed_files) in directory_sizes.items():
        if any(insight.path == normalize_path(path) for insight in report.folder_insights):
            continue
        name = os.path.basename(path).casefold()
        if observed_bytes < large_file_min_bytes and name not in LIKELY_LARGE_DIRECTORY_NAMES:
            continue
        reason = "Нижняя оценка по просмотренным уровням; содержимое глубже не считано."
        if name in LIKELY_LARGE_DIRECTORY_NAMES and observed_bytes < large_file_min_bytes:
            reason = "Название часто встречается у крупных данных; размер папки не измерен."
        report.folder_insights.append(FolderInsight(
            path=normalize_path(path),
            observed_bytes=observed_bytes,
            observed_files=observed_files,
            depth=depth,
            reason=reason,
        ))
    report.folder_insights.sort(
        key=lambda item: (-item.observed_bytes, item.path.casefold())
    )
    del report.folder_insights[100:]


def _surface_ancestors(directory: str, root: str, depth: int):
    current = directory
    current_depth = depth
    while current_depth >= 0:
        yield current, current_depth
        if current == root:
            break
        current = os.path.dirname(current)
        current_depth -= 1


def _scan_full_root(
    report: ScanReport,
    root: str,
    cancel_event,
    progress,
    old_threshold: float,
    large_threshold: float,
    venv_threshold: float,
    temp_threshold: float,
    temp_roots: set[str],
    old_age_days: int,
    include_review_extensions: bool,
    include_large_files: bool,
    include_virtualenvs: bool,
    large_file_min_bytes: int,
    large_file_age_days: int,
    venv_min_bytes: int,
    venv_age_days: int,
) -> None:
    pending = [(root, None)]
    last_progress_at = 0.0
    scan_started_at = time.monotonic()
    while pending:
        if cancel_event and cancel_event.is_set():
            report.cancelled = True
            return
        directory, directory_info = pending.pop()
        if _pruned_directory(directory, directory_info):
            continue
        current_progress_at = time.monotonic()
        if progress and current_progress_at - last_progress_at >= 0.15:
            elapsed = max(current_progress_at - scan_started_at, 0.001)
            rate = int(report.scanned_files / elapsed)
            progress(
                f"Полный обход · файлов: {report.scanned_files:,} · "
                f"{rate:,} файлов/с · {directory}"
                .replace(",", " ")
            )
            last_progress_at = current_progress_at

        child_directories = []
        found_environment_marker = False
        found_conda_metadata = False
        direct_file_count = 0
        directory_candidate_start = len(report.candidates)
        in_temp_directory = any(_within(directory, temp) for temp in temp_roots)
        try:
            with os.scandir(directory) as entries:
                entries_seen = 0
                for entry in entries:
                    if cancel_event and cancel_event.is_set():
                        report.cancelled = True
                        break
                    report.scanned_entries += 1
                    entries_seen += 1
                    current_progress_at = time.monotonic()
                    if (
                        progress
                        and entries_seen % 256 == 0
                        and current_progress_at - last_progress_at >= 0.15
                    ):
                        elapsed = max(current_progress_at - scan_started_at, 0.001)
                        rate = int(report.scanned_files / elapsed)
                        progress(
                            f"Полный обход · файлов: {report.scanned_files:,} · "
                            f"{rate:,} файлов/с · {directory}".replace(",", " ")
                        )
                        last_progress_at = current_progress_at
                    path = entry.path
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if _is_reparse_or_link(path, info):
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if entry.name.casefold() == "conda-meta":
                                found_conda_metadata = True
                            if not _pruned_directory(path, info):
                                child_directories.append((path, info))
                            continue
                        if not stat.S_ISREG(info.st_mode):
                            continue
                        report.scanned_files += 1
                        direct_file_count += 1
                        if entry.name.casefold() == "pyvenv.cfg":
                            found_environment_marker = True

                        age_limit = temp_threshold if in_temp_directory else old_threshold
                        if info.st_mtime >= age_limit:
                            continue
                        extension = Path(entry.name).suffix.lower()
                        if in_temp_directory:
                            reason = f"Временная папка; файл не менялся {TEMP_AGE_DAYS}+ дней"
                            kind = "temporary"
                        elif include_review_extensions and extension in REVIEW_EXTENSIONS:
                            reason = f"Расширение {extension}; файл не менялся {old_age_days}+ дней"
                            kind = "old_extension"
                        elif (
                            include_large_files
                            and info.st_size >= large_file_min_bytes
                            and info.st_mtime < large_threshold
                        ):
                            reason = f"Крупный файл; не менялся {large_file_age_days}+ дней"
                            kind = "large_old_file"
                        else:
                            continue

                        candidate_info = os.lstat(path)
                        if (
                            not stat.S_ISREG(candidate_info.st_mode)
                            or _is_reparse_or_link(path, candidate_info)
                            or candidate_info.st_size != info.st_size
                            or candidate_info.st_mtime_ns != info.st_mtime_ns
                        ):
                            report.skipped.append(f"{path}: файл изменился во время проверки.")
                            continue
                        report.candidates.append(Candidate(
                            path=path,
                            root=root,
                            size=candidate_info.st_size,
                            modified_at=candidate_info.st_mtime,
                            modified_ns=candidate_info.st_mtime_ns,
                            device=candidate_info.st_dev,
                            inode=candidate_info.st_ino,
                            reason=reason,
                            kind=kind,
                        ))
                    except OSError as error:
                        report.skipped.append(f"{path}: {error}")
        except OSError as error:
            report.skipped.append(f"{directory}: {error}")
            continue

        if report.cancelled:
            return

        if found_conda_metadata and os.path.isfile(
            os.path.join(directory, "conda-meta", "history")
        ):
            found_environment_marker = True

        if found_environment_marker and include_virtualenvs:
            report.detected_environment_count += 1
            del report.candidates[directory_candidate_start:]
            child_directories.clear()
            try:
                info = os.lstat(directory)
                size, file_count, latest_mtime, signature, errors = _measure_directory(
                    directory,
                    cancel_event,
                    progress,
                )
                report.scanned_files += max(0, file_count - direct_file_count)
                if cancel_event and cancel_event.is_set():
                    report.cancelled = True
                    return
                if errors:
                    report.skipped.extend(errors)
                elif size >= venv_min_bytes and latest_mtime < venv_threshold:
                    report.candidates.append(Candidate(
                        path=normalize_path(directory),
                        root=root,
                        size=size,
                        modified_at=latest_mtime,
                        modified_ns=info.st_mtime_ns,
                        device=info.st_dev,
                        inode=info.st_ino,
                        reason=(
                            f"Python/Conda-окружение; нет изменений {venv_age_days}+ дней"
                        ),
                        kind="virtualenv",
                        count=file_count,
                        signature=signature,
                    ))
                else:
                    reasons = []
                    if size < venv_min_bytes:
                        minimum_mib = venv_min_bytes // (1024 * 1024)
                        reasons.append(f"размер меньше {minimum_mib} МиБ")
                    if latest_mtime >= venv_threshold:
                        reasons.append(
                            f"есть изменения в последние {venv_age_days} дней"
                        )
                    relative_path = os.path.relpath(directory, root)
                    depth = (
                        0 if relative_path == os.curdir
                        else relative_path.count(os.sep) + 1
                    )
                    report.folder_insights.append(FolderInsight(
                        path=normalize_path(directory),
                        observed_bytes=size,
                        observed_files=file_count,
                        depth=depth,
                        reason=(
                            "Окружение проверено полностью, но не предлагается для "
                            f"переноса: {', '.join(reasons)}."
                        ),
                        category="environment",
                        complete=True,
                    ))
                if errors:
                    relative_path = os.path.relpath(directory, root)
                    depth = (
                        0 if relative_path == os.curdir
                        else relative_path.count(os.sep) + 1
                    )
                    report.folder_insights.append(FolderInsight(
                        path=normalize_path(directory),
                        observed_bytes=size,
                        observed_files=file_count,
                        depth=depth,
                        reason=(
                            "Окружение распознано, но содержимое проверено не полностью; "
                            "в корзину оно не предлагается."
                        ),
                        category="environment",
                    ))
            except OSError as error:
                report.skipped.append(f"{directory}: {error}")
            continue

        pending.extend(reversed(child_directories))


def scan_roots(
    roots: Iterable[str],
    old_age_days: int = DEFAULT_OLD_AGE_DAYS,
    cancel_event=None,
    progress: Callable[[str], None] | None = None,
    include_review_extensions: bool = True,
    include_large_files: bool = True,
    include_virtualenvs: bool = True,
    large_file_min_bytes: int = LARGE_FILE_MIN_BYTES,
    large_file_age_days: int = LARGE_FILE_AGE_DAYS,
    venv_min_bytes: int = VENV_MIN_BYTES,
    venv_age_days: int = VENV_AGE_DAYS,
    surface_scan: bool = True,
) -> ScanReport:
    report = ScanReport(
        [],
        old_age_days,
        large_file_min_bytes=large_file_min_bytes,
        large_file_age_days=large_file_age_days,
        venv_min_bytes=venv_min_bytes,
        venv_age_days=venv_age_days,
        include_review_extensions=include_review_extensions,
        include_large_files=include_large_files,
        include_virtualenvs=include_virtualenvs,
        surface_scan=surface_scan,
        scan_depth_limit=SURFACE_MAX_DEPTH if surface_scan else None,
        scan_entry_limit=SURFACE_MAX_ENTRIES if surface_scan else None,
    )
    validated: list[str] = []
    for requested in roots:
        root, error = validate_root(requested)
        if error:
            report.skipped.append(f"{requested}: {error}")
        elif root:
            validated.append(root)
    report.roots, overlaps = _overlapping_roots(validated)
    report.skipped.extend(overlaps)

    temp_roots = {normalize_path(tempfile.gettempdir())}
    if sys.platform.startswith("win") and os.environ.get("LOCALAPPDATA"):
        temp_roots.add(normalize_path(os.path.join(os.environ["LOCALAPPDATA"], "Temp")))
    now = time.time()
    old_threshold = now - max(1, old_age_days) * 86400
    large_threshold = now - max(1, large_file_age_days) * 86400
    venv_threshold = now - max(1, venv_age_days) * 86400
    temp_threshold = now - TEMP_AGE_DAYS * 86400
    for root in report.roots:
        if surface_scan:
            _scan_surface_root(
                report,
                root,
                cancel_event,
                progress,
                old_threshold,
                large_threshold,
                temp_threshold,
                temp_roots,
                old_age_days,
                include_review_extensions,
                include_large_files,
                include_virtualenvs,
                large_file_min_bytes,
                large_file_age_days,
            )
            if report.cancelled or report.scan_truncated:
                break
            continue
        _scan_full_root(
            report,
            root,
            cancel_event,
            progress,
            old_threshold,
            large_threshold,
            venv_threshold,
            temp_threshold,
            temp_roots,
            old_age_days,
            include_review_extensions,
            include_large_files,
            include_virtualenvs,
            large_file_min_bytes,
            large_file_age_days,
            venv_min_bytes,
            venv_age_days,
        )
        if report.cancelled:
            break

    report.candidates.sort(key=lambda item: (-item.size, item.path.casefold()))
    report.completed_at = datetime.now(timezone.utc).isoformat()
    return report


def list_installed_programs() -> list[InstalledProgram]:
    if not sys.platform.startswith("win"):
        return []

    import winreg

    uninstall_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    registry_views = (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)
    roots = (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER)
    programs: dict[tuple[str, str], InstalledProgram] = {}
    for hive in roots:
        for view in registry_views:
            try:
                parent = winreg.OpenKey(hive, uninstall_key, 0, winreg.KEY_READ | view)
            except OSError:
                continue
            with parent:
                index = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(parent, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(parent, subkey_name, 0, winreg.KEY_READ | view) as entry:
                            name = winreg.QueryValueEx(entry, "DisplayName")[0]
                            if not isinstance(name, str) or not name.strip():
                                continue
                            try:
                                hidden = winreg.QueryValueEx(entry, "SystemComponent")[0]
                                if int(hidden) == 1:
                                    continue
                            except (OSError, ValueError, TypeError):
                                pass
                            publisher = _registry_text(winreg, entry, "Publisher")
                            version = _registry_text(winreg, entry, "DisplayVersion")
                            install_date = _registry_text(winreg, entry, "InstallDate")
                            location = _registry_text(winreg, entry, "InstallLocation")
                            try:
                                size = int(winreg.QueryValueEx(entry, "EstimatedSize")[0]) * 1024
                            except (OSError, ValueError, TypeError):
                                size = 0
                            program = InstalledProgram(
                                name=name.strip(),
                                publisher=publisher,
                                version=version,
                                install_date=install_date,
                                size=size,
                                install_location=location,
                            )
                            key = (program.name.casefold(), program.publisher.casefold())
                            existing = programs.get(key)
                            if existing is None or program.size > existing.size:
                                programs[key] = program
                    except OSError:
                        continue
    return sorted(programs.values(), key=lambda program: program.name.casefold())


def _registry_text(winreg, entry, name: str) -> str:
    try:
        value = winreg.QueryValueEx(entry, name)[0]
        return value.strip() if isinstance(value, str) else ""
    except OSError:
        return ""


def _send_to_trash(path: str) -> None:
    try:
        from send2trash import send2trash
    except ImportError as error:
        raise RuntimeError("Не найден Send2Trash. Установите зависимости командой: pip install -r requirements.txt") from error
    send2trash(path)


def move_to_trash(
    candidates: Iterable[Candidate],
    allowed_roots: Iterable[str],
    cancel_event=None,
    progress: Callable[[int, int, CleanupResult, str], None] | None = None,
) -> CleanupResult:
    result = CleanupResult()
    roots = [normalize_path(root) for root in allowed_roots]
    items = list(candidates)
    last_progress_at = 0.0
    current_path = ""
    for candidate in items:
        if cancel_event and cancel_event.is_set():
            result.cancelled = True
            break
        path = candidate.path
        current_path = path
        try:
            root = normalize_path(candidate.root)
            if root not in roots or not _within(path, root):
                raise ValueError("путь находится вне выбранных папок")
            if _is_reparse_or_link(path):
                raise ValueError("ссылка или junction не удаляются")
            real_path = normalize_path(path)
            if not _within(real_path, root):
                raise ValueError("путь после разрешения ссылок находится вне выбранных папок")
            info = os.stat(path, follow_symlinks=False)
            if candidate.kind == "virtualenv":
                if not stat.S_ISDIR(info.st_mode) or not _is_python_environment(path):
                    raise ValueError(
                        "каталог больше не является Python- или Conda-окружением"
                    )
                size, count, _, signature, errors = _measure_directory(
                    path, cancel_event
                )
                if cancel_event and cancel_event.is_set():
                    result.cancelled = True
                    break
                if errors:
                    raise ValueError("не удалось проверить всё содержимое окружения")
                if (size, count, signature, info.st_mtime_ns, info.st_dev, info.st_ino) != (
                    candidate.size, candidate.count, candidate.signature,
                    candidate.modified_ns, candidate.device, candidate.inode,
                ):
                    raise ValueError("содержимое окружения изменилось после сканирования")
            else:
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("путь больше не является обычным файлом")
                if (info.st_size, info.st_mtime_ns, info.st_dev, info.st_ino) != (
                    candidate.size, candidate.modified_ns, candidate.device, candidate.inode
                ):
                    raise ValueError("файл изменился после сканирования; выполните новое сканирование")
            _send_to_trash(path)
            result.moved.append(path)
            result.moved_candidates.append(candidate)
            result.moved_bytes += candidate.size
        except Exception as error:
            result.failures.append(f"{path}: {error}")
        result.processed_count += 1
        now = time.monotonic()
        if progress and (
            result.processed_count % 25 == 0
            or now - last_progress_at >= 0.2
        ):
            progress(result.processed_count, len(items), result, current_path)
            last_progress_at = now
    if progress:
        progress(result.processed_count, len(items), result, current_path)
    return result
