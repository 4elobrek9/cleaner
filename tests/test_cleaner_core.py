import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import cleaner_core
from cleaner_core import (
    Candidate,
    move_to_trash,
    normalize_path,
    scan_roots,
    system_drive_root,
    validate_root,
)


class CleanerCoreTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows scan-scope policy")
    def test_windows_scan_scope_allows_everything_outside_windows(self):
        root = system_drive_root()
        self.assertIsNotNone(root)
        validated_root, error = validate_root(root)
        self.assertEqual(validated_root, normalize_path(root))
        self.assertIsNone(error)

        windows_root = os.environ.get("WINDIR", r"C:\Windows")
        self.assertIsNone(validate_root(windows_root)[0])
        self.assertTrue(cleaner_core._pruned_directory(windows_root))

        allowed_paths = [
            os.environ.get("ProgramFiles"),
            os.environ.get("ProgramFiles(x86)"),
            os.environ.get("ProgramData"),
            os.environ.get("APPDATA"),
            os.environ.get("LOCALAPPDATA"),
        ]
        for path in (item for item in allowed_paths if item and os.path.isdir(item)):
            with self.subTest(path=path):
                validated, error = validate_root(path)
                self.assertEqual(validated, normalize_path(path))
                self.assertIsNone(error)
                self.assertFalse(cleaner_core._pruned_directory(path))

    def test_scan_finds_only_old_files_and_never_proposes_directories(self):
        with tempfile.TemporaryDirectory() as root:
            old_file = os.path.join(root, "old notes.txt")
            recent_file = os.path.join(root, "recent.tmp")
            nested_dir = os.path.join(root, "folder.tmp")
            os.mkdir(nested_dir)
            with open(old_file, "w", encoding="utf-8") as file:
                file.write("review me")
            with open(recent_file, "w", encoding="utf-8") as file:
                file.write("keep me")
            os.utime(old_file, (time.time() - 40 * 86400, time.time() - 40 * 86400))

            report = scan_roots([root], old_age_days=30)

            self.assertEqual([item.path for item in report.candidates], [normalize_path(old_file)])
            self.assertTrue(all(os.path.isfile(item.path) for item in report.candidates))

    def test_duplicate_nested_roots_are_scanned_once(self):
        with tempfile.TemporaryDirectory() as root:
            nested = os.path.join(root, "nested")
            os.mkdir(nested)

            report = scan_roots([nested, root])

            self.assertEqual(report.roots, [normalize_path(root)])
            self.assertTrue(any("уже включена" in message for message in report.skipped))

    def test_selected_non_temp_folder_only_proposes_old_review_extensions(self):
        with tempfile.TemporaryDirectory() as base:
            temp_root = os.path.join(base, "system-temp")
            selected = os.path.join(base, "selected")
            os.mkdir(temp_root)
            os.mkdir(selected)
            old_log = os.path.join(selected, "old.log")
            old_text = os.path.join(selected, "old.txt")
            recent_log = os.path.join(selected, "recent.log")
            for path in (old_log, old_text, recent_log):
                with open(path, "w", encoding="utf-8") as file:
                    file.write("review")
            old = time.time() - 40 * 86400
            os.utime(old_log, (old, old))
            os.utime(old_text, (old, old))

            with patch("cleaner_core.tempfile.gettempdir", return_value=temp_root), \
                    patch.object(cleaner_core.sys, "platform", "linux"), \
                    patch.dict(os.environ, {"APPDATA": "", "LOCALAPPDATA": ""}):
                report = scan_roots([selected], old_age_days=30)

            self.assertEqual([item.path for item in report.candidates], [normalize_path(old_log)])

    def test_large_old_files_are_found_and_recent_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as root:
            old_path = os.path.join(root, "large-archive.bin")
            recent_path = os.path.join(root, "recent-video.bin")
            with open(old_path, "wb") as file:
                file.write(b"x" * 2048)
            with open(recent_path, "wb") as file:
                file.write(b"x" * 2048)
            old = time.time() - 120 * 86400
            os.utime(old_path, (old, old))

            with patch("cleaner_core.tempfile.gettempdir", return_value=os.path.join(root, "system-temp")), \
                    patch.object(cleaner_core.sys, "platform", "linux"), \
                    patch.dict(os.environ, {"APPDATA": "", "LOCALAPPDATA": ""}):
                report = scan_roots(
                    [root],
                    include_review_extensions=False,
                    large_file_min_bytes=1024,
                    large_file_age_days=90,
                )

            self.assertEqual([item.path for item in report.candidates], [normalize_path(old_path)])
            self.assertEqual(report.candidates[0].kind, "large_old_file")
            self.assertEqual(report.as_dict()["large_file_min_bytes"], 1024)

    def test_old_venv_is_found_as_explicit_directory_candidate(self):
        with tempfile.TemporaryDirectory() as root:
            venv = os.path.join(root, ".venv")
            os.mkdir(venv)
            with open(os.path.join(venv, "pyvenv.cfg"), "w", encoding="utf-8") as file:
                file.write("home = python")
            site_packages = os.path.join(venv, "Lib", "site-packages")
            os.makedirs(site_packages)
            payload = os.path.join(site_packages, "package.py")
            with open(payload, "wb") as file:
                file.write(b"x" * 2048)
            old = time.time() - 120 * 86400
            os.utime(payload, (old, old))
            os.utime(os.path.join(venv, "pyvenv.cfg"), (old, old))
            os.utime(venv, (old, old))

            report = scan_roots(
                [root],
                include_review_extensions=False,
                venv_min_bytes=1024,
                venv_age_days=90,
                surface_scan=False,
            )

            self.assertEqual(len(report.candidates), 1)
            candidate = report.candidates[0]
            self.assertEqual(candidate.path, normalize_path(venv))
            self.assertEqual(candidate.kind, "virtualenv")
            self.assertEqual(candidate.count, 2)

    def test_recent_or_small_venv_is_reported_with_its_exclusion_reason(self):
        with tempfile.TemporaryDirectory() as root:
            venv = os.path.join(root, "venv")
            os.mkdir(venv)
            with open(os.path.join(venv, "pyvenv.cfg"), "w", encoding="utf-8") as file:
                file.write("home = python")
            with open(os.path.join(venv, "recent.dat"), "wb") as file:
                file.write(b"small")

            report = scan_roots(
                [root],
                include_review_extensions=False,
                include_large_files=False,
                venv_min_bytes=1024,
                venv_age_days=60,
                surface_scan=False,
            )

            self.assertFalse(report.candidates)
            self.assertEqual(report.detected_environment_count, 1)
            insight = report.folder_insights[0]
            self.assertEqual(insight.path, normalize_path(venv))
            self.assertEqual(insight.category, "environment")
            self.assertTrue(insight.complete)
            self.assertIn("размер меньше", insight.reason)
            self.assertIn("изменения в последние", insight.reason)
            self.assertEqual(report.as_dict()["detected_environment_count"], 1)

    def test_conda_environment_is_detected_and_sent_as_one_folder(self):
        with tempfile.TemporaryDirectory() as root:
            conda = os.path.join(root, "conda-env")
            metadata = os.path.join(conda, "conda-meta")
            os.makedirs(metadata)
            history = os.path.join(metadata, "history")
            python = os.path.join(conda, "python.exe")
            for path in (history, python):
                with open(path, "wb") as file:
                    file.write(b"python environment")
            old = time.time() - 120 * 86400
            for path in (history, python, metadata, conda):
                os.utime(path, (old, old))

            report = scan_roots(
                [root],
                include_review_extensions=False,
                venv_min_bytes=1,
                venv_age_days=90,
                surface_scan=False,
            )

            self.assertEqual(report.detected_environment_count, 1)
            self.assertEqual(len(report.candidates), 1)
            candidate = report.candidates[0]
            self.assertEqual(candidate.path, normalize_path(conda))
            self.assertEqual(candidate.kind, "virtualenv")
            with patch("cleaner_core._send_to_trash") as send_to_trash:
                result = move_to_trash([candidate], [root])

            send_to_trash.assert_called_once_with(candidate.path)
            self.assertEqual(result.moved, [candidate.path])

    def test_modified_venv_is_not_sent_to_trash_after_scan(self):
        with tempfile.TemporaryDirectory() as root:
            venv = os.path.join(root, "venv")
            os.mkdir(venv)
            with open(os.path.join(venv, "pyvenv.cfg"), "w", encoding="utf-8") as file:
                file.write("home = python")
            payload = os.path.join(venv, "package.py")
            with open(payload, "wb") as file:
                file.write(b"x" * 2048)
            old = time.time() - 120 * 86400
            os.utime(payload, (old, old))
            os.utime(os.path.join(venv, "pyvenv.cfg"), (old, old))
            os.utime(venv, (old, old))
            candidate = scan_roots(
                [root], venv_min_bytes=1024, venv_age_days=90, surface_scan=False
            ).candidates[0]
            with open(payload, "ab") as file:
                file.write(b"changed")

            with patch("cleaner_core._send_to_trash") as send_to_trash:
                result = move_to_trash([candidate], [root])

            send_to_trash.assert_not_called()
            self.assertFalse(result.moved)
            self.assertIn("содержимое окружения изменилось", result.failures[0])

    def test_unchanged_venv_is_sent_as_one_folder(self):
        with tempfile.TemporaryDirectory() as root:
            venv = os.path.join(root, "venv")
            os.mkdir(venv)
            with open(os.path.join(venv, "pyvenv.cfg"), "w", encoding="utf-8") as file:
                file.write("home = python")
            payload = os.path.join(venv, "package.py")
            with open(payload, "wb") as file:
                file.write(b"x" * 2048)
            old = time.time() - 120 * 86400
            os.utime(payload, (old, old))
            os.utime(os.path.join(venv, "pyvenv.cfg"), (old, old))
            os.utime(venv, (old, old))
            candidate = scan_roots(
                [root], venv_min_bytes=1024, venv_age_days=90, surface_scan=False
            ).candidates[0]

            with patch("cleaner_core._send_to_trash") as send_to_trash:
                result = move_to_trash([candidate], [root])

            send_to_trash.assert_called_once_with(candidate.path)
            self.assertEqual(result.moved, [candidate.path])
            self.assertEqual(result.moved_bytes, candidate.size)

    def test_changed_file_is_not_sent_to_trash(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "old.tmp")
            with open(path, "w", encoding="utf-8") as file:
                file.write("before")
            os.utime(path, (time.time() - 40 * 86400, time.time() - 40 * 86400))
            candidate = scan_roots([root]).candidates[0]
            with open(path, "w", encoding="utf-8") as file:
                file.write("changed after scan")

            with patch("cleaner_core._send_to_trash") as send_to_trash:
                result = move_to_trash([candidate], [root])

            send_to_trash.assert_not_called()
            self.assertFalse(result.moved)
            self.assertIn("изменился после сканирования", result.failures[0])

    def test_move_to_trash_uses_only_validated_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "old.tmp")
            with open(path, "w", encoding="utf-8") as file:
                file.write("safe to review")
            os.utime(path, (time.time() - 40 * 86400, time.time() - 40 * 86400))
            candidate = scan_roots([root]).candidates[0]

            with patch("cleaner_core._send_to_trash") as send_to_trash:
                result = move_to_trash([candidate], [root])

            send_to_trash.assert_called_once_with(candidate.path)
            self.assertEqual(result.moved, [candidate.path])
            self.assertEqual(result.moved_bytes, candidate.size)

    def test_bulk_cleanup_reports_progress_and_stops_between_items(self):
        with tempfile.TemporaryDirectory() as root:
            paths = [os.path.join(root, f"old-{index}.tmp") for index in range(3)]
            old = time.time() - 40 * 86400
            for path in paths:
                with open(path, "w", encoding="utf-8") as file:
                    file.write("safe to review")
                os.utime(path, (old, old))
            candidates = scan_roots([root]).candidates
            cancel_event = threading.Event()
            progress = []

            def send_to_trash(path):
                if path == candidates[0].path:
                    cancel_event.set()

            with patch("cleaner_core._send_to_trash", side_effect=send_to_trash):
                result = move_to_trash(
                    candidates,
                    [root],
                    cancel_event,
                    lambda processed, total, state, current: progress.append(
                        (processed, total, state.cancelled, current)
                    ),
                )

            self.assertTrue(result.cancelled)
            self.assertEqual(result.processed_count, 1)
            self.assertEqual(len(result.moved), 1)
            self.assertEqual(progress[-1][0:3], (1, 3, True))
            self.assertEqual(progress[-1][3], candidates[0].path)

    def test_outside_selected_roots_are_rejected(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as other:
            path = os.path.join(other, "file.tmp")
            with open(path, "w", encoding="utf-8") as file:
                file.write("outside")
            info = os.stat(path)
            candidate = Candidate(
                path=path,
                root=os.path.realpath(root),
                size=info.st_size,
                modified_at=info.st_mtime,
                modified_ns=info.st_mtime_ns,
                device=info.st_dev,
                inode=info.st_ino,
                reason="test",
            )

            with patch("cleaner_core._send_to_trash") as send_to_trash:
                result = move_to_trash([candidate], [root, other])

            send_to_trash.assert_not_called()
            self.assertFalse(result.moved)
            self.assertIn("вне выбранных папок", result.failures[0])

    def test_surface_scan_stops_after_three_directory_levels(self):
        with tempfile.TemporaryDirectory(dir=os.getcwd()) as root:
            game = os.path.join(root, "Games")
            section = os.path.join(game, "Steam")
            deeper = os.path.join(section, "steamapps", "common")
            os.makedirs(deeper)
            visible = os.path.join(section, "old.iso")
            hidden = os.path.join(deeper, "old-game.bin")
            for path in (visible, hidden):
                with open(path, "wb") as file:
                    file.write(b"x" * 2048)
                old = time.time() - 120 * 86400
                os.utime(path, (old, old))

            report = scan_roots(
                [root],
                include_review_extensions=False,
                large_file_min_bytes=1024,
                large_file_age_days=90,
            )

            self.assertTrue(report.surface_scan)
            self.assertEqual(len(report.candidates), 1)
            self.assertEqual(report.candidates[0].path, normalize_path(visible))
            self.assertTrue(any(item.path == normalize_path(section) for item in report.folder_insights))
            self.assertEqual(report.scanned_entries, 5)

    def test_surface_scan_reports_venv_without_measuring_or_selecting_it(self):
        with tempfile.TemporaryDirectory() as root:
            venv = os.path.join(root, ".venv")
            os.mkdir(venv)
            with open(os.path.join(venv, "pyvenv.cfg"), "w", encoding="utf-8") as file:
                file.write("home = python")
            nested = os.path.join(venv, "Lib", "site-packages")
            os.makedirs(nested)
            with open(os.path.join(nested, "package.py"), "wb") as file:
                file.write(b"x" * 2048)

            report = scan_roots([root])

            self.assertFalse(report.candidates)
            self.assertEqual(len(report.folder_insights), 1)
            self.assertEqual(report.folder_insights[0].path, normalize_path(venv))
            self.assertIn("не обходит окружение целиком", report.folder_insights[0].reason)

    def test_surface_scan_stops_at_entry_limit_and_marks_incomplete_report(self):
        with tempfile.TemporaryDirectory() as root:
            for index in range(5):
                with open(os.path.join(root, f"file-{index}.dat"), "wb") as file:
                    file.write(b"x")

            with patch.object(cleaner_core, "SURFACE_MAX_ENTRIES", 3):
                report = scan_roots([root])

            self.assertTrue(report.scan_truncated)
            self.assertEqual(report.scanned_entries, 3)
            self.assertTrue(any("остановлен после" in message for message in report.skipped))

    def test_surface_scan_keeps_one_extra_level_for_temp_folders(self):
        with tempfile.TemporaryDirectory() as root:
            temp_root = os.path.join(root, "AppData", "Local", "Temp")
            nested_temp = os.path.join(temp_root, "installer")
            os.makedirs(nested_temp)
            old_file = os.path.join(nested_temp, "old.tmp")
            with open(old_file, "w", encoding="utf-8") as file:
                file.write("temporary")
            old = time.time() - 10 * 86400
            os.utime(old_file, (old, old))

            with patch("cleaner_core.tempfile.gettempdir", return_value=temp_root), \
                    patch.object(cleaner_core.sys, "platform", "linux"), \
                    patch.dict(os.environ, {"APPDATA": "", "LOCALAPPDATA": ""}):
                report = scan_roots(
                    [root],
                    include_review_extensions=False,
                    include_large_files=False,
                )

            self.assertEqual([item.path for item in report.candidates], [normalize_path(old_file)])
            self.assertEqual(report.candidates[0].kind, "temporary")

    def test_full_scan_uses_scandir_metadata_without_statting_every_file_twice(self):
        with tempfile.TemporaryDirectory(dir=os.getcwd()) as root:
            for index in range(50):
                with open(os.path.join(root, f"recent-{index}.dat"), "wb") as file:
                    file.write(b"content")

            original_lstat = os.lstat
            with patch.object(cleaner_core.os, "lstat", wraps=original_lstat) as lstat:
                report = scan_roots([root], surface_scan=False)

            self.assertEqual(report.scanned_files, 50)
            self.assertEqual(report.scanned_entries, 50)
            self.assertFalse(report.candidates)
            self.assertLess(lstat.call_count, 10)


if __name__ == "__main__":
    unittest.main()
