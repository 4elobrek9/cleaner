import json
import os
import sys
import tempfile
import threading
import time
from datetime import datetime

from PyQt6.QtCore import QObject, QThread, Qt, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QProgressBar,
    QTabWidget,
    QSpinBox,
    QTreeWidget,
    QTreeWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)
from PyQt6.QtCore import QUrl

from cleaner_core import (
    Candidate,
    CleanupResult,
    ScanReport,
    default_roots,
    list_installed_programs,
    move_to_trash,
    scan_roots,
    system_drive_root,
)


APP_STYLE = """
QMainWindow { background: #10161c; }
QWidget { color: #e9e7e1; font-family: "Segoe UI"; font-size: 10pt; }
QLabel { background: transparent; }
QLabel#Title { color: #f3f0e9; font-size: 22pt; font-weight: 650; }
QLabel#Subtitle, QLabel#Muted { color: #a4aaa8; }
QLabel#SectionTitle { color: #f3f0e9; font-size: 12pt; font-weight: 600; }
QLabel#MetricValue { color: #f3f0e9; font-size: 17pt; font-weight: 650; }
QLabel#MetricLabel { color: #a4aaa8; font-size: 9pt; }
QFrame#Card { background: #171f25; border: 1px solid #293238; border-radius: 9px; }
QFrame#Hero { background: #1b2926; border: 1px solid #33413b; border-radius: 10px; }
QPushButton, QToolButton {
  background: #232d33; color: #e9e7e1; border: 1px solid #39464b;
  border-radius: 6px; padding: 8px 12px;
}
QPushButton:hover, QToolButton:hover { background: #2c393c; }
QPushButton:disabled { color: #727d7b; background: #20272b; border-color: #30383a; }
QPushButton#Primary { background: #8caa91; color: #102017; border: 0; font-weight: 650; }
QPushButton#Primary:hover { background: #a1bba4; }
QPushButton#Danger { background: #74494a; color: #fff3ec; border: 0; font-weight: 600; }
QPushButton#Danger:hover { background: #895657; }
QLineEdit, QSpinBox, QListWidget, QTreeWidget {
  background: #11181d; border: 1px solid #364247; border-radius: 5px;
  padding: 7px; color: #e9e7e1; selection-background-color: #526a5b;
}
QTreeWidget { padding: 2px; alternate-background-color: #192126; }
QHeaderView::section {
  background: #1b2429; color: #b7beb8; border: 0;
  border-bottom: 1px solid #364247; padding: 9px; font-weight: 600;
}
QTreeWidget::item { padding: 7px 3px; }
QTreeWidget::item:selected { background: #35473e; }
QCheckBox { spacing: 7px; }
QTabWidget::pane { border: 0; border-top: 1px solid #293238; }
QTabBar::tab {
  color: #a4aaa8; padding: 11px 16px; margin-right: 4px;
  border-bottom: 2px solid transparent;
}
QTabBar::tab:selected { color: #dce8dc; border-bottom-color: #8caa91; }
QProgressBar { background: #20292e; border: 0; border-radius: 3px; height: 6px; }
QProgressBar::chunk { background: #8caa91; border-radius: 3px; }
"""


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024:
            return f"{value:,.1f} {unit}".replace(",", " ")
        value /= 1024
    return f"{value:,.1f} PiB".replace(",", " ")


class ScanWorker(QObject):
    progress = pyqtSignal(str)
    completed = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(
        self, roots, old_age_days, include_extensions,
        include_large_files, large_age_days, large_size_mb, include_virtualenvs, venv_age_days,
        surface_scan, cancel_event,
    ):
        super().__init__()
        self.roots = roots
        self.old_age_days = old_age_days
        self.include_extensions = include_extensions
        self.include_large_files = include_large_files
        self.large_age_days = large_age_days
        self.large_size_mb = large_size_mb
        self.include_virtualenvs = include_virtualenvs
        self.venv_age_days = venv_age_days
        self.surface_scan = surface_scan
        self.cancel_event = cancel_event

    def run(self):
        try:
            report = scan_roots(
                self.roots,
                old_age_days=self.old_age_days,
                cancel_event=self.cancel_event,
                progress=self.progress.emit,
                include_review_extensions=self.include_extensions,
                include_large_files=self.include_large_files,
                large_file_age_days=self.large_age_days,
                large_file_min_bytes=self.large_size_mb * 1024 * 1024,
                include_virtualenvs=self.include_virtualenvs,
                venv_age_days=self.venv_age_days,
                surface_scan=self.surface_scan,
            )
            self.completed.emit(report)
        except Exception as error:
            self.failed.emit(str(error))


class ProgramsWorker(QObject):
    completed = pyqtSignal(object)
    failed = pyqtSignal(str)

    def run(self):
        try:
            self.completed.emit(list_installed_programs())
        except Exception as error:
            self.failed.emit(str(error))


class CleanupWorker(QObject):
    completed = pyqtSignal(object)
    progress = pyqtSignal(int, int, int, int, int, str)

    def __init__(self, candidates, roots, cancel_event):
        super().__init__()
        self.candidates = candidates
        self.roots = roots
        self.cancel_event = cancel_event

    def run(self):
        def report_progress(processed, total, result, current_path):
            self.progress.emit(
                processed,
                total,
                result.moved_bytes,
                len(result.moved),
                len(result.failures),
                current_path,
            )

        self.completed.emit(move_to_trash(
            self.candidates,
            self.roots,
            self.cancel_event,
            report_progress,
        ))


class SortableProgramItem(QTreeWidgetItem):
    def __lt__(self, other):
        column = self.treeWidget().sortColumn()
        left = self.data(column, Qt.ItemDataRole.UserRole)
        right = other.data(column, Qt.ItemDataRole.UserRole)
        if left is not None and right is not None:
            return left < right
        return self.text(column).casefold() < other.text(column).casefold()


class CleanerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Уборка — безопасный клинер")
        self.resize(1140, 720)
        self.setMinimumSize(800, 560)
        self.setStyleSheet(APP_STYLE)

        self.report: ScanReport | None = None
        self.cleanup_result = CleanupResult()
        self.selected_paths: set[str] = set()
        self.scan_thread = None
        self.scan_worker = None
        self.cleanup_thread = None
        self.cleanup_cancel_event = None
        self.cleanup_started_at = 0.0
        self.cleanup_total = 0
        self.cancel_event = None
        self._building_table = False
        self.programs_thread = None
        self.programs_worker = None
        self.programs = []

        self._build_ui()
        self._set_roots(default_roots())

    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(24, 20, 24, 18)
        layout.setSpacing(10)

        title = QLabel("Уборка")
        title.setObjectName("Title")
        subtitle = QLabel("Освободите место. Сначала разберитесь, потом решайте.")
        subtitle.setObjectName("Subtitle")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        self.pages = QTabWidget()
        layout.addWidget(self.pages, 1)

        files_page = QWidget()
        files_layout = QVBoxLayout(files_page)
        files_layout.setContentsMargins(0, 14, 0, 0)
        files_layout.setSpacing(12)
        self.pages.addTab(files_page, "Файлы и окружения")

        hero = QFrame()
        hero.setObjectName("Hero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(18, 14, 18, 14)
        hero_copy = QVBoxLayout()
        hero_title = QLabel("Посмотрите, что занимает место")
        hero_title.setFont(QFont("Segoe UI", 13, QFont.Weight.DemiBold))
        hero_description = QLabel(
            "Ищем старые крупные файлы и Python/Conda-окружения в папке пользователя. "
            "Ничего не будет убрано без вашего решения."
        )
        hero_description.setObjectName("Muted")
        hero_description.setWordWrap(True)
        hero_copy.addWidget(hero_title)
        hero_copy.addWidget(hero_description)
        hero_layout.addLayout(hero_copy, 1)
        self.scan_btn = QPushButton("Проверить папки")
        self.scan_btn.setObjectName("Primary")
        self.scan_btn.setMinimumHeight(42)
        self.scan_btn.clicked.connect(self._start_scan)
        hero_layout.addWidget(self.scan_btn)
        self.stop_btn = QPushButton("Остановить")
        self.stop_btn.setEnabled(False)
        self.stop_btn.setVisible(False)
        self.stop_btn.clicked.connect(self._stop_scan)
        hero_layout.addWidget(self.stop_btn)
        files_layout.addWidget(hero)

        location_header = QHBoxLayout()
        location_title = QLabel("Папки для проверки")
        location_title.setObjectName("SectionTitle")
        location_header.addWidget(location_title)
        location_header.addStretch(1)
        system_root = system_drive_root()
        system_drive = os.path.splitdrive(system_root or "")[0] or "системный"
        self.system_drive_btn = QPushButton(f"Весь диск {system_drive} кроме Windows")
        self.system_drive_btn.setToolTip(
            "Выбрать системный диск целиком. Полный обход может занять много времени; Windows будет пропущена."
        )
        self.system_drive_btn.clicked.connect(self._use_system_drive)
        location_header.addWidget(self.system_drive_btn)
        self.add_folder_btn = QPushButton("Добавить папку")
        self.add_folder_btn.clicked.connect(self._add_folder)
        location_header.addWidget(self.add_folder_btn)
        self.remove_folder_btn = QPushButton("Убрать")
        self.remove_folder_btn.clicked.connect(self._remove_folder)
        location_header.addWidget(self.remove_folder_btn)
        files_layout.addLayout(location_header)

        location_row = QHBoxLayout()
        self.roots_list = QListWidget()
        self.roots_list.setMaximumHeight(64)
        location_row.addWidget(self.roots_list, 1)
        files_layout.addLayout(location_row)

        self.surface_scan_check = QCheckBox(
            "Быстрый просмотр: 3 уровня, максимум 25 000 записей"
        )
        self.surface_scan_check.setChecked(True)
        self.surface_scan_check.setToolTip(
            "Сканирует только верхние уровни (для Temp — ещё один уровень). "
            "Размеры папок показываются как нижняя оценка, а виртуальные окружения "
            "не предлагаются к удалению без полного сканирования."
        )
        files_layout.addWidget(self.surface_scan_check)

        self.advanced_toggle = QToolButton()
        self.advanced_toggle.setText("Настроить поиск")
        self.advanced_toggle.setCheckable(True)
        self.advanced_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.advanced_toggle.setArrowType(Qt.ArrowType.RightArrow)
        self.advanced_toggle.toggled.connect(self._toggle_advanced)
        files_layout.addWidget(self.advanced_toggle, 0, Qt.AlignmentFlag.AlignLeft)

        self.advanced_panel = QFrame()
        self.advanced_panel.setObjectName("Card")
        advanced_layout = QVBoxLayout(self.advanced_panel)
        advanced_layout.setContentsMargins(14, 12, 14, 12)
        extension_row = QHBoxLayout()
        self.extensions_check = QCheckBox("Старые временные файлы (.log, .tmp, .bak и похожие)")
        self.extensions_check.setChecked(True)
        extension_row.addWidget(self.extensions_check, 1)
        extension_row.addWidget(QLabel("Возраст, дней"))
        self.age_spin = QSpinBox()
        self.age_spin.setRange(1, 3650)
        self.age_spin.setValue(30)
        self.age_spin.setFixedWidth(76)
        extension_row.addWidget(self.age_spin)
        advanced_layout.addLayout(extension_row)

        self.large_check = QCheckBox("Крупные файлы")
        self.large_check.setChecked(True)
        self.large_age_spin = QSpinBox()
        self.large_age_spin.setRange(1, 3650)
        self.large_age_spin.setValue(90)
        self.large_size_spin = QSpinBox()
        self.large_size_spin.setRange(50, 100000)
        self.large_size_spin.setValue(512)
        large_row = QHBoxLayout()
        large_row.addWidget(self.large_check, 1)
        large_row.addWidget(QLabel("Не менялись, дней"))
        large_row.addWidget(self.large_age_spin)
        large_row.addWidget(QLabel("Размер от, МБ"))
        large_row.addWidget(self.large_size_spin)
        advanced_layout.addLayout(large_row)

        self.venv_check = QCheckBox("Python virtualenv и .venv")
        self.venv_check.setChecked(True)
        self.venv_age_spin = QSpinBox()
        self.venv_age_spin.setRange(1, 3650)
        self.venv_age_spin.setValue(60)
        venv_row = QHBoxLayout()
        venv_row.addWidget(self.venv_check, 1)
        venv_row.addWidget(QLabel("Без изменений, дней"))
        venv_row.addWidget(self.venv_age_spin)
        advanced_layout.addLayout(venv_row)
        age_hint = QLabel(
            "Возраст считается по времени изменения файлов, а не по факту открытия. "
            "Temp: 7+ дней. Крупные файлы: 512 МБ и 90+ дней; окружения: 128 МБ и 60+ дней. "
            "Отмеченное Python-окружение перемещается в корзину целиком."
        )
        age_hint.setObjectName("Muted")
        age_hint.setWordWrap(True)
        advanced_layout.addWidget(age_hint)
        self.advanced_panel.setVisible(False)
        files_layout.addWidget(self.advanced_panel)

        status_row = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setMaximumWidth(160)
        self.progress_bar.hide()
        status_row.addWidget(self.progress_bar)
        self.status_label = QLabel("Готово · выберите «Проверить папки»")
        self.status_label.setObjectName("Muted")
        status_row.addWidget(self.status_label, 1)
        self.skipped_btn = QPushButton("Ошибки и пропуски")
        self.skipped_btn.setVisible(False)
        self.skipped_btn.clicked.connect(self._show_skipped)
        status_row.addWidget(self.skipped_btn)
        self.export_btn = QPushButton("Экспорт отчёта")
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export_report)
        status_row.addWidget(self.export_btn)
        files_layout.addLayout(status_row)

        metrics = QFrame()
        metrics.setObjectName("Card")
        metric_layout = QHBoxLayout(metrics)
        metric_layout.setContentsMargins(16, 10, 16, 10)
        self.count_metric = self._metric("Найдено", "—")
        self.size_metric = self._metric("Общий размер", "—")
        self.selected_metric = self._metric("Выбрано", "—")
        metric_layout.addLayout(self.count_metric[0], 1)
        metric_layout.addLayout(self.size_metric[0], 1)
        metric_layout.addLayout(self.selected_metric[0], 1)
        files_layout.addWidget(metrics)

        list_header = QHBoxLayout()
        list_title = QLabel("Результаты")
        list_title.setObjectName("SectionTitle")
        list_header.addWidget(list_title)
        list_header.addStretch(1)
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Поиск по имени или пути")
        self.search_input.setMaximumWidth(300)
        self.search_input.textChanged.connect(self._filter_rows)
        list_header.addWidget(self.search_input)
        files_layout.addLayout(list_header)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(5)
        self.tree.setHeaderLabels(["Имя", "Тип", "Путь", "Изменён", "Размер"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setRootIsDecorated(False)
        self.tree.setUniformRowHeights(True)
        self.tree.setColumnWidth(0, 220)
        self.tree.setColumnWidth(1, 155)
        self.tree.setColumnWidth(2, 450)
        self.tree.setColumnWidth(3, 150)
        self.tree.itemChanged.connect(self._selection_changed)
        self.tree.hide()
        files_layout.addWidget(self.tree, 1)

        self.empty_state_label = QLabel("Проверим временные файлы, старые крупные данные и виртуальные окружения.")
        self.empty_state_label.setObjectName("Muted")
        self.empty_state_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_state_label.setMinimumHeight(110)
        self.empty_state_label.setWordWrap(True)
        files_layout.addWidget(self.empty_state_label, 1)

        actions = QHBoxLayout()
        self.select_visible_btn = QPushButton("Выбрать видимые")
        self.select_visible_btn.clicked.connect(lambda: self._select_visible(True))
        self.clear_selection_btn = QPushButton("Снять выбор")
        self.clear_selection_btn.clicked.connect(lambda: self._select_visible(False))
        actions.addWidget(self.select_visible_btn)
        actions.addWidget(self.clear_selection_btn)
        actions.addStretch(1)
        self.preview_btn = QPushButton("Проверить выбранное")
        self.preview_btn.clicked.connect(self._preview_selection)
        actions.addWidget(self.preview_btn)
        self.clean_btn = QPushButton("В корзину")
        self.clean_btn.setObjectName("Danger")
        self.clean_btn.clicked.connect(self._confirm_cleanup)
        self.clean_btn.setEnabled(False)
        actions.addWidget(self.clean_btn)
        files_layout.addLayout(actions)

        programs_page = QWidget()
        programs_layout = QVBoxLayout(programs_page)
        programs_layout.setContentsMargins(0, 14, 0, 0)
        programs_layout.setSpacing(12)
        self.pages.addTab(programs_page, "Установленные программы")

        programs_heading = QHBoxLayout()
        programs_copy = QVBoxLayout()
        programs_title = QLabel("Программы на компьютере")
        programs_title.setObjectName("SectionTitle")
        programs_description = QLabel(
            "Список Windows-приложений с издателем и размером, если он указан системой. "
            "Дата последнего запуска обычно не предоставляется Windows. Удаление запускается только "
            "через настройки Windows."
        )
        programs_description.setObjectName("Muted")
        programs_description.setWordWrap(True)
        programs_copy.addWidget(programs_title)
        programs_copy.addWidget(programs_description)
        programs_heading.addLayout(programs_copy, 1)
        self.refresh_programs_btn = QPushButton("Обновить список")
        self.refresh_programs_btn.clicked.connect(self._load_programs)
        programs_heading.addWidget(self.refresh_programs_btn)
        programs_layout.addLayout(programs_heading)

        program_search_row = QHBoxLayout()
        self.program_search = QLineEdit()
        self.program_search.setPlaceholderText("Найти программу")
        self.program_search.textChanged.connect(self._filter_programs)
        program_search_row.addWidget(self.program_search, 1)
        programs_layout.addLayout(program_search_row)

        self.programs_tree = QTreeWidget()
        self.programs_tree.setColumnCount(5)
        self.programs_tree.setHeaderLabels(["Программа", "Издатель", "Версия", "Установлена", "Размер"])
        self.programs_tree.setAlternatingRowColors(True)
        self.programs_tree.setRootIsDecorated(False)
        self.programs_tree.setUniformRowHeights(True)
        self.programs_tree.setSortingEnabled(True)
        self.programs_tree.setColumnWidth(0, 360)
        self.programs_tree.setColumnWidth(1, 230)
        self.programs_tree.setColumnWidth(2, 150)
        self.programs_tree.setColumnWidth(3, 135)
        programs_layout.addWidget(self.programs_tree, 1)

        program_actions = QHBoxLayout()
        self.programs_status = QLabel("Список ещё не загружен.")
        self.programs_status.setObjectName("Muted")
        program_actions.addWidget(self.programs_status, 1)
        self.open_windows_apps_btn = QPushButton("Открыть удаление программ в Windows")
        self.open_windows_apps_btn.setObjectName("Primary")
        self.open_windows_apps_btn.clicked.connect(self._open_windows_apps)
        program_actions.addWidget(self.open_windows_apps_btn)
        programs_layout.addLayout(program_actions)
        self.pages.currentChanged.connect(self._page_changed)

    @staticmethod
    def _metric(label, value):
        layout = QVBoxLayout()
        layout.setSpacing(2)
        value_label = QLabel(value)
        value_label.setObjectName("MetricValue")
        description = QLabel(label)
        description.setObjectName("MetricLabel")
        layout.addWidget(value_label)
        layout.addWidget(description)
        return layout, value_label

    def _toggle_advanced(self, expanded):
        self.advanced_toggle.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )
        self.advanced_panel.setVisible(expanded)

    def _set_roots(self, roots):
        self.roots_list.clear()
        for path in roots:
            if os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(tempfile.gettempdir())):
                label = "Временные файлы"
            elif os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(os.path.expanduser("~"))):
                label = "Папка пользователя"
            elif os.path.splitdrive(path)[0] and not os.path.splitdrive(path)[1].strip("\\/"):
                label = f"Весь диск {os.path.splitdrive(path)[0]} · Windows пропускается"
            else:
                label = os.path.basename(path.rstrip("\\/")) or path
            item = QListWidgetItem(f"{label}  ·  {path}")
            item.setData(Qt.ItemDataRole.UserRole, path)
            item.setToolTip(path)
            self.roots_list.addItem(item)

    def _root_paths(self):
        return [
            self.roots_list.item(i).data(Qt.ItemDataRole.UserRole)
            for i in range(self.roots_list.count())
        ]

    def _add_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Выберите папку для сканирования")
        if not path:
            return
        existing = self._root_paths()
        normalized = os.path.normcase(os.path.realpath(path))
        for item_path in existing:
            existing_normalized = os.path.normcase(os.path.realpath(item_path))
            try:
                common = os.path.commonpath((normalized, existing_normalized))
            except ValueError:
                continue
            if common == existing_normalized:
                QMessageBox.information(
                    self,
                    "Папка уже включена",
                    "Эта папка уже входит в выбранную область проверки.",
                )
                return
        contained_rows = []
        for row, item_path in reversed(list(enumerate(existing))):
            existing_normalized = os.path.normcase(os.path.realpath(item_path))
            try:
                common = os.path.commonpath((normalized, existing_normalized))
            except ValueError:
                continue
            if common == normalized:
                contained_rows.append(row)
        for row in contained_rows:
            self.roots_list.takeItem(row)
        item = QListWidgetItem(path)
        item.setData(Qt.ItemDataRole.UserRole, path)
        item.setToolTip(path)
        self.roots_list.addItem(item)

    def _use_system_drive(self):
        root = system_drive_root()
        if not root:
            QMessageBox.information(
                self, "Системный диск недоступен",
                "Не удалось определить корень системного диска Windows.",
            )
            return
        answer = QMessageBox.warning(
            self,
            "Полное сканирование системного диска",
            f"Будет проверен весь диск {root}, включая Program Files, ProgramData и AppData. "
            "Каталог Windows будет пропущен. Быстрый лимит отключится, поэтому проверка может "
            "занять много времени. Текущий список папок будет заменён корнем диска. "
            "Ничего не удаляется автоматически. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._set_roots([root])
        self.surface_scan_check.setChecked(False)
        self.status_label.setText(
            f"Выбран полный обход {root}; каталог Windows будет пропущен."
        )

    def _remove_folder(self):
        row = self.roots_list.currentRow()
        if row >= 0:
            self.roots_list.takeItem(row)

    def _set_scanning(self, scanning):
        self.scan_btn.setEnabled(not scanning)
        self.stop_btn.setEnabled(scanning)
        self.stop_btn.setVisible(scanning)
        if not scanning:
            self.progress_bar.setRange(0, 0)
            self.progress_bar.setValue(0)
        self.add_folder_btn.setEnabled(not scanning)
        self.system_drive_btn.setEnabled(not scanning)
        self.remove_folder_btn.setEnabled(not scanning)
        self.age_spin.setEnabled(not scanning)
        self.extensions_check.setEnabled(not scanning)
        self.large_check.setEnabled(not scanning)
        self.large_age_spin.setEnabled(not scanning)
        self.large_size_spin.setEnabled(not scanning)
        self.venv_check.setEnabled(not scanning)
        self.venv_age_spin.setEnabled(not scanning)
        self.surface_scan_check.setEnabled(not scanning)
        self.advanced_toggle.setEnabled(not scanning)
        self.search_input.setEnabled(not scanning)
        self.progress_bar.setVisible(scanning)

    def _start_scan(self):
        if self.scan_thread and self.scan_thread.isRunning():
            return
        roots = self._root_paths()
        if not roots:
            QMessageBox.information(self, "Папки не выбраны", "Добавьте хотя бы одну папку для сканирования.")
            return

        self.selected_paths.clear()
        self.tree.clear()
        self.report = None
        self.cleanup_result = CleanupResult()
        self.search_input.clear()
        self.export_btn.setEnabled(False)
        self.skipped_btn.setVisible(False)
        self.status_label.setText("Подготовка сканирования")
        self.empty_state_label.setText("Проверяю выбранные папки…")
        self.empty_state_label.show()
        self.tree.hide()
        self.count_metric[1].setText("…")
        self.size_metric[1].setText("…")
        self.selected_metric[1].setText("—")
        self._set_scanning(True)
        self.cancel_event = threading.Event()
        self.scan_thread = QThread(self)
        self.scan_worker = ScanWorker(
            roots,
            self.age_spin.value(),
            self.extensions_check.isChecked(),
            self.large_check.isChecked(),
            self.large_age_spin.value(),
            self.large_size_spin.value(),
            self.venv_check.isChecked(),
            self.venv_age_spin.value(),
            self.surface_scan_check.isChecked(),
            self.cancel_event,
        )
        self.scan_worker.moveToThread(self.scan_thread)
        self.scan_thread.started.connect(self.scan_worker.run)
        self.scan_worker.progress.connect(self.status_label.setText)
        self.scan_worker.completed.connect(self._scan_completed)
        self.scan_worker.failed.connect(self._scan_failed)
        self.scan_worker.completed.connect(self.scan_thread.quit)
        self.scan_worker.failed.connect(self.scan_thread.quit)
        self.scan_worker.completed.connect(self.scan_worker.deleteLater)
        self.scan_worker.failed.connect(self.scan_worker.deleteLater)
        self.scan_thread.finished.connect(self.scan_thread.deleteLater)
        self.scan_thread.finished.connect(self._scan_thread_finished)
        self.scan_thread.start()

    def _stop_scan(self):
        if self.cleanup_cancel_event:
            self.cleanup_cancel_event.set()
            self.stop_btn.setEnabled(False)
            self.status_label.setText("Останавливаю перенос после текущего элемента…")
            return
        if self.cancel_event:
            self.cancel_event.set()
            self.status_label.setText("Останавливаю сканирование…")

    def _scan_completed(self, report):
        self.report = report
        self.export_btn.setEnabled(True)
        self._populate_table()
        self.skipped_btn.setVisible(bool(report.skipped))
        self._update_summary()
        self._update_metrics()
        if report.cancelled:
            self.status_label.setText("Сканирование остановлено · " + self.status_label.text())

    def _scan_failed(self, message):
        self.status_label.setText("Сканирование завершилось с ошибкой.")
        self.empty_state_label.setText("Не удалось проверить папки. Попробуйте выбрать другую папку.")
        self.count_metric[1].setText("—")
        self.size_metric[1].setText("—")
        self.selected_metric[1].setText("—")
        QMessageBox.critical(self, "Не удалось выполнить сканирование", message)

    def _scan_thread_finished(self):
        self.scan_thread = None
        self.scan_worker = None
        self.cancel_event = None
        self._set_scanning(False)

    def _show_skipped(self):
        if not self.report or not self.report.skipped:
            return
        message = QMessageBox(self)
        message.setWindowTitle("Пропущенные элементы")
        message.setIcon(QMessageBox.Icon.Information)
        message.setText(f"Пропущено или не удалось проверить: {len(self.report.skipped)}.")
        message.setInformativeText("Недоступные и защищённые пути не включены в предложения.")
        message.setDetailedText("\n".join(self.report.skipped))
        message.exec()

    def _populate_table(self):
        self._building_table = True
        self.tree.clear()
        if not self.report:
            self._building_table = False
            self._filter_rows()
            return
        moved = set(self.cleanup_result.moved)
        for candidate in self.report.candidates:
            if candidate.path in moved:
                continue
            modified = datetime.fromtimestamp(candidate.modified_at).strftime("%d.%m.%Y")
            if candidate.kind == "virtualenv":
                name = os.path.basename(candidate.path.rstrip("\\/")) or candidate.path
                kind = "Python/Conda-окружение"
                reason = f"{candidate.count:,} файлов · {candidate.reason}".replace(",", " ")
            elif candidate.kind == "large_old_file":
                name = os.path.basename(candidate.path)
                kind = "Крупный файл"
                reason = candidate.reason
            elif candidate.kind == "temporary":
                name = os.path.basename(candidate.path)
                kind = "Временный файл"
                reason = candidate.reason
            else:
                name = os.path.basename(candidate.path)
                kind = "Старый файл"
                reason = candidate.reason
            item = QTreeWidgetItem([
                name,
                kind,
                candidate.path,
                modified,
                human_size(candidate.size),
            ])
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsSelectable)
            item.setCheckState(0, Qt.CheckState.Unchecked)
            item.setData(0, Qt.ItemDataRole.UserRole, candidate.path)
            item.setData(0, Qt.ItemDataRole.UserRole + 1, candidate)
            item.setToolTip(0, reason)
            item.setToolTip(1, reason)
            item.setToolTip(2, candidate.path)
            self.tree.addTopLevelItem(item)
        for insight in self.report.folder_insights:
            name = os.path.basename(insight.path.rstrip("\\/")) or insight.path
            size = (
                (
                    human_size(insight.observed_bytes)
                    if insight.complete else f"≥ {human_size(insight.observed_bytes)}"
                )
                if insight.observed_bytes else "Не измерено"
            )
            if insight.category == "environment":
                kind = (
                    "Python / Conda · проверено"
                    if insight.complete else "Python / Conda · осмотреть"
                )
            else:
                kind = "Папка · осмотреть"
            item = QTreeWidgetItem([
                name,
                kind,
                insight.path,
                "—",
                size,
            ])
            item.setData(0, Qt.ItemDataRole.UserRole + 1, insight)
            item.setToolTip(0, insight.reason)
            item.setToolTip(1, insight.reason)
            item.setToolTip(2, insight.path)
            self.tree.addTopLevelItem(item)
        self._building_table = False
        self._filter_rows()

    def _filter_rows(self):
        query = self.search_input.text().strip().casefold()
        visible_count = 0
        for index in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(index)
            item.setHidden(bool(query) and not any(query in item.text(column).casefold() for column in range(5)))
            if not item.isHidden():
                visible_count += 1
        self.tree.setVisible(visible_count > 0)
        self.empty_state_label.setVisible(visible_count == 0)
        if visible_count:
            return
        if not self.report:
            if self.scan_thread and self.scan_thread.isRunning():
                self.empty_state_label.setText("Проверяю выбранные папки…")
            else:
                self.empty_state_label.setText("Нажмите «Начать проверку», чтобы найти старые временные файлы.")
        elif self.tree.topLevelItemCount():
            self.empty_state_label.setText("По этому запросу ничего не найдено. Измените или очистите поиск.")
        elif self.cleanup_result.moved:
            self.empty_state_label.setText(
                "Готово. Перемещённые файлы находятся в корзине и их можно восстановить."
            )
        else:
            self.empty_state_label.setText(
                "Ничего подходящего не найдено. Это нормально — в выбранных папках может не быть старого мусора."
            )

    def _page_changed(self, index):
        if self.pages.widget(index) is self.pages.widget(1):
            self._load_programs()

    def _load_programs(self):
        if sys.platform != "win32":
            self.programs_status.setText("Каталог установленных программ доступен только в Windows.")
            self.refresh_programs_btn.setEnabled(False)
            self.open_windows_apps_btn.setEnabled(False)
            return
        if self.programs_thread and self.programs_thread.isRunning():
            return
        self.refresh_programs_btn.setEnabled(False)
        self.programs_status.setText("Читаю список установленных программ Windows…")
        self.programs_thread = QThread(self)
        self.programs_worker = ProgramsWorker()
        self.programs_worker.moveToThread(self.programs_thread)
        self.programs_thread.started.connect(self.programs_worker.run)
        self.programs_worker.completed.connect(self._programs_loaded)
        self.programs_worker.failed.connect(self._programs_failed)
        self.programs_worker.completed.connect(self.programs_thread.quit)
        self.programs_worker.failed.connect(self.programs_thread.quit)
        self.programs_worker.completed.connect(self.programs_worker.deleteLater)
        self.programs_worker.failed.connect(self.programs_worker.deleteLater)
        self.programs_thread.finished.connect(self.programs_thread.deleteLater)
        self.programs_thread.finished.connect(self._programs_thread_finished)
        self.programs_thread.start()

    def _programs_loaded(self, programs):
        self.programs = programs
        self.programs_tree.clear()
        for program in programs:
            install_date = program.install_date
            if len(install_date) == 8 and install_date.isdigit():
                install_date = f"{install_date[6:8]}.{install_date[4:6]}.{install_date[:4]}"
            item = SortableProgramItem([
                program.name,
                program.publisher or "—",
                program.version or "—",
                install_date or "—",
                human_size(program.size) if program.size > 0 else "Не указано",
            ])
            item.setData(0, Qt.ItemDataRole.UserRole, program.name.casefold())
            item.setData(1, Qt.ItemDataRole.UserRole, (program.publisher or "").casefold())
            item.setData(
                2, Qt.ItemDataRole.UserRole, (program.version or "").casefold()
            )
            item.setData(
                3,
                Qt.ItemDataRole.UserRole,
                int(program.install_date) if len(program.install_date) == 8
                and program.install_date.isdigit() else None,
            )
            item.setData(4, Qt.ItemDataRole.UserRole, program.size or None)
            item.setToolTip(0, program.install_location or program.name)
            self.programs_tree.addTopLevelItem(item)
        self.programs_tree.sortItems(0, Qt.SortOrder.AscendingOrder)
        self._filter_programs()
        self.programs_status.setText(
            f"Найдено программ: {len(programs)} · размер доступен не для всех записей Windows"
        )

    def _programs_failed(self, message):
        self.programs_status.setText("Не удалось прочитать список программ.")
        QMessageBox.warning(self, "Список программ недоступен", message)

    def _programs_thread_finished(self):
        self.programs_thread = None
        self.programs_worker = None
        self.refresh_programs_btn.setEnabled(True)

    def _filter_programs(self):
        query = self.program_search.text().strip().casefold()
        for index in range(self.programs_tree.topLevelItemCount()):
            item = self.programs_tree.topLevelItem(index)
            item.setHidden(bool(query) and not any(
                query in item.text(column).casefold() for column in range(self.programs_tree.columnCount())
            ))

    def _open_windows_apps(self):
        if sys.platform != "win32":
            QMessageBox.information(
                self, "Недоступно", "Страница удаления приложений Windows доступна только в Windows."
            )
            return
        if not QDesktopServices.openUrl(QUrl("ms-settings:appsfeatures")):
            QMessageBox.warning(
                self, "Не удалось открыть настройки",
                "Откройте Параметры Windows → Приложения → Установленные приложения.",
            )

    def _selection_changed(self, item, column):
        if self._building_table or column != 0:
            return
        path = item.data(0, Qt.ItemDataRole.UserRole)
        if not path:
            return
        if item.checkState(0) == Qt.CheckState.Checked:
            self.selected_paths.add(path)
        else:
            self.selected_paths.discard(path)
        self._update_summary()

    def _select_visible(self, selected):
        if not selected:
            self.selected_paths.clear()
        state = Qt.CheckState.Checked if selected else Qt.CheckState.Unchecked
        for index in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(index)
            if (
                isinstance(item.data(0, Qt.ItemDataRole.UserRole + 1), Candidate)
                and ((selected and not item.isHidden()) or not selected)
            ):
                item.setCheckState(0, state)
        if not selected:
            self._update_summary()

    def _selected_candidates(self):
        if not self.report:
            return []
        moved = set(self.cleanup_result.moved)
        return [
            candidate for candidate in self.report.candidates
            if candidate.path in self.selected_paths and candidate.path not in moved
        ]

    def _update_summary(self):
        if not self.report:
            self.clean_btn.setEnabled(False)
            return
        selected = self._selected_candidates()
        selected_size = sum(item.size for item in selected)
        self.selected_metric[1].setText(
            f"{len(selected)} · {human_size(selected_size)}" if selected else "Ничего"
        )
        self.clean_btn.setEnabled(bool(selected) and not (self.cleanup_thread and self.cleanup_thread.isRunning()))

    def _update_metrics(self):
        if not self.report:
            return
        moved = set(self.cleanup_result.moved)
        remaining = [item for item in self.report.candidates if item.path not in moved]
        remaining_size = sum(item.size for item in remaining)
        self.count_metric[1].setText(f"{len(remaining):,}".replace(",", " "))
        self.size_metric[1].setText(human_size(remaining_size))
        status = (
            f"Проверено файлов: {self.report.scanned_files:,} · Кандидатов: "
            f"{len(remaining):,} · Папок осмотреть: {len(self.report.folder_insights):,} · "
            f"Окружений найдено: {self.report.detected_environment_count:,} · "
            f"Пропущено: {len(self.report.skipped):,}"
        ).replace(",", " ")
        if self.report.surface_scan:
            status += f" · быстрый режим: {self.report.scanned_entries:,} записей".replace(",", " ")
        if self.report.scan_truncated:
            status += " · лимит достигнут, часть не просмотрена"
        self.status_label.setText(status)
        self._update_summary()

    def _preview_selection(self):
        selected = self._selected_candidates()
        if not selected:
            QMessageBox.information(self, "Предпросмотр", "Сначала отметьте файлы в списке.")
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Предпросмотр — файлы для корзины")
        dialog.resize(850, 560)
        dialog.setStyleSheet(APP_STYLE)
        layout = QVBoxLayout(dialog)
        total_size = sum(item.size for item in selected)
        intro = QLabel(
            f"Будут обработаны только эти {len(selected)} элемента ({human_size(total_size)}). "
            "Обычные файлы и Python/Conda-окружения отправляются в корзину после повторной проверки."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        listing = QListWidget()
        for candidate in selected:
            kind = (
                "Целая папка Python/Conda-окружения"
                if candidate.kind == "virtualenv" else "Файл"
            )
            listing.addItem(QListWidgetItem(
                f"{human_size(candidate.size)}  ·  {kind} · {candidate.reason}\n{candidate.path}"
            ))
        layout.addWidget(listing, 1)
        buttons = QHBoxLayout()
        cancel = QPushButton("Вернуться")
        cancel.clicked.connect(dialog.reject)
        move = QPushButton("Подтвердить перенос в корзину")
        move.setObjectName("Danger")
        move.clicked.connect(lambda: (dialog.accept(), self._confirm_cleanup()))
        buttons.addStretch(1)
        buttons.addWidget(cancel)
        buttons.addWidget(move)
        layout.addLayout(buttons)
        dialog.exec()

    def _confirm_cleanup(self):
        selected = self._selected_candidates()
        if not selected:
            QMessageBox.information(self, "Ничего не выбрано", "Отметьте файлы, которые хотите отправить в корзину.")
            return
        virtualenvs = [item for item in selected if item.kind == "virtualenv"]
        details = ""
        if virtualenvs:
            details = (
                f"\n\nВ выборке есть {len(virtualenvs)} Python/Conda-окружений. "
                "Каждая отмеченная папка окружения будет перемещена в корзину целиком; "
                "среда и установленные в ней пакеты перестанут работать."
            )
        answer = QMessageBox.question(
            self,
            "Подтвердите перенос",
            f"Переместить {len(selected)} выбранных элементов "
            f"({human_size(sum(item.size for item in selected))}) в системную корзину?"
            f"{details}\n\nИх можно будет восстановить из корзины.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.cleanup_cancel_event = threading.Event()
        self.cleanup_started_at = time.monotonic()
        self.cleanup_total = len(selected)
        self.clean_btn.setEnabled(False)
        self._set_scanning(True)
        self.stop_btn.setText("Остановить перенос")
        self.preview_btn.setEnabled(False)
        self.add_folder_btn.setEnabled(False)
        self.remove_folder_btn.setEnabled(False)
        self.select_visible_btn.setEnabled(False)
        self.clear_selection_btn.setEnabled(False)
        self.export_btn.setEnabled(False)
        self.tree.setEnabled(False)
        self.progress_bar.setRange(0, len(selected))
        self.progress_bar.setValue(0)
        self.status_label.setText(f"Перенос в корзину: 0/{len(selected):,}".replace(",", " "))
        self.cleanup_thread = QThread(self)
        self.cleanup_worker = CleanupWorker(
            selected,
            self.report.roots if self.report else [],
            self.cleanup_cancel_event,
        )
        self.cleanup_worker.moveToThread(self.cleanup_thread)
        self.cleanup_thread.started.connect(self.cleanup_worker.run)
        self.cleanup_worker.progress.connect(self._cleanup_progress)
        self.cleanup_worker.completed.connect(self._cleanup_completed)
        self.cleanup_worker.completed.connect(self.cleanup_thread.quit)
        self.cleanup_worker.completed.connect(self.cleanup_worker.deleteLater)
        self.cleanup_thread.finished.connect(self.cleanup_thread.deleteLater)
        self.cleanup_thread.finished.connect(self._cleanup_thread_finished)
        self.cleanup_thread.start()

    def _cleanup_thread_finished(self):
        self.cleanup_thread = None
        self._set_scanning(False)
        self.stop_btn.setText("Остановить")
        self.preview_btn.setEnabled(True)
        self.add_folder_btn.setEnabled(True)
        self.remove_folder_btn.setEnabled(True)
        self.select_visible_btn.setEnabled(True)
        self.clear_selection_btn.setEnabled(True)
        self.export_btn.setEnabled(True)
        self.tree.setEnabled(True)
        self.cleanup_cancel_event = None
        self.cleanup_started_at = 0.0
        self.cleanup_total = 0
        self._update_summary()

    def _cleanup_progress(
        self, processed, total, moved_bytes, moved_count, failure_count, current_path
    ):
        self.progress_bar.setValue(processed)
        elapsed = max(time.monotonic() - self.cleanup_started_at, 0.001)
        rate = processed / elapsed
        remaining = max(0, total - processed)
        if rate > 0:
            seconds = int(remaining / rate)
            hours, seconds = divmod(seconds, 3600)
            minutes, seconds = divmod(seconds, 60)
            eta = (
                f"{hours} ч {minutes} мин"
                if hours else f"{minutes} мин {seconds} с"
                if minutes else f"{seconds} с"
            )
            eta_text = f" · около {eta} осталось"
        else:
            eta_text = " · рассчитываю время"
        item_name = os.path.basename(current_path.rstrip("\\/")) if current_path else ""
        status = (
            f"В корзину: {processed:,}/{total:,} · перемещено: {moved_count:,} "
            f"({human_size(moved_bytes)}) · ошибок: {failure_count:,} · "
            f"{rate:,.0f} элементов/с{eta_text}"
        ).replace(",", " ")
        if item_name:
            status += f" · сейчас: {item_name}"
        self.status_label.setText(status)
        self.status_label.setToolTip(current_path)
        self.stop_btn.setToolTip(
            f"Текущий элемент: {item_name}" if item_name else ""
        )

    def _cleanup_completed(self, result):
        self.cleanup_result.moved.extend(result.moved)
        self.cleanup_result.moved_candidates.extend(result.moved_candidates)
        self.cleanup_result.failures.extend(result.failures)
        self.cleanup_result.moved_bytes += result.moved_bytes
        self.cleanup_result.processed_count += result.processed_count
        self.cleanup_result.cancelled = self.cleanup_result.cancelled or result.cancelled
        self.selected_paths.difference_update(result.moved)
        moved_paths = set(result.moved)
        self.tree.setUpdatesEnabled(False)
        for index in range(self.tree.topLevelItemCount() - 1, -1, -1):
            item = self.tree.topLevelItem(index)
            if item.data(0, Qt.ItemDataRole.UserRole) in moved_paths:
                self.tree.takeTopLevelItem(index)
        self.tree.setUpdatesEnabled(True)
        self._filter_rows()
        self._update_metrics()
        state = "остановлен" if result.cancelled else "завершён"
        status = (
            f"Перенос {state}: {result.processed_count:,}/{self.cleanup_total:,} · "
            f"в корзине: {len(result.moved):,} ({human_size(result.moved_bytes)}) · "
            f"ошибок: {len(result.failures):,}."
        ).replace(",", " ")
        self.status_label.setText(status)
        if result.failures:
            QMessageBox.warning(
                self,
                "Некоторые файлы не перемещены",
                "\n".join(result.failures[:12]) + ("\n…" if len(result.failures) > 12 else ""),
            )

    def _export_report(self):
        if not self.report:
            QMessageBox.information(self, "Нет отчёта", "Сначала выполните сканирование.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить сводку", "cleaner-report.json", "JSON (*.json)"
        )
        if not path:
            return
        data = self.report.as_dict()
        data["cleanup"] = {
            "moved_count": len(self.cleanup_result.moved),
            "moved_bytes": self.cleanup_result.moved_bytes,
            "processed_count": self.cleanup_result.processed_count,
            "cancelled": self.cleanup_result.cancelled,
            "moved_to_trash": [
                {
                    "path": item.path,
                    "size": item.size,
                    "modified_at": item.modified_at,
                    "reason": item.reason,
                }
                for item in self.cleanup_result.moved_candidates
            ],
            "failures": self.cleanup_result.failures,
        }
        try:
            with open(path, "w", encoding="utf-8") as report_file:
                json.dump(data, report_file, ensure_ascii=False, indent=2)
        except OSError as error:
            QMessageBox.critical(self, "Не удалось сохранить сводку", str(error))
            return
        self.status_label.setText(f"Сводка сохранена: {path}")

    def closeEvent(self, event):
        threads = [
            thread for thread in (self.scan_thread, self.cleanup_thread, self.programs_thread)
            if thread and thread.isRunning()
        ]
        if threads:
            answer = QMessageBox.question(
                self,
                "Операция выполняется",
                "Остановить сканирование и дождаться завершения текущей операции перед выходом?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            if self.cancel_event and self.scan_thread in threads:
                self.cancel_event.set()
            for thread in threads:
                thread.wait()
        event.accept()


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = CleanerApp()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
