import os
import signal
import sys
import typing
from collections.abc import Callable
from pathlib import Path

from PySide6 import QtCore, QtGui, QtWidgets
from PySide6.QtCore import QTimer

import strindex
import strindex.core
from strindex.strindex import Strindex, StrindexSettings
from strindex.utils import Print, Progress


class CallbackWorker(QtCore.QThread):
	sig_print = QtCore.Signal(str)
	sig_progress = QtCore.Signal(Progress)
	sig_except = QtCore.Signal(Exception)
	sig_else = QtCore.Signal(object)

	def __init__(self, callback: Callable):
		super().__init__()
		self.callback = callback

	def run(self):
		Print.global_callback = self.sig_print.emit
		Progress.global_callback = self.sig_progress.emit

		try:
			result = self.callback()
		except Exception as e: # noqa: BLE001
			self.sig_except.emit(e)
		else:
			self.sig_else.emit(result)


class BaseStrindexGUI(QtWidgets.QWidget):
	_widgets: list[QtWidgets.QWidget]
	_required: list[QtWidgets.QWidget]
	_actions: list[QtWidgets.QWidget]
	_callback_worker: CallbackWorker

	def __init__(self):
		super().__init__()

		self._widgets = []
		self._required = []
		self._actions = []
		self._callback_worker = None

		self.setup()

	def setup(self):
		pass

	@typing.override
	def closeEvent(self, event: QtGui.QCloseEvent):
		worker: CallbackWorker = self._callback_worker
		if worker is not None and worker.isRunning():
			reply = QtWidgets.QMessageBox.question(self, "Operation in progress", (
				"An operation is still running.\n"
				"Closing this window will terminate it and may leave files incomplete.\n"
				"Are you sure you want to exit?"
			))

			if reply == QtWidgets.QMessageBox.StandardButton.No:
				event.ignore()
				return

			worker.terminate()
			worker.wait()
		event.accept()

	@staticmethod
	def parse_widgets(args: list[QtWidgets.QWidget]) -> list[object]:
		parsed_args = []
		for arg in args:
			if isinstance(arg, QtWidgets.QLineEdit):
				parsed_args.append(arg.text())
			elif isinstance(arg, (QtWidgets.QCheckBox, QtWidgets.QRadioButton)):
				parsed_args.append(arg.isChecked())
			elif isinstance(arg, QtWidgets.QWidget) and arg.children():
				parsed_args.extend(BaseStrindexGUI.parse_widgets(arg.children()))
		return parsed_args

	def create_selection(self, line_text: str, button_text: str, browse_callback: Callable):
		line_select = self.create_line_edit(line_text)
		browse_button = self.create_button(
			button_text,
			lambda: line_select.setText(filepath) if (filepath := browse_callback()) else None,
		)

		self._required.append(line_select)

		return line_select, browse_button

	def create_file_selection(self, line_text: str, button_text: str = "Browse files..."):
		return self.create_selection(
			line_text,
			button_text,
			lambda: self.browse_files("Select File", "All Files (*)"),
		)

	def create_strindex_selection(self, line_text: str, button_text: str = "Browse strindex..."):
		return self.create_selection(
			line_text,
			button_text,
			lambda: self.browse_files("Select Strindex", "Strindex Files (*.txt *.gz)"),
		)

	def create_action_button(self, text: str, progress_text: str, callback: Callable) -> QtWidgets.QPushButton:
		action_button = QtWidgets.QPushButton(text)
		action_button.setEnabled(False)

		progress_bar = QtWidgets.QProgressBar()
		progress_bar.setRange(0, 100)
		progress_bar.setFormat(progress_text)
		progress_bar.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)

		def callback_worker_start():
			window: MainStrindexGUI = self.window()
			window.setEnabled(False)
			window.log_message(f"{'='*20} {text.split(maxsplit=1)[0].upper()} ACTION STARTED {'='*20}")

			progress_bar.setValue(0)
			self.layout().replaceWidget(action_button, progress_bar)
			action_button.setParent(None)
			QtWidgets.QApplication.processEvents()

			def callback_wrapper():
				return callback(*self.parse_widgets(self._widgets))

			def callback_print(msg: str):
				window.log_message(msg)

			def callback_progress(progress: Progress):
				progress_bar.setValue(progress.percent)

			def callback_except(e: Exception):
				window.log_message(f"[{type(e).__name__}] {e}")
				self.show_message(str(e), QtWidgets.QMessageBox.Icon.Critical)
				callback_finally()

			def callback_else(result: object):
				progress_bar.setValue(100)
				self.show_message(str(result), QtWidgets.QMessageBox.Icon.Information)
				callback_finally()

			def callback_finally():
				window.log_message("")
				self.layout().replaceWidget(progress_bar, action_button)
				progress_bar.setParent(None)
				window.setEnabled(True)
				window._callback_worker = None
				QtWidgets.QApplication.processEvents()

			worker = CallbackWorker(callback_wrapper)
			window._callback_worker = worker

			worker.sig_print.connect(callback_print)
			worker.sig_progress.connect(callback_progress)
			worker.sig_except.connect(callback_except)
			worker.sig_else.connect(callback_else)
			worker.start()

		action_button.clicked.connect(callback_worker_start)

		self._widgets.append(action_button)
		self._actions.append(action_button)

		return action_button

	def update_action_button(self):
		enabled = all(Path(file_select.text()).is_file() for file_select in self._required)
		for widget in self._actions:
			widget.setEnabled(enabled)

	def create_line_edit(self, text: str, tooltip: str | None = None) -> QtWidgets.QLineEdit:
		line_edit = QtWidgets.QLineEdit()
		line_edit.setPlaceholderText(text)
		if tooltip:
			line_edit.setToolTip(tooltip)
		line_edit.textChanged.connect(self.update_action_button)
		line_edit.textChanged.connect(lambda: line_edit.setStyleSheet(line_edit.styleSheet()))
		line_edit.dragEnterEvent = lambda e: e.acceptProposedAction() if e.mimeData().hasUrls() else e.ignore()
		line_edit.dropEvent = lambda e: line_edit.setText(e.mimeData().urls()[0].toLocalFile())
		line_edit.setFont(QtGui.QFont("monospace"))

		self._widgets.append(line_edit)

		return line_edit

	def create_button(self, text: str, callback: Callable) -> QtWidgets.QPushButton:
		button = QtWidgets.QPushButton(text)
		button.clicked.connect(callback)

		self._widgets.append(button)

		return button

	def create_hbox_widget(self, widgets: list[QtWidgets.QWidget]) -> QtWidgets.QWidget:
		hbox = QtWidgets.QHBoxLayout()
		for widget in widgets:
			hbox.addWidget(widget)
		hbox.setContentsMargins(0, 0, 0, 0)
		hbox.setSpacing(10)
		hbox.setAlignment(QtCore.Qt.AlignmentFlag.AlignLeft)

		widget = QtWidgets.QWidget()
		widget.setLayout(hbox)

		self._widgets.append(widget)

		return widget

	def create_grid_layout(self, columns: int) -> QtWidgets.QGridLayout:
		widget_col_span = []
		i = 0
		while i < len(self._widgets):
			if self._widgets[i] is None:
				self._widgets.pop(i)
				widget_col_span[-1] += 1
			else:
				widget_col_span.append(1)
				i += 1

		i = 0
		grid_layout = QtWidgets.QGridLayout()
		for widget, col_span in zip(self._widgets, widget_col_span, strict=True):
			if widget is not None:
				grid_layout.addWidget(widget, i // columns, i % columns, 1, col_span)
				i += col_span

		grid_layout.setSpacing(10)
		for i in range(columns):
			grid_layout.setColumnMinimumWidth(i, self.fontMetrics().height() * 8)

		grid_layout.setAlignment(QtCore.Qt.AlignmentFlag.AlignTop)

		self.setLayout(grid_layout)

		return grid_layout

	def create_padding(self, padding: int):
		self._widgets += [None] * padding

	def browse_files(self, caption: str, browse_filter: str) -> str | None:
		if filepath := QtWidgets.QFileDialog.getOpenFileName(self, caption, "", browse_filter)[0]:
			return filepath
		return None

	def browse_directories(self, caption: str) -> str | None:
		if dirpath := QtWidgets.QFileDialog.getExistingDirectory(self, caption, ""):
			return dirpath
		return None

	def center_window(self):
		target_rect = QtGui.QGuiApplication.primaryScreen().availableGeometry()

		diff_size = target_rect.size() - self.frameGeometry().size()
		self.move(target_rect.x() + diff_size.width() // 2, target_rect.y() + diff_size.height() // 2)

	def show_message(
		self,
		text: str,
		icon: QtWidgets.QMessageBox.Icon = QtWidgets.QMessageBox.Icon.NoIcon,
	) -> QtWidgets.QMessageBox:
		msg = QtWidgets.QMessageBox()
		msg.setWindowTitle(self.windowTitle())
		msg.setWindowIcon(self.windowIcon())
		msg.setIcon(icon)
		msg.setText(text)
		msg.setStandardButtons(QtWidgets.QMessageBox.StandardButton.Ok)
		msg.exec()
		return msg


class MainStrindexGUI(BaseStrindexGUI):
	app: QtWidgets.QApplication

	tab_widget: QtWidgets.QTabWidget
	logs_widget: QtWidgets.QPlainTextEdit

	def __init__(self):
		signal.signal(signal.SIGINT, signal.SIG_DFL)

		if sys.platform == "linux":
			os.environ.setdefault("QT_QPA_PLATFORM", "xcb;wayland")

		self.app = QtWidgets.QApplication(sys.argv)

		self.app.setApplicationName("Strindex")
		self.app.setApplicationVersion(strindex.__version__)
		self.app.setOrganizationName("zWolfrost")

		super().__init__()

		self.setFocusPolicy(QtCore.Qt.FocusPolicy.StrongFocus)

	def exec(self):
		self.setFocus()
		self.show()
		self.center_window()

		return self.app.exec()

	def exec_and_exit(self):
		sys.exit(self.exec())

	def set_custom_appearance(self):
		if sys.platform == "win32":
			self.app.setStyle("Fusion")

			palette = self.app.palette()
			palette.setColor(QtGui.QPalette.ColorGroup.Inactive, QtGui.QPalette.ColorRole.Highlight, "")
			self.app.setPalette(palette)

			self.setStyleSheet(f"""QLineEdit{{padding: 3px; margin: 1px 0px;}}""") # noqa: F541
		else:
			self.setStyleSheet(f"""QLineEdit[text=""]{{color: {self.palette().windowText().color().name()};}}""")

	def set_custom_size(self):
		if hasattr(self, "tab_widget"):
			max_height = max(self.tab_widget.widget(i).sizeHint().height() for i in range(self.tab_widget.count()))
			height_hint = self.tab_widget.currentWidget().sizeHint().height() + self.sizeHint().height() - max_height
		else:
			height_hint = self.sizeHint().height()

		self.setMinimumWidth(715)
		self.setMaximumWidth(1280)
		self.setFixedHeight(height_hint)

		QTimer.singleShot(1, lambda: self.resize(self.size()))

	def setup(self):
		self.tab_widget = QtWidgets.QTabWidget()
		self.logs_widget = QtWidgets.QPlainTextEdit()

		gui_action_map: list[tuple[type[BaseStrindexGUI], Callable]] = [
			(CreateGUI, strindex.core.create),
			(PatchGUI, strindex.core.patch),
			(UpdateGUI, strindex.core.update),
			(InferGUI, strindex.core.infer),
			(FilterGUI, strindex.core.filter),
			(DiffGUI, strindex.core.diff),
			(MergeGUI, strindex.core.merge),
			(CSVGUI, strindex.core.export_csv),
		]

		for gui_class, function in gui_action_map:
			self.tab_widget.setTabToolTip(
				self.tab_widget.addTab(gui_class(), gui_class.__name__.removesuffix("GUI")),
				function.__doc__.strip().replace("\t", ""),
			)

		self.tab_widget.setTabToolTip(
			self.tab_widget.addTab(LogsGUI(self.logs_widget), LogsGUI.__name__.removesuffix("GUI")),
			"View all logs.",
		)

		version_label = QtWidgets.QLabel(
			f"<a href='https://github.com/zWolfrost/strindex'>v{strindex.__version__}</a>"
			" - press F1 for help",
		)
		version_label.setOpenExternalLinks(True)
		version_label.setContentsMargins(3, 3, 3, 3)
		self.tab_widget.setCornerWidget(version_label, QtCore.Qt.Corner.TopRightCorner)
		self.tab_widget.currentChanged.connect(self.set_custom_size)

		self._widgets.append(self.tab_widget)

		self.create_grid_layout(1)

		self.setWindowTitle("Strindex")

		# HACK: Embedding the icon to avoid packaging issues
		ICON_BASE64 = (
			"iVBORw0KGgoAAAANSUhEUgAAAIAAAACAAgMAAAC+UIlYAAAADFBMVEX///+gn59lZWUwMDAr76IDAAAAAXRSTlMAQObYZgAAA0RJREFUeNq"
			"FlzFy2zAQRanxqHCVykfQEdLrCCz4Ac8wM0ifgkegL8FLOEWOQF0CVWoWSZMKhQpwI5AUIHAX9h9V9hvu4x9RXFRZvgDApSrmhCXfq0KO2F"
			"JXYg6IOYsAgB90yx9AFQb0tMTLQ4COtjhAukBLMVa4BEApM8AvYOghjpXxAsqCZt+ByYEJl92EMQfmnabVtItt8gn9HnB4yyYQSzbjJU2QZ"
			"6DjgMOjAvHMOCcFTUKGOikYCXBJAr0EeOQKPDjnClziDnw1MjDVd8fQwj/ZMjm2omVy9EqyvKyAXuixaHk0C91xwNYPPVpBwr2uwNKjU4Jl"
			"swAYqSDh1Qpsyj2xIN5EkDDSbWzAXJCw5+0ur70sMdUbYI0s4ertLq2WJfzrBjhECV4ElhJkiVlvACFK8CIUUVkCW0+bhOZNXQKQJKSmDi1"
			"lEgwIPZUlXAScEiVcvQJbCR4CcOopk2BAaLos4b9FQJbwTQCSxAQBGGkNOqIBPQNsAO4PBmA4QBQlPPYSc1MhwhidZk3oAEQJawh9GbAtet"
			"YEHgAHxCZEwEPLQAwMFUekJrrfHMiaGJUEpCbgMQpAakITOg4kCZhgUgQc0AeTIuChZpMkOEDQfiehcsB2V+QSOgfcOKN3Knv+7SMwEw2Zx"
			"By/kzFTJuE5cNVBgn3tU7xOTchAS0Ei/cyddoAz9CDh6+ooALbNHn8GRAkZ6ChKiMDU0yKRfsR0DtieooQMGIoSHNj+lySG+MqK8aAHCXCA"
			"sEokYBh3Em2S8E18r3KJIuCRmgjvZtYUwUQJV0uAVVHC3gBWBF3TC8yeA6BoF+i7xLoyYg9YjJsE4nqQxUOvEl7HBSPPgG6RuDYLcOIvImA"
			"MEq5Om9rfn+Hz/uv2md9HAKNtydZpTbKKrCaYGcajvwKAvq9JT2AATYEgxFWNATQAyquPFtIJOi57x5akBMc1z6q0kX68ss74ZOm9qk/W5q"
			"mJwDFJyNv/Qdo2/c0xBqa8/JePD6/siMMPB2wGn1CeMTQZcGSv/d1R7QntThHsKJdpejQ74DnXtPxUO2DMngzhQKoSMCTFFMCkAah4niPhC"
			"mdzi2XKPCDdwq6LmErOgR/cZeKtKscBXf6X/5/08YqTdxaKAAAAAElFTkSuQmCC"
		)
		icon = QtGui.QPixmap()
		icon.loadFromData(QtCore.QByteArray.fromBase64(ICON_BASE64.encode()), "PNG")
		self.setWindowIcon(icon)

		self.setWindowFlag(QtCore.Qt.WindowType.WindowFullscreenButtonHint, on=False)
		self.setWindowFlag(QtCore.Qt.WindowType.WindowMaximizeButtonHint, on=False)

		self.set_custom_appearance()

		self.resize(850, 0)

		self.tab_widget.currentChanged.emit(0)

	def log_message(self, msg: str):
		if hasattr(self, "logs_widget"):
			self.logs_widget.textCursor().movePosition(QtGui.QTextCursor.MoveOperation.End)
			self.logs_widget.appendPlainText(msg)

	@typing.override
	def keyPressEvent(self, event: QtGui.QKeyEvent):
		if event.key() == QtCore.Qt.Key.Key_F1:
			self.show_message(
				strindex.__description__ + "\n\n" +
				"You can hover your mouse over most elements to see a tooltip explaining their purpose.\n\n"
				"As a general rule, the *create* tab is used to extract strings from a binary file, "
				'which will be listed in a strindex file (".txt" extension).\n'
				"After modifying the strings in the strindex file, "
				"the *patch* tab is used to patch them back into the binary file.",
				QtWidgets.QMessageBox.Icon.Information,
			)


class CreateGUI(BaseStrindexGUI):
	def setup(self):
		self.create_file_selection(line_text="*Select a binary file")

		self.create_line_edit(
			"(Optional) Minimum length of strings to extract (default: 3)",
			tooltip=StrindexSettings.get_doc("min_length"),
		)
		self.create_padding(1)

		self.create_line_edit(
			"(Optional) Prefix bytes hex (comma-separated) e.g.: 24c7442404,ec04c70424",
			tooltip=StrindexSettings.get_doc("prefix_bytes"),
		)
		self.create_padding(1)

		self.create_line_edit(
			"(Optional) Suffix bytes hex (comma-separated) e.g.: 24c7442404,ec04c70424",
			tooltip=StrindexSettings.get_doc("suffix_bytes"),
		)
		self.create_padding(1)

		self.create_line_edit(
			"(Optional) Range offsets hex (comma-separated) e.g.: 018bc5ec:01a09fb1,00441078:0060e501",
			tooltip=StrindexSettings.get_doc("ranges"),
		)
		self.create_padding(1)

		self.create_line_edit(
			"(Optional) Whitelisted character sets (comma-separated) e.g.: latin,cyrillic",
			tooltip=StrindexSettings.get_doc("whitelist"),
		)
		self.create_button(text="Help", callback=lambda: self.show_message(strindex.core.help_whitelist()))

		chkbox_force = QtWidgets.QCheckBox("Force Mode")
		chkbox_force.setToolTip(StrindexSettings.get_doc("force_mode"))

		chkbox_dynamic = QtWidgets.QCheckBox("Dynamic Pointers")
		chkbox_dynamic.setToolTip(StrindexSettings.get_doc("_dynamic"))

		chkbox_external = QtWidgets.QCheckBox("External Files")
		chkbox_external.setToolTip(StrindexSettings.get_doc("_external"))

		chkbox_reference = QtWidgets.QCheckBox("References")
		chkbox_reference.setToolTip(StrindexSettings.get_doc("_references"))

		chkbox_minimal = QtWidgets.QCheckBox("Minimal")
		chkbox_minimal.setToolTip(StrindexSettings.get_doc("_minimal"))

		checkbox_comment = QtWidgets.QCheckBox("Comment Instructions")
		checkbox_comment.setToolTip(StrindexSettings.get_doc("_comment"))

		self.create_hbox_widget([
			chkbox_force, chkbox_dynamic, chkbox_external,
			chkbox_reference, chkbox_minimal, checkbox_comment,
		])
		self.create_padding(1)

		self.create_action_button(
			text="Create strindex",
			progress_text="Creating... %p%",
			callback=lambda
				file, min_length, prefix, suffix, ranges, whitelists,
				force_mode, dynamic, external, reference, minimal, comment:
				strindex.core.create(file, None, StrindexSettings(
					_dynamic = dynamic,
					_external = external,
					_references = reference,
					_minimal = minimal,
					_comment = comment,
					force_mode = force_mode,
					min_length = min_length or 3,
					prefix_bytes = prefix.split(",") if prefix else [],
					suffix_bytes = suffix.split(",") if suffix else [],
					ranges = ranges.split(",") if ranges else [],
					whitelist = whitelists.split(",") if whitelists else [],
				)),
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)


class PatchGUI(BaseStrindexGUI):
	def setup(self):
		self.create_file_selection(line_text="*Select a binary file to patch")
		self.create_strindex_selection(line_text="*Select a strindex file to patch with")

		self.create_action_button(
			text="Patch file",
			progress_text="Patching... %p%",
			callback=lambda file, strdex: strindex.core.patch(file, strdex, None),
		)

		self.create_action_button(
			text="Unpatch file",
			progress_text="Unpatching... %p%",
			callback=lambda file, _: strindex.core.unpatch(file),
		)

		self.create_grid_layout(2).setColumnStretch(0, 1)

	def update_action_button(self):
		enabled = [Path(file_select.text()).is_file() for file_select in self._required]
		self._actions[0].setEnabled(all(enabled))
		self._actions[1].setEnabled(enabled[0])


class UpdateGUI(BaseStrindexGUI):
	def setup(self):
		self.create_file_selection(line_text="*Select a binary file to update from")
		self.create_strindex_selection(line_text="*Select a strindex file to update")

		radio_none = QtWidgets.QRadioButton("No conversion")
		radio_none.setToolTip("Do not convert any pointers in the strindex.")
		radio_none.setChecked(True)

		radio_fixed = QtWidgets.QRadioButton("Convert all to fixed")
		radio_fixed.setToolTip("Convert all of the dynamic pointers\nin the strindex to fixed ones.")

		radio_dynamic = QtWidgets.QRadioButton("Convert all to dynamic")
		radio_dynamic.setToolTip("Convert all of the fixed pointers\nin the strindex to dynamic ones.")

		self.create_hbox_widget([radio_none, radio_fixed, radio_dynamic])

		self.create_padding(1)

		self.create_action_button(
			text="Update strindex",
			progress_text="Updating... %p%",
			callback=lambda file, strdex, _, fixed, dynamic:
			strindex.core.update(file, strdex, None, convert_type=(
				Strindex.Type.FIXED if fixed else Strindex.Type.DYNAMIC if dynamic else None
			)),
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)


class InferGUI(BaseStrindexGUI):
	def setup(self):
		self.create_file_selection(line_text="*Select a binary file to infer from")
		self.create_strindex_selection(line_text="*Select a strindex file to infer from")

		self.create_action_button(
			text="Infer information",
			progress_text="Inferring... %p%",
			callback=lambda file, strdex: strindex.core.infer(file, strdex), # noqa: PLW0108
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)


class FilterGUI(BaseStrindexGUI):
	def setup(self):
		self.create_strindex_selection(line_text="*Select a strindex to filter")

		self.create_action_button(
			text="Filter strindex",
			progress_text="Filtering... %p%",
			callback=lambda strdex: strindex.core.filter(strdex, None),
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)


class DiffGUI(BaseStrindexGUI):
	def setup(self):
		self.create_strindex_selection(line_text="*Select a strindex to diff from")
		self.create_strindex_selection(line_text="*Select a strindex to diff against")

		self.create_action_button(
			text="Diff strindex",
			progress_text="Subtracting... %p%",
			callback=lambda strdex1, strdex2: strindex.core.diff(strdex1, strdex2, None),
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)


class MergeGUI(BaseStrindexGUI):
	def setup(self):
		self.create_strindex_selection(line_text="*Select a strindex to merge from")
		self.create_strindex_selection(line_text="*Select a strindex to merge into")

		self.create_action_button(
			text="Merge strindex",
			progress_text="Merging... %p%",
			callback=lambda strdex1, strdex2: strindex.core.merge(strdex1, strdex2, None),
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)


class CSVGUI(BaseStrindexGUI):
	def setup(self):
		self.create_strindex_selection(line_text="*Select a strindex file to export to CSV")

		self.create_action_button(
			text="Export to CSV",
			progress_text="Exporting... %p%",
			callback=lambda strdex, _: strindex.core.export_csv(strdex, None),
		)
		self.create_padding(1)

		self.create_selection(
			line_text="*Select a CSV file to merge from",
			button_text="Browse CSVs...",
			browse_callback=lambda: self.browse_files("Select CSV", "CSV Files (*.csv)"),
		)

		self.create_action_button(
			text="Merge CSV",
			progress_text="Merging... %p%",
			callback=lambda strdex, csv: strindex.core.merge_csv(strdex, csv, None),
		)
		self.create_padding(1)

		self.create_grid_layout(2).setColumnStretch(0, 1)

	def update_action_button(self):
		enabled = [Path(file_select.text()).is_file() for file_select in self._required]
		self._actions[0].setEnabled(enabled[0])
		self._actions[1].setEnabled(all(enabled))


class LogsGUI(BaseStrindexGUI):
	logs_widget: QtWidgets.QPlainTextEdit

	def __init__(self, logs_widget: QtWidgets.QPlainTextEdit):
		self.logs_widget = logs_widget
		super().__init__()

	def setup(self):
		self.logs_widget.setReadOnly(True)
		self.logs_widget.setFont(QtGui.QFont("monospace"))
		self.logs_widget.setFixedHeight(self.fontMetrics().height() * 16)
		self.logs_widget.setPlaceholderText("Logs will appear here...")
		self._widgets.append(self.logs_widget)

		self.create_grid_layout(1).setColumnStretch(0, 1)
