import dataclasses
import functools
import os
import re
import sys
from collections.abc import Callable
from typing import ClassVar


class Print:
	"""A wrapper for the print function."""

	class PrintLevel:
		DEBUG = ""
		INFO = "\033[1m"
		SUCCESS = "\033[1m\033[92m"
		WARNING = "\033[93m"
		ERROR = "\033[91m"
		RESET = "\033[0m"

	global_callback: Callable[[str], None] = None

	quiet_mode = True
	color_mode = not os.environ.get("NO_COLOR")

	@classmethod
	def print(cls, msg: str, tag: str | None = None, level: str | None = None, **kwargs) -> str:
		if cls.global_callback is not None:
			cls.global_callback(msg)

		if cls.quiet_mode:
			return msg

		kwargs.setdefault("file", sys.stdout)

		is_tty = kwargs["file"] and getattr(kwargs["file"], "isatty", lambda: False)()

		tag = f"[{tag}] " if tag is not None and not msg.startswith("[") else ""

		if cls.color_mode and level and is_tty:
			print(level, tag, msg, cls.PrintLevel.RESET, sep="", **kwargs) # noqa: T201
		else:
			print(tag, msg, sep="", **kwargs) # noqa: T201

		return msg

	@classmethod
	def debug(cls, msg: str, **kwargs) -> str:
		return cls.print(msg, level=cls.PrintLevel.DEBUG, **kwargs)
	@classmethod
	def info(cls, msg: str, **kwargs) -> str:
		return cls.print(msg, level=cls.PrintLevel.INFO, **kwargs)
	@classmethod
	def success(cls, msg: str, **kwargs) -> str:
		return cls.print(msg, level=cls.PrintLevel.SUCCESS, **kwargs)
	@classmethod
	def warning(cls, msg: str, **kwargs) -> str:
		kwargs.setdefault("file", sys.stderr)
		return cls.print(msg, tag="Warning", level=cls.PrintLevel.WARNING, **kwargs)
	@classmethod
	def error(cls, msg: str, **kwargs) -> str:
		kwargs.setdefault("file", sys.stderr)
		return cls.print(msg, tag="Error", level=cls.PrintLevel.ERROR, **kwargs)


class Progress:
	"""A class to handle progress printing."""

	global_instance: "Progress"
	global_instance_priority: int

	global_callback: Callable[["Progress"], None]

	step: int
	total: int
	decimals: int

	def __init__(self, total: int, decimals: int = 0):
		assert total > 0, "Total must be greater than 0."
		self.step = -1
		self.total = total
		self.decimals = decimals
		self()

	def __call__(self):
		if self.step < self.total:
			self.step += 1
		if (hasattr(Progress, "global_instance") and self is Progress.global_instance
			and hasattr(Progress, "global_callback")):
				Progress.global_callback(self)
		if self.total >= 100:
			Print.debug(f"\r{self.percent:.{self.decimals}f}% ({self.step}/{self.total})",
				end=("\r" if self.step == self.total else ""))

	@property
	def percent(self) -> float:
		return round(self.step / self.total * 100, self.decimals)

	@classmethod
	def global_step[**P, T](cls, func: Callable[P, T]) -> Callable[P, T]:
		"""Mark a function that adds a step to progress."""
		@functools.wraps(func)
		def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
			result = func(*args, **kwargs)
			if hasattr(Progress, "global_instance"):
				Progress.global_instance()
			return result
		return wrapper

	@staticmethod
	def init_global_instance(*args, priority: int = 0, **kwargs) -> None:
		if not hasattr(Progress, "global_instance_priority") or priority >= Progress.global_instance_priority:
			Progress.global_instance = Progress(*args, **kwargs)
			Progress.global_instance_priority = priority


class CtrlEscape:
	_ESCAPE_MAP = str.maketrans({
		"\\": r"\\",
		"\t": r"\t",
		"\n": r"\n",
		"\r": r"\r",
	})

	_UNESCAPE_DICT: ClassVar[dict[str, str]] = {
		"\\": "\\",
		"t": "\t",
		"n": "\n",
		"r": "\r",
	}
	_UNESCAPE_RE = re.compile(r"\\([\\tnr])")

	@classmethod
	def escape(cls, string: str) -> str:
		return string.translate(cls._ESCAPE_MAP)

	@classmethod
	def unescape(cls, string: str) -> str:
		return cls._UNESCAPE_RE.sub(lambda m: cls._UNESCAPE_DICT[m.group(1)], string)


@dataclasses.dataclass(frozen=True)
class ModuleSettings:
	magic_bytes: bytes | None = None
	"""Magic bytes that identify the file type for this module."""
	default_byte_length: int | None = None
	"""Default byte length for the file buffer."""
	default_byte_order: str | None = None
	"""Default byte order for the file buffer."""
	filter_after_create: bool = True
	"""Whether to filter the strindex after returning it using its settings."""
	supports_dynamic: bool = False
	"""Whether this module supports patching using dynamic pointers."""
	supports_external: bool = False
	"""Whether this module supports patching using external paths."""
