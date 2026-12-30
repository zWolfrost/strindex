
import functools
from collections.abc import Callable
from typing import Protocol

import strindex.filetypes
from strindex.file import FileBuffer
from strindex.strindex import Strindex, StrindexSettings
from strindex.utils import ModuleSettings, Print

MODULES = [
	strindex.filetypes.iff,
	strindex.filetypes.locres,
	strindex.filetypes.pe,
]


class ModuleProtocol(Protocol):
	SETTINGS: ModuleSettings
	"""Settings specific to this module."""
	create: Callable[[FileBuffer, Strindex], Strindex]
	"""Add strings & pointers to the strindex by extracting them from a file buffer (bytearray)."""
	patch: Callable[[FileBuffer, Strindex], FileBuffer]
	"""Patch a file buffer (bytearray) using the strings & pointers from the provided strindex."""


def force_module_override(force_mode: Callable[[], bool]):
	def decorator[**P, T](func: Callable[P, T]) -> Callable[P, T]:
		@functools.wraps(func)
		def wrapper(self: "ModuleWrapper", *args: P.args, **kwargs: P.kwargs) -> T:
			if force_mode(*args, **kwargs):
				prev_module = self.module
				self.module = strindex.filetypes.force
				try:
					return func(self, *args, **kwargs)
				finally:
					self.module = prev_module
			else:
				if self.module is None:
					raise NotImplementedError(self.NO_MODULE_WARNING)
				return func(self, *args, **kwargs)

		return wrapper
	return decorator


class ModuleWrapper:
	"""A class representing a generic module that can be used to extract and patch strings from a filetype."""

	module: ModuleProtocol | None

	NO_MODULE_WARNING = (
		"This file type has no associated module,\n"
		"or the required libraries to handle it are not installed.\n"
		"You can use the --force-mode flag on creation to enable force mode,\n"
		"and attempt to extract & patch strings in this file anyway."
	)

	NO_DYNAMIC_WARNING = (
		"This filetype does not support\n"
		"patching using dynamic pointers.\n"
		"Please make sure to convert the strindex to fixed pointers.\n"
		"(e.g., by using the update action) before patching."
	)

	NO_EXTERNAL_WARNING = (
		"This filetype does not support\n"
		"creating or patching using external paths.\n"
		"Please remove any instructions that use\n"
		"external paths from the strindex."
	)

	def __init__(self, module: ModuleProtocol | None = None):
		self.module = module

	@classmethod
	def detect_from_data(cls, data: FileBuffer) -> "ModuleWrapper":
		"""Return a ModuleWrapper instance with the correct module for the detected filetype."""
		generic_module = cls()

		for module in MODULES:
			generic_module.module = module
			if generic_module.match(data):
				filetype = module.__name__.split(".")[-1]
				Print.debug(f'Detected filetype: "{filetype}".')
				break
		else:
			generic_module.module = None

		return generic_module

	def init(self, data: FileBuffer) -> FileBuffer:
		"""Initialize the file data for the module."""
		data = data.copy()
		data.cursor = 0
		data.byte_length = self.module.SETTINGS.default_byte_length
		data.byte_order = self.module.SETTINGS.default_byte_order
		return data

	def match(self, data: FileBuffer) -> bool:
		"""Check if the file is of the target filetype."""
		return self.module and self.module.SETTINGS.magic_bytes and data.startswith(self.module.SETTINGS.magic_bytes)

	@force_module_override(lambda _, settings: settings.force_mode)
	def create(self, data: FileBuffer, settings: StrindexSettings) -> Strindex:
		"""Create a Strindex object from the file data."""
		empty_strindex = Strindex()
		empty_strindex.settings = settings

		if settings._external and not self.module.SETTINGS.supports_external:
			raise NotImplementedError(self.NO_EXTERNAL_WARNING)

		strindex = self.module.create(self.init(data), empty_strindex)

		if self.module.SETTINGS.filter_after_create:
			initial_count = len(strindex)

			for i in reversed(range(len(strindex))):
				string_length = len(strindex.strings[i].encode("utf-8"))
				pointers = [p for p in strindex.pointers[i] if (
					settings.is_in_any_range(p) and
					settings.matches_prefix(data, p) and
					settings.matches_suffix(data, p + string_length)
				)]
				if not (
					pointers and
					string_length >= settings.min_length and
					settings.is_in_whitelist(strindex.strings[i])
				):
					del strindex[i]

			Print.debug(f"Filtered down to {len(strindex)} strings out of {initial_count}.")

		if settings._dynamic and not settings._external:
			if not self.module.SETTINGS.supports_dynamic:
				Print.warning(self.NO_DYNAMIC_WARNING)
			strindex.types = [Strindex.Type.DYNAMIC] * len(strindex)
			for i in range(len(strindex)):
				strindex.pointers[i].insert(0, strindex.strings[i])
		else:
			strindex.types = [Strindex.Type.FIXED] * len(strindex)

		strindex.settings = settings
		strindex.settings.hash = data.hash

		return strindex

	@force_module_override(lambda _, strindex: strindex.settings.force_mode)
	def patch(self, data: FileBuffer, strindex: Strindex) -> FileBuffer:
		"""Patch the file data with the Strindex object."""
		strindex.fetch_external()

		if strindex.settings.hash and strindex.settings.hash != data.hash:
			Print.warning("CRC32 hash does not match the one the strindex was created for.\nYou may encounter issues.")

		if not self.module.SETTINGS.supports_dynamic and any(t == Strindex.Type.DYNAMIC for t in strindex.types):
			raise NotImplementedError(self.NO_DYNAMIC_WARNING)
		if not self.module.SETTINGS.supports_external and any(s in strindex.external for s in strindex.strings):
			raise NotImplementedError(self.NO_EXTERNAL_WARNING)

		return self.module.patch(self.init(data), strindex)
