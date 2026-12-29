import csv
import dataclasses
import functools
import gzip
import io
import re
import struct
import tarfile
import tomllib
import zlib
from collections.abc import Callable, Generator
from contextlib import contextmanager
from copy import deepcopy
from enum import IntEnum
from json import JSONEncoder
from pathlib import Path
from typing import ClassVar, Protocol

from ahocorasick_rs import BytesAhoCorasick, Implementation

from strindex.strings_find_fast import strings_find_fast


class Print:
	"""A wrapper for the print function."""

	class PrintLevel:
		DEBUG = ""
		INFO = "\033[1m"
		SUCCESS = "\033[1m\033[92m"
		WARNING = "\033[93m"
		ERROR = "\033[91m"
		RESET = "\033[0m"

	global_callback: Callable[[str], None]

	quiet_mode = True
	color_mode = True

	@classmethod
	def print(cls, msg: str, tag: str | None = None, level: str | None = None, **kwargs) -> str:
		if hasattr(Print, "global_callback"):
			Print.global_callback(msg)

		if not cls.quiet_mode:
			tag = f"[{tag}] " if tag is not None and not msg.startswith("[") else ""
			if cls.color_mode and level:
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
		return cls.print(msg, tag="Warning", level=cls.PrintLevel.WARNING, **kwargs)
	@classmethod
	def error(cls, msg: str, **kwargs) -> str:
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
	def init_global_instance(*args, priority: int = 0, **kwargs):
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


@dataclasses.dataclass
class StrindexSettings:
	# These are really limited, so I would really like
	# if you added your language's characters here and open a pull request <3
	CHARACTER_SETS: ClassVar[dict[str, str]] = {
		"_default": """\t\n\r !"#$%&'()*+,-./0123456789:;<=>?@[\\]^_`{|}~… """, # noqa: RUF001
		"latin": """ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz""",
		"spanish": """¡¿ÁÉÍÓÚÜÑáéíóúüñã""",
		"italian": """ÀÈÉÌÒÓÙàèéìòóù""",
		"cyrillic": """ЀЁЂЃЄЅІЇЈЉЊЋЌЍЎЏАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюяѐёђѓєѕіїјљњћќѝўџѠѡѢѣѤѥѦѧѨѩѪѫѬѭѮѯѰѱѲѳѴѵѶѷѸѹѺѻѼѽѾѿҀҁ҂҃҄҅҆҇҈҉ҊҋҌҍҎҏҐґҒғҔҕҖҗҘҙҚқҜҝҞҟҠҡҢңҤҥҦҧҨҩҪҫҬҭҮүҰұҲҳҴҵҶҷҸҹҺһҼҽҾҿӀӁӂӃӄӅӆӇӈӉӊӋӌӍӎӏӐӑӒӓӔӕӖӗӘәӚӛӜӝӞӟӠӡӢӣӤӥӦӧӨөӪӫӬӭӮӯӰӱӲӳӴӵӶӷӸӹӺӻӼӽӾ""", # noqa: E501
	}

	_raw: str | None = dataclasses.field(default=None)
	_dynamic: bool = dataclasses.field(default=False, metadata={"help":
		"Whether to create a strindex file with\ndynamic pointers instead of fixed pointers.\n"
		"Dynamic pointers use the original strings\nas references, instead of offsets."})
	_external: bool = dataclasses.field(default=False, metadata={"help":
		"Whether to write external files to the strindex file's directory\nwhen writing a strindex file."})
	_references: bool = dataclasses.field(default=False, metadata={"help":
		"Whether to add reference comments\nof the original strings to fixed pointers."})
	_minimal: bool = dataclasses.field(default=False, metadata={"help":
		"Whether to strip the strindex file of\ninformational comments and unnecessary newlines."})
	_comment: bool = dataclasses.field(default=False, metadata={"help":
		"Whether to comment out all of the instructions\nin the strindex file on its creation."})
	_whitelist_set: set[str] = dataclasses.field(default_factory=set)

	hash: str | None = dataclasses.field(default=None)
	force_mode: bool = dataclasses.field(default=False, metadata={"help": (
		'Whether to use the "force" module\nand force the replacement of strings\n'
		"at the same offset they were found.\nThis will effectively make every binary file patchable,\n"
		"but the length of the replaced strings\ncannot exceed the length of the original strings.")})
	min_length: int = dataclasses.field(default=1, metadata={"help":
		"Minimum length of the strings to be considered."})
	prefix_bytes: list[bytes] = dataclasses.field(default_factory=list, metadata={"help":
		"Prefix bytes that must prefix a pointer, in hex format."})
	suffix_bytes: list[bytes] = dataclasses.field(default_factory=list, metadata={"help":
		"Suffix bytes that must suffix a pointer, in hex format."})
	ranges: list[range] = dataclasses.field(default_factory=list, metadata={"help":
		'Ranges of offsets to consider when searching pointers,\nin the format "start:end".\n'
		'If not set, all offsets are considered.'})
	whitelist: list[str] = dataclasses.field(default_factory=list, metadata={"help":
		"Character sets to whitelist when filtering strings.\nIf not set, all characters are allowed."})
	patch_replace: dict[str, str] = dataclasses.field(default_factory=dict)
	clean_pattern: str = dataclasses.field(default="")
	source_language: str | None = dataclasses.field(default=None)
	target_language: str | None = dataclasses.field(default=None)
	among_languages: list[str] = dataclasses.field(default_factory=list)

	def __post_init__(self):
		self.min_length = max(int(self.min_length), 1)
		self.prefix_bytes = self.handle_bytes_list(self.prefix_bytes)
		self.suffix_bytes = self.handle_bytes_list(self.suffix_bytes)
		self.ranges = self.handle_ranges(self.ranges)
		self._whitelist_set = self.handle_whitelist(self.whitelist)

	@classmethod
	def toml_parse(cls, toml_str: str) -> "StrindexSettings":
		"""Read the settings from TOML data."""
		known_fields = {f.name for f in dataclasses.fields(cls) if f.init and not f.name.startswith("_")}

		try:
			loaded_fields = {k: v for k, v in tomllib.loads(toml_str).items() if k in known_fields}
			return cls(**loaded_fields, _raw=toml_str)
		except Exception as e:
			raise ValueError(f"Error parsing Strindex TOML header:\n{e}") from e

	def toml_dumps(self) -> str: # HACK: It's best not to require tomli-w just for this
		"""Dump the settings to a TOML string."""

		def formatter(val: object) -> str:
			if isinstance(val, list):
				return "[ " + ", ".join(formatter(v) for v in val) + " ]"
			if isinstance(val, dict):
				return "{ " + ", ".join(f'"{k}" = "{v}"' for k, v in val.items()) + " }"
			if isinstance(val, bytes):
				return f'"{val.hex()}"'
			if isinstance(val, range):
				return f'"{val.start:08x}:{val.stop - 1:08x}"'
			return JSONEncoder(ensure_ascii=False).encode(val)

		dumps = ""
		for key, value in self.get_changed().items():
			if not key.startswith("_"):
				dumps += f"{key} = {formatter(value)}\n"
		return dumps

	def get_changed(self) -> dict[str, object]:
		"""Return a dictionary with the settings that are different from the default settings."""
		CURRENT_SETTINGS = self.get_dict()
		DEFAULT_SETTINGS = StrindexSettings().get_dict()
		return {k: v for k, v in CURRENT_SETTINGS.items() if DEFAULT_SETTINGS.get(k) != v}

	@staticmethod
	def handle_whitelist(whitelist: str) -> set[str]:
		if not whitelist:
			return set()

		return set("".join([StrindexSettings.CHARACTER_SETS.get(w, w) for w in [*whitelist, "_default"]]))

	@staticmethod
	def handle_bytes_list(bytes_hex_list: list[str]) -> list[bytes]:
		if any(len(bytes_str.strip()) % 2 != 0 for bytes_str in bytes_hex_list):
			raise ValueError("All of the hex byte strings must contain an even number of characters.")
		return [bytes.fromhex(bytes_hex_str) for bytes_hex_str in bytes_hex_list]

	@staticmethod
	def handle_ranges(ranges: list[str]) -> list[range]:
		parsed_ranges: list[range] = []
		for range_str in ranges:
			if range_str == "":
				continue

			try:
				beg_str, end_str = range_str.split(":")
				beg = int(beg_str, 16)
				end = int(end_str, 16) + 1
			except ValueError as e:
				raise ValueError(f"Invalid range format: {range_str}. Expected format is 'start:end'.") from e
			if beg > end:
				raise ValueError(f"Invalid range: {range_str}. Start must be less than or equal to end.")
			parsed_ranges.append(range(beg, end))

		ranges_sorted = sorted(parsed_ranges, key=lambda r: r.start)

		for i in range(len(ranges_sorted) - 1):
			if ranges_sorted[i].stop > ranges_sorted[i+1].start:
				raise ValueError("One or more ranges overlap.")

		return ranges_sorted

	def clean_string(self, string: str) -> str:
		return re.sub(self.clean_pattern, "", string)

	def patch_replace_string(self, string: str) -> str:
		"""Replace the strings in the patch with the new strings."""
		for key, value in self.patch_replace.items():
			string = string.replace(key, value)
		return string

	def matches_prefix(self, data: bytearray, beg_offset: int) -> bool:
		"""Check if the data at the given offset matches any of the prefixes."""
		return any(data[beg_offset - len(p):beg_offset] == p for p in self.prefix_bytes) if self.prefix_bytes else True

	def matches_suffix(self, data: bytearray, end_offset: int) -> bool:
		"""Check if the data at the given offset matches any of the suffixes."""
		return any(data[end_offset:end_offset + len(s)] == s for s in self.suffix_bytes) if self.suffix_bytes else True

	def is_in_any_range(self, val: int) -> bool:
		"""Check if the value is in any of the ranges."""
		return any(val in r for r in self.ranges) if self.ranges else True

	def is_in_whitelist(self, string: str) -> bool:
		"""Check if the string is whitelisted."""
		return all(char in self._whitelist_set for char in string) if self._whitelist_set else True

	def get_dict(self) -> dict:
		return dict(vars(self).items())

	@staticmethod
	def get_doc(var: str) -> str | None:
		return next((f.metadata.get("help") for f in dataclasses.fields(StrindexSettings) if f.name == var), None)

	def __str__(self) -> str:
		return str(self.get_changed())


class Strindex:
	"""A class to parse and create strindex files."""

	settings: StrindexSettings

	types: list[int]
	pointers: list[list[int | str | bool]]
	strings: list[str]

	external: dict[str, bytes]


	def __init__(self):
		self.settings = StrindexSettings()

		self.types = []
		self.pointers = []
		self.strings = []

		self.external = {}


	class Type(IntEnum):
		FIXED = 1
		DYNAMIC = 2

	TOKEN_DELIMITER = " "
	POINTERS_PREFIX = "@"
	STRING_PREFIX = ">>" + TOKEN_DELIMITER
	EXTERNAL_PREFIX = "<<" + TOKEN_DELIMITER

	FIXED_PREFIX = POINTERS_PREFIX + "f" + TOKEN_DELIMITER
	DYNAMIC_PREFIX = POINTERS_PREFIX + "d" + TOKEN_DELIMITER
	DYNAMIC_TRUE = "+"
	DYNAMIC_FALSE = "-"


	def get_type_pointers(self, ch_type: "Strindex.Type") -> list[list[int]] | tuple[list[str], list[list[bool]]]:
		res = [pointers for s_type, pointers in zip(self.types, self.pointers, strict=True) if s_type == ch_type]
		if ch_type == Strindex.Type.FIXED:
			return res
		if ch_type == Strindex.Type.DYNAMIC:
			return zip(*((p[0], p[1:]) for p in res), strict=True) if res else ([], [])
		raise ValueError(f"Invalid strindex type: {ch_type}.")

	def get_type_strings(self, ch_type: "Strindex.Type") -> list[str]:
		return [string for s_type, string in zip(self.types, self.strings, strict=True) if s_type == ch_type]


	def get_overwrite_or_original(self) -> list[str]:
		return [
			(string if s_type == Strindex.Type.FIXED else pointers[0])
			for s_type, pointers, string in zip(self.types, self.pointers, self.strings, strict=True)
		]

	def get_identifications(self) -> list[str]:
		ids = []
		last_offset = 0
		for s_type, pointers in zip(self.types, self.pointers, strict=True):
			if not pointers:
				ids.append("")
				continue

			if s_type == Strindex.Type.FIXED:
				for p in pointers:
					if p > last_offset:
						last_offset = p
						break
				else:
					last_offset = pointers[0]
				ids.append(f"0x{last_offset:08x}")
			if s_type == Strindex.Type.DYNAMIC:
				ids.append(pointers[0])
		return ids


	def parse_body_line(self, line: str):
		try:
			line = line.removesuffix("\n")

			if line.startswith(Strindex.POINTERS_PREFIX):
				if self.strings and self.strings[-1] is None:
					del self[-1]

				if line.startswith(Strindex.FIXED_PREFIX):
					processed_line = line.removeprefix(Strindex.FIXED_PREFIX)
					self.types.append(Strindex.Type.FIXED)
					self.pointers.append([int(p, 16) for p in processed_line.split(Strindex.TOKEN_DELIMITER) if p])
					self.strings.append(None)
				elif line.startswith(Strindex.DYNAMIC_PREFIX):
					processed_line = line.removeprefix(Strindex.DYNAMIC_PREFIX)
					original, switches = processed_line.rsplit(Strindex.TOKEN_DELIMITER, 1)
					self.types.append(Strindex.Type.DYNAMIC)
					self.pointers.append([
						CtrlEscape.unescape(original),
						*([True] * int(switches.removeprefix("x")) if switches.removeprefix("x").isdigit()
						else [s == Strindex.DYNAMIC_TRUE for s in switches if s])
					])
					self.strings.append(None)
				else:
					raise ValueError
			elif line.startswith(Strindex.STRING_PREFIX):
				processed_line = line.removeprefix(Strindex.STRING_PREFIX)
				if self.strings[-1] is None:
					self.strings[-1] = CtrlEscape.unescape(processed_line)
				else:
					raise ValueError
			elif line.startswith(Strindex.EXTERNAL_PREFIX):
				processed_line = line.removeprefix(Strindex.EXTERNAL_PREFIX)
				if self.strings[-1] is None:
					self.strings[-1] = processed_line
					if processed_line not in self.external:
						self.external[processed_line] = None
				else:
					raise ValueError
			elif line and not line.startswith("#"):
				raise ValueError
		except ValueError as e:
			raise ValueError(f"Invalid line in strindex body:\n{repr(line)[1:-1]}") from e

	@classmethod
	@Progress.global_step
	def read(cls, filepath: str | Path, allow_empty: bool = False) -> "Strindex":
		"""Parse a strindex file and returns a Strindex object with the data."""

		filepath = Path(filepath)

		strindex = cls()

		try:
			with strindex.get_strindex_stream(filepath) as f:
				full_header = ""
				while line := f.readline():
					if line.startswith(Strindex.POINTERS_PREFIX):
						strindex.parse_body_line(line)
						break
					full_header += line

				strindex.settings = StrindexSettings.toml_parse(full_header)

				while line := f.readline():
					strindex.parse_body_line(line)
		except UnicodeDecodeError as e:
			raise ValueError(f"Invalid strindex file:\n{filepath}") from e

		if strindex.strings and strindex.strings[-1] is None:
			del strindex[-1]

		if not allow_empty and len(strindex) == 0:
			raise ValueError("The strindex file has no entries.")

		return strindex

	@contextmanager
	def get_strindex_stream(self, filepath: str | Path) -> Generator[io.TextIOWrapper, None, None]:
		filepath = Path(filepath)

		is_gzipped = False
		with filepath.open("rb") as f:
			if f.read(2) == b"\x1f\x8b":
				is_gzipped = True

		if not is_gzipped:
			with filepath.open("r", encoding="utf-8", newline=None) as f:
				yield f
			return

		if not tarfile.is_tarfile(filepath):
			with gzip.open(filepath, "rt", encoding="utf-8", newline=None) as f:
				yield f
			return

		with tarfile.open(filepath, "r:gz") as tar:
			tar_members = [member for member in tar.getmembers() if member.isfile()]
			tar_members_txt = [f for f in tar_members if Path(f.name).suffix == ".txt"]

			if len(tar_members_txt) != 1:
				raise ValueError(f"Expected exactly one .txt file in tar archive, found {len(tar_members_txt)}.")

			for member in tar_members:
				if Path(member.name).suffix != ".txt":
					self.external[member.name] = tar.extractfile(member).read()

			with io.TextIOWrapper(tar.extractfile(tar_members_txt[0]), encoding="utf-8", newline=None) as f:
				yield f
			return

	def dump_body_entry(self, i: int) -> str:
		match self.types[i]:
			case Strindex.Type.FIXED:
				pointer_str = (
					Strindex.FIXED_PREFIX + (Strindex.TOKEN_DELIMITER.join(f"{p or 0:08x}" for p in self.pointers[i]))
				)
			case Strindex.Type.DYNAMIC:
				pointer_str = (
					Strindex.DYNAMIC_PREFIX + CtrlEscape.escape(self.pointers[i][0]) + Strindex.TOKEN_DELIMITER +
					(("x" + str(len(self.pointers[i][1:]))) if all(self.pointers[i][1:]) else
					"".join((Strindex.DYNAMIC_TRUE if p else Strindex.DYNAMIC_FALSE) for p in self.pointers[i][1:]))
				)
			case _:
				raise ValueError(f"Invalid strindex type: {self.types[i]}")

		escaped_string = CtrlEscape.escape(self.strings[i])

		return (
			pointer_str + "\n" +
			(f"## {escaped_string}\n" if self.settings._references else "") +
			("#" if self.settings._comment else "") +
			(Strindex.EXTERNAL_PREFIX if escaped_string in self.external else Strindex.STRING_PREFIX) + escaped_string +
			("\n" if self.settings._minimal else "\n\n")
		)

	@Progress.global_step
	def write(self, filepath: str | Path) -> None:
		"""Save the strindex data to a file."""

		filepath = Path(filepath)

		HEADER_INFO = (
			"# For more information about how strindex files work, please refer to:\n"
			"# https://github.com/zWolfrost/strindex/blob/main/strindex_example.txt\n"
		)
		FIXED_INFO = (
			"# EXAMPLE OF REPLACEMENT INSTRUCTION:\n"
			f"# {Strindex.FIXED_PREFIX}"
			f"[pointer]{Strindex.TOKEN_DELIMITER}[pointer]{Strindex.TOKEN_DELIMITER}[...]\n"
			f"# {Strindex.STRING_PREFIX}replace the string that was previously provided here, with this one!\n\n"
		)
		DYNAMIC_INFO = (
			"# EXAMPLE OF REPLACEMENT INSTRUCTION:\n"
			f"# {Strindex.DYNAMIC_PREFIX}"
			f"replace this string...{Strindex.TOKEN_DELIMITER}[reallocate N pointers if [xN] OR [+/-] N times]\n"
			f"# {Strindex.STRING_PREFIX}...with this string!\n\n"
		)

		with filepath.open("w", encoding="utf-8", newline="\n") as f:
			if self.settings._raw is not None:
				f.write(self.settings._raw)
			elif self.settings._minimal:
				f.write(self.settings.toml_dumps())
			else:
				f.write(HEADER_INFO + "\n" + self.settings.toml_dumps() + "\n")
				if len(self) > 0:
					f.write(DYNAMIC_INFO if self.settings._dynamic else FIXED_INFO)

			f.writelines(self.dump_body_entry(i) for i in range(len(self)))

			f.seek(max(f.tell() - 1, 0))
			f.truncate()

		if self.settings._external:
			strings_set = set(self.strings)

			for ext_path, ext_data in self.external.items():
				if ext_path not in strings_set or ext_data is None:
					continue
				full_ext_path = filepath.parent / ext_path
				full_ext_path.parent.mkdir(parents=True, exist_ok=True)
				full_ext_path.write_bytes(ext_data)

	def export_csv(self, filepath: str | Path) -> None:
		"""Write the strindex data to a CSV file."""

		filepath = Path(filepath)

		with filepath.open("w", encoding="utf-8-sig", newline="") as f:
			writer = csv.writer(f)

			writer.writerows([
				["This CSV file was generated by strindex.", ""],
				[("Warning: Do not change the row order, or edit any lines in the Identification column, "
					"as doing so will prevent the merge_csv function from working properly.\n"
					"You may, however, add columns (e.g., for comments), delete rows, "
					"and, of course, edit lines in the Replacement column."), ""],
				["", ""],
				["Identification", "Replacement"],
				*zip(self.get_identifications(), self.strings, strict=True)
			])

	def merge_csv(self, filepath: str | Path) -> None:
		"""Merge the strindex data with a CSV file."""

		filepath = Path(filepath)

		self_ids = self.get_identifications()

		with filepath.open("r", encoding="utf-8-sig", newline="") as f:
			reader = csv.reader(f)

			header_ids = {"Identification": None, "Replacement": None}

			for row in reader:
				if all(title in row for title in header_ids):
					for title in header_ids:
						header_ids[title] = row.index(title)
					break
			else:
				raise ValueError(f"CSV file must contain the following headers: {', '.join(header_ids.keys())}")

			search_index = 0
			for row in reader:
				if csv_id := row[header_ids["Identification"]]:
					try:
						search_index = self_ids.index(csv_id, search_index)
					except ValueError:
						pass
					else:
						self.strings[search_index] = row[header_ids["Replacement"]]
						search_index += 1

	def fetch_external(self):
		for ext_path in self.external:
			if self.external[ext_path] is not None:
				continue

			for ext_root in (Path.cwd(), Path.cwd() / "external"):
				full_ext_path = ext_root / Path(ext_path)
				if full_ext_path.is_file():
					self.external[ext_path] = full_ext_path.read_bytes()
					break
			else:
				raise FileNotFoundError(f"External file not found:\n{ext_path}")


	def normalize_to_fixed(self, full_lst_offsets: list[int], full_lst_strings: list[str]):
		"""Convert dynamic strings to fixed strings and deletes them if necessary."""

		assert len(full_lst_strings) == len(full_lst_offsets), \
			"The full string and offset lists must be the same length."

		search_i = 0
		for i in range(len(self)):
			if self.types[i] == Strindex.Type.DYNAMIC:
				try:
					search_i = full_lst_strings.index(self.pointers[i][0], search_i)
					offsets = full_lst_offsets[search_i]
				except ValueError:
					pass
				else:
					if any(self.pointers[i][1:]):
						self.types[i] = Strindex.Type.FIXED
						if len(offsets) != len(self.pointers[i][1:]):
							Print.warning(
								f"The number of switches for string #{i}\n"
								f"doesn't match the number of pointers ({len(offsets)} != {len(self.pointers[i][1:])})"
							)
						self.pointers[i] = [p for p, s in zip(offsets, self.pointers[i][1:], strict=False) if s]
					search_i += 1

		for i in reversed(range(len(self))):
			if self.types[i] == Strindex.Type.DYNAMIC:
				Print.warning(f'String #{i+1} not found: "{self.strings[i]}"')
				del self[i]
			if self.strings[i] in self.external:
				self.strings[i] = self.external[self.strings[i]]


	def __len__(self) -> int:
		lst_lengths = (len(self.types), len(self.pointers), len(self.strings))

		assert len({length for length in lst_lengths if length > 0}) <= 1, (
			f"Types, pointers and strings lists are not the same length"
			f" ({len(self.types)} != {len(self.pointers)} != {len(self.strings)})."
		)

		return max(lst_lengths)

	def __delitem__(self, i: int):
		if self.types:
			del self.types[i]
		if self.pointers:
			del self.pointers[i]
		if self.strings:
			del self.strings[i]

	@Progress.global_step
	def __sub__(self, other: "Strindex") -> "Strindex":
		if not isinstance(other, Strindex):
			return NotImplemented

		strindex_1 = deepcopy(self)
		strindex_2 = other

		strindex_1_ids = strindex_1.get_identifications()
		strindex_2_ids = strindex_2.get_identifications()

		search_index = 0
		for i in range(len(strindex_2)):
			try:
				search_index = strindex_1_ids.index(strindex_2_ids[i], search_index)
			except ValueError:
				pass
			else:
				strindex_1.pointers[search_index] = []
				search_index += 1

		for i in reversed(range(len(strindex_1))):
			if not strindex_1.pointers[i]:
				del strindex_1[i]

		return strindex_1

	@Progress.global_step
	def __or__(self, other: "Strindex") -> "Strindex":
		if not isinstance(other, Strindex):
			return NotImplemented

		strindex_1 = deepcopy(self)
		strindex_2 = other

		strindex_1_ids = strindex_1.get_identifications()
		strindex_2_ids = strindex_2.get_identifications()

		search_index = 0
		for i in range(len(strindex_2)):
			try:
				search_index = strindex_1_ids.index(strindex_2_ids[i], search_index)
			except ValueError:
				pass
			else:
				strindex_1.strings[search_index] = strindex_2.strings[i]
				search_index += 1

		strindex_1.external.update(strindex_2.external)

		return strindex_1

	def __str__(self) -> str:
		MAX_ENTRIES = 10

		def dump_body_range(indexes: range) -> str:
			return "\n".join(self.dump_body_entry(i).replace("\n", "\t") for i in indexes)

		return str(self.settings) + "\n" + ((
			dump_body_range(range(3)) +
			(f"\n...{len(self) - 6} more...\n" if len(self) > MAX_ENTRIES else "") +
			dump_body_range(range(len(self) - 3, len(self)))
		) if len(self) > MAX_ENTRIES else dump_body_range(range(len(self))))


class FileBuffer(bytearray):
	"""A class to handle bytearrays with additional methods and shorthands focused on file manipulation."""

	cursor: int
	byte_length: int
	byte_order: str

	@classmethod
	@Progress.global_step
	def read(cls, filepath: str | Path) -> "FileBuffer":
		return cls(Path(filepath).read_bytes())

	@Progress.global_step
	def write(self, filepath: str | Path) -> int:
		return Path(filepath).write_bytes(self)

	def copy(self) -> "FileBuffer":
		return type(self)(self)

	# Algorithms
	@Progress.global_step
	def strings_find(
		self,
		sep: bytes = b"\x00",
		min_length: int = 1,
		ranges: list[range] | None = None
	) -> list[tuple[str, int, int]]:
		"""
		Return all strings in a bytearray, separated by a given separator.
		Skips strings that contain control characters and ones that are not valid UTF-8.
		Implemented in C for speed.
		"""

		return strings_find_fast(
			self,
			int(sep[0]),
			min_length,
			[(r.start, r.stop) for r in (ranges or [])]
		)

	@Progress.global_step
	def strings_search_ordered(
		self,
		search_lst: list[bytes],
		prefix: bytes = b"\x00",
		suffix: bytes = b"\x00"
	) -> list[int]:
		"""
		Return the index of the first occurrence of every search list string in a bytearray.
		Can only can work for search lists that are ordered by occurrence order.
		"""
		MAX_MISSES = 1000

		search_lst = [search.encode("utf-8") if isinstance(search, str) else search for search in search_lst]
		indices = []
		prefix_length = len(prefix)
		start_index = 0
		misses = 0
		for search_index in range(len(search_lst)):
			found_index = self.find(prefix + search_lst[search_index] + suffix, start_index)
			if found_index == -1:
				indices.append(None)
				misses += 1
				if misses > MAX_MISSES:
					raise ValueError(
						f"More than {MAX_MISSES} strings not found.\n"
						"Please make sure the search list is ordered by occurrence order\n"
						"and that the strings are present in the bytearray."
					)
				continue
			start_index = found_index + prefix_length + len(search_lst[search_index])
			indices.append(found_index + prefix_length)
		return indices

	@Progress.global_step
	def strings_search(
		self,
		search_lst: list[bytes],
		prefixes: list[bytes] | None = None,
		suffixes: list[bytes] | None = None
	) -> list[list[int]]:
		"""
		Return a list containing the indexes of each occurrence of every search list string in the bytearray.
		Uses Aho-Corasick algorithm.
		"""

		if not search_lst:
			return []

		if not prefixes:
			prefixes = [b""]
		if not suffixes:
			suffixes = [b""]

		combination_count = len(prefixes) * len(suffixes)

		if len(search_lst) * combination_count > 10**6:
			Print.warning("The search list is very large! This may take a bit to process...")

		search_lst_full: list[bytes] = []
		search_lst_indices: list[list[int]] = []
		for search_string in search_lst:
			search_string_lst = []
			for prefix in prefixes:
				for suffix in suffixes:
					search_lst_full.append(prefix + search_string + suffix)
					search_lst_indices.append(search_string_lst)

		Print.debug(f"Created search list with {len(search_lst)} x {combination_count} strings.")

		ac = BytesAhoCorasick(search_lst_full, implementation=Implementation.ContiguousNFA)

		for i, start, _ in ac.find_matches_as_indexes(self, overlapping=True):
			search_lst_indices[i].append(start + len(prefixes[(i % combination_count) // len(suffixes)]))

		return search_lst_indices[::combination_count]

	def binary_search(self) -> dict[str, list[tuple[int, int]]]:
		"""
		Return a list of tuples containing the start and end indexes
		of each binary file in the bytearray.
		"""

		def u(fmt: str, pos: int):
			return struct.unpack_from(fmt, self, pos)[0]

		def png(o: int):
			return self.find(b"IEND\xAE\x42\x60\x82", o + 8)

		def riff(form: bytes):
			def find_end(o: int):
				if self[o+8 : o+12] != form:
					return -1
				return o + 8 + u("<I", o + 4)
			return find_end

		def ogg(o: int):
			p, streams = o, set()
			while self[p:p + 4] == b"OggS":
				kind, serial, n = self[p + 5], u("<I", p + 14), self[p + 26]
				if kind & 2:
					streams.add(serial)
				p += 27 + n + sum(self[p + 27:p + 27 + n])
				if kind & 4:
					streams.discard(serial)
					if not streams:
						return p
			return -1

		def sfnt(o: int):
			count = u(">H", o + 4)
			if not 4 <= count <= 64:
				return -1
			end = 12 + count * 16
			for i in range(count):
				r = o + 12 + i * 16
				if not all(32 <= c < 127 for c in self[r:r + 4]):
					return -1
				end = max(end, u(">I", r + 8) + u(">I", r + 12))
			return o + min((end + 3) & ~3, len(self) - o)

		BINARY_SD = {
			"png": (b"\x89PNG\r\n\x1a\n", png),
			"webp": (b"RIFF", riff(b"WEBP")),
			"wav": (b"RIFF", riff(b"WAVE")),
			"ogg": (b"OggS", ogg),
			"avi": (b"RIFF", riff(b"AVI ")),
			"ttf": (b"\x00\x01\x00\x00", sfnt),
			"otf": (b"OTTO", sfnt),
		}

		binaries_found: dict[str, list[tuple[int, int]]] = {}

		for fmt, start_offset_lst, end_offset_func in zip(
			BINARY_SD.keys(),
			self.strings_search([BINARY_SD[fmt][0] for fmt in BINARY_SD]),
			[BINARY_SD[fmt][1] for fmt in BINARY_SD],
			strict=True
		):
			binaries_found[fmt] = []
			for start_offset in start_offset_lst:
				end_offset = end_offset_func(start_offset)
				if end_offset and start_offset < end_offset < len(self):
					binaries_found[fmt].append((start_offset, end_offset))

		return binaries_found

	# Shorthands
	def get(self, byte_length: int | None = None) -> bytes:
		if byte_length is None:
			byte_length = self.byte_length
		byte_slice = self[self.cursor:self.cursor + byte_length]
		self.cursor += byte_length
		return bytes(byte_slice)

	def put(self, value: bytes, byte_length: int | None = None) -> bytes:
		if not isinstance(value, bytes):
			value = bytes(value, "utf-8")
		if byte_length is None:
			byte_length = len(value)
		self[self.cursor:self.cursor + byte_length] = value
		self.cursor += byte_length
		return value

	def get_int(self, byte_length: int | None = None, byte_order: str | None = None) -> int:
		if byte_order is None:
			byte_order = self.byte_order
		return int.from_bytes(self.get(byte_length), byte_order)

	def put_int(self, value: int, byte_length: int | None = None, byte_order: str | None = None) -> bytes:
		if byte_length is None:
			byte_length = self.byte_length
		self[self.cursor:self.cursor + byte_length] = self.from_int(value, byte_length, byte_order)
		return self.get(byte_length)

	def from_int(self, value: int, byte_length: int | None = None, byte_order: str | None = None) -> bytes:
		if byte_length is None:
			byte_length = self.byte_length
		if byte_order is None:
			byte_order = self.byte_order
		return abs(value).to_bytes(byte_length, byte_order)

	def add_int(self, delta: int, byte_length: int | None = None, byte_order: str | None = None) -> bytes:
		if byte_length is None:
			byte_length = self.byte_length
		value = self.get_int(byte_length, byte_order)
		self.cursor -= byte_length
		return self.put_int(value + delta, byte_length, byte_order)

	def replace_string(self, replace: str | bytes, sep: bytes = b"\x00") -> bytes:
		try:
			original_length = self.index(sep, self.cursor) - self.cursor
		except ValueError:
			original_length = len(self) - self.cursor

		replace_bytes = replace.encode("utf-8") if isinstance(replace, str) else replace

		if len(replace_bytes) > original_length:
			Print.warning(
				f'Replace string "{replace}" at {hex(self.cursor)} is longer than the original string'
				f' ({len(replace_bytes)} > {original_length}); Truncating.'
			)
			replace_bytes = replace_bytes[:original_length]
		else:
			replace_bytes = replace_bytes.ljust(original_length, sep)

		self[self.cursor:self.cursor + original_length] = replace_bytes

	# Macros
	def create_pointers_macro(
		self,
		strindex: Strindex,
		original_bytes_from_offset: Callable[[int], bytes]
	) -> Strindex:
		original_bytes_lst: list[bytes] = []

		if strindex.settings._external:
			for binary_format, pointers in self.binary_search().items():
				for (start_offset, end_offset) in pointers:
					if original_bytes := original_bytes_from_offset(start_offset):
						filepath = f"./external/{start_offset:08x}.{binary_format}"
						original_bytes_lst.append(original_bytes)
						strindex.strings.append(filepath)
						strindex.external[filepath] = self[start_offset:end_offset]
		else:
			for string, start_offset, _ in self.strings_find(min_length=strindex.settings.min_length):
				if (
					(original_bytes := original_bytes_from_offset(start_offset))
					and strindex.settings.is_in_whitelist(string)
				):
					original_bytes_lst.append(original_bytes)
					strindex.strings.append(string)

		if not strindex.strings:
			raise ValueError("No strings/binaries found in the file.")

		strindex.pointers = self.strings_search(
			original_bytes_lst, strindex.settings.prefix_bytes, strindex.settings.suffix_bytes
		)

		for i in reversed(range(len(strindex))):
			strindex.pointers[i] = [p for p in strindex.pointers[i] if strindex.settings.is_in_any_range(p)]
			if not strindex.pointers[i]:
				del strindex[i]

		Print.debug(f"Found pointers for {len(strindex)} strings/binaries out of {len(original_bytes_lst)}.")

		return strindex

	def patch_pointers_macro(
		self,
		strindex: Strindex,
		original_bytes_from_offset: Callable[[int], bytes],
		replaced_bytes_from_offset: Callable[[int], bytes],
		data_from_string: Callable[[str], bytes]
	) -> bytearray:
		new_data = bytearray()

		update_dict = {
			"original_bytes": [],
			"replaced_bytes": [],
			"pointers": [],
			"switches": []
		}

		strindex_original, strindex_switches = strindex.get_type_pointers(Strindex.Type.DYNAMIC)
		strindex_dynamic_strings = strindex.get_type_strings(Strindex.Type.DYNAMIC)

		for i, offset in enumerate(self.strings_search_ordered(strindex_original)):
			if offset is None:
				Print.warning(f'String #{i+1} not found: "{strindex_original[i]}"')
				continue

			update_dict["original_bytes"].append(original_bytes_from_offset(offset))
			update_dict["replaced_bytes"].append(replaced_bytes_from_offset(len(new_data)))
			update_dict["switches"].append(strindex_switches[i])
			new_data += data_from_string(strindex.settings.patch_replace_string(strindex_dynamic_strings[i]))

		update_dict["pointers"] = self.strings_search(
			update_dict["original_bytes"], strindex.settings.prefix_bytes, strindex.settings.suffix_bytes
		)

		self.update_references(update_dict["pointers"], update_dict["replaced_bytes"], update_dict["switches"])

		update_dict = {
			"replaced_bytes": []
		}

		for string in strindex.get_type_strings(Strindex.Type.FIXED):
			update_dict["replaced_bytes"].append(replaced_bytes_from_offset(len(new_data)))
			if string in strindex.external:
				new_data += strindex.external[string]
			else:
				new_data += data_from_string(strindex.settings.patch_replace_string(string))

		self.update_references(strindex.get_type_pointers(Strindex.Type.FIXED), update_dict["replaced_bytes"])

		return new_data

	def update_references(
		self,
		lst_offsets: list[list[int]],
		lst_replaced_bytes: list[bytes],
		lst_switches: list[list[bool]] | None = None
	):
		if lst_switches is None:
			lst_switches = [[True] * len(pointer) for pointer in lst_offsets]

		for i, (offsets, replaced_bytes, switches) in enumerate(
			zip(lst_offsets, lst_replaced_bytes, lst_switches, strict=True)
		):
			if offsets:
				if len(offsets) != len(switches):
					Print.warning(
						f"The number of switches for string #{i}\n"
						f"doesn't match the number of pointers ({len(switches)} != {len(offsets)})"
					)
				for offset, switch in zip(offsets, switches, strict=False):
					if switch:
						self[offset:offset + self.byte_length] = replaced_bytes
			else:
				Print.warning(f"No pointers found for string #{i}")

	@property
	def hash(self) -> str:
		"""Return a CRC32 hash of the binary data."""
		return f"{zlib.crc32(self):08x}"

	@property
	def hash_backup_suffix(self) -> str:
		return "_" + self.hash + ".bak"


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


class ModuleProtocol(Protocol):
	SETTINGS: ModuleSettings
	"""Settings specific to this module."""
	create: Callable[[FileBuffer, Strindex], Strindex]
	"""Add strings & pointers to the strindex by extracting them from a file buffer (bytearray)."""
	patch: Callable[[FileBuffer, Strindex], FileBuffer]
	"""Patch a file buffer (bytearray) using the strings & pointers from the provided strindex."""
