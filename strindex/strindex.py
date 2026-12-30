import csv
import dataclasses
import gzip
import io
import re
import tarfile
import tomllib
from collections.abc import Generator
from contextlib import contextmanager
from copy import deepcopy
from enum import IntEnum
from json import JSONEncoder
from pathlib import Path
from typing import ClassVar

from strindex.utils import CtrlEscape, Print, Progress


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
		"Whether to create a strindex file that contains embedded\n"
		"binary data (e.g., images, audio) instead of strings,\n"
		"and write the data to external files\nin a folder next to the strindex file."})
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

	filepath: Path | None = None


	def __init__(self):
		self.settings = StrindexSettings()

		self.types = []
		self.pointers = []
		self.strings = []

		self.external = {}

		self.filepath = None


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

	EXTERNAL_DIR = "external"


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
						else [s == Strindex.DYNAMIC_TRUE for s in switches if s]),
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
	def read(cls, filepath: str | Path, *, allow_empty: bool = False) -> "Strindex":
		"""Parse a strindex file and returns a Strindex object with the data."""

		filepath = Path(filepath)

		strindex = cls()
		strindex.filepath = filepath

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

			tar_members.remove(tar_members_txt[0])

			for member in tar_members:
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
				full_ext_path = filepath.parent / Strindex.EXTERNAL_DIR / ext_path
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
					"as doing so will prevent the import_csv function from working properly.\n"
					"You may, however, add columns (e.g., for comments), delete rows, "
					"and, of course, edit lines in the Replacement column."), ""],
				["", ""],
				["Identification", "Replacement"],
				*zip(self.get_identifications(), self.strings, strict=True),
			])

	def import_csv(self, filepath: str | Path) -> None:
		"""Import the strindex data from a CSV file."""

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
						next_index = self_ids.index(csv_id, search_index)
					except ValueError:
						continue
					del self[search_index:next_index]
					del self_ids[search_index:next_index]
					self.strings[search_index] = row[header_ids["Replacement"]]
					search_index += 1

	def fetch_external(self):
		possible_paths: list[Path] = [Path.cwd()]

		if self.filepath is not None:
			possible_paths.insert(0, self.filepath.parent)

		possible_paths = [item for path in possible_paths for item in (path, path / Strindex.EXTERNAL_DIR)]

		for ext_path in self.external:
			if self.external[ext_path] is not None:
				continue

			for ext_root in possible_paths:
				full_ext_path = ext_root / ext_path
				if full_ext_path.is_file():
					self.external[ext_path] = full_ext_path.read_bytes()
					break
			else:
				raise FileNotFoundError(f"External file not found:\n{ext_path}")

		if self.external:
			Print.info(f"Fetched {len(self.external)} external files.")

	def normalize_to_fixed(self, offsets_full_lst: list[int], strings_full_lst: list[str]):
		"""Convert dynamic strings to fixed strings and deletes them if necessary."""

		assert len(strings_full_lst) == len(offsets_full_lst), \
			"The full string and offset lists must be the same length."

		search_i = 0
		for i in range(len(self)):
			if self.types[i] == Strindex.Type.DYNAMIC:
				try:
					search_i = strings_full_lst.index(self.pointers[i][0], search_i)
					offsets = offsets_full_lst[search_i]
				except ValueError:
					continue

				if any(self.pointers[i][1:]):
					self.types[i] = Strindex.Type.FIXED
					if len(offsets) != len(self.pointers[i][1:]):
						Print.warning(
							f"The number of switches for string #{i}\n"
							f"doesn't match the number of pointers ({len(offsets)} != {len(self.pointers[i][1:])})",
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
		length_lst = (len(self.types), len(self.pointers), len(self.strings))

		assert len({length for length in length_lst if length > 0}) <= 1, (
			f"Types, pointers and strings lists are not the same length"
			f" ({len(self.types)} != {len(self.pointers)} != {len(self.strings)})."
		)

		return max(length_lst)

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
				continue
			strindex_1.types[search_index] = None
			search_index += 1

		for i in reversed(range(len(strindex_1))):
			if strindex_1.types[i] is None:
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
				continue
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
