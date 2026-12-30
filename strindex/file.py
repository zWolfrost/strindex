import struct
import zlib
from collections.abc import Callable
from pathlib import Path

from ahocorasick_rs import BytesAhoCorasick, Implementation

from strindex.strindex import Strindex
from strindex.strings_find_fast import strings_find_fast
from strindex.utils import Print, Progress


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
		ranges: list[range] | None = None,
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
			[(r.start, r.stop) for r in (ranges or [])],
		)

	@Progress.global_step
	def strings_search_ordered(
		self,
		search_lst: list[bytes],
		prefix: bytes = b"\x00",
		suffix: bytes = b"\x00",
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
						"and that the strings are present in the bytearray.",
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
		suffixes: list[bytes] | None = None,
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

	def binaries_search(self) -> list[tuple[str, list[tuple[int, int]]]]:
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
				if self[o + 8:o + 12] != form:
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

		BINARY_REGISTRY = {
			"png": (b"\x89PNG\r\n\x1a\n", png),
			"webp": (b"RIFF", riff(b"WEBP")),
			"wav": (b"RIFF", riff(b"WAVE")),
			"ogg": (b"OggS", ogg),
			"avi": (b"RIFF", riff(b"AVI ")),
			"ttf": (b"\x00\x01\x00\x00", sfnt),
			"otf": (b"OTTO", sfnt),
			"win": (b"FORM", riff(b"GEN8")),
		}

		binaries_found: dict[str, list[tuple[int, int]]] = {}

		for fmt, start_offset_lst, end_offset_func in zip(
			BINARY_REGISTRY.keys(),
			self.strings_search([BINARY_REGISTRY[fmt][0] for fmt in BINARY_REGISTRY]),
			[BINARY_REGISTRY[fmt][1] for fmt in BINARY_REGISTRY],
			strict=True,
		):
			binaries_found[fmt] = []
			for start_offset in start_offset_lst:
				end_offset = end_offset_func(start_offset)
				if end_offset and start_offset < end_offset < len(self):
					binaries_found[fmt].append((start_offset, end_offset))

		return binaries_found.items()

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
				f'Replace string "{replace}" at {hex(self.cursor)}\n'
				f'is longer than the original string ({len(replace_bytes)} > {original_length}); Truncating.',
			)
			replace_bytes = replace_bytes[:original_length]
		else:
			replace_bytes = replace_bytes.ljust(original_length, sep)

		self[self.cursor:self.cursor + original_length] = replace_bytes

	# Macros
	def create_pointers_macro(
		self,
		strindex: Strindex,
		original_bytes_from_offset: Callable[[int], bytes],
	) -> Strindex:
		original_bytes_lst: list[bytes] = []

		if strindex.settings._external:
			for binary_format, pointers in self.binaries_search():
				for (start_offset, end_offset) in pointers:
					if original_bytes := original_bytes_from_offset(start_offset):
						filepath = f"{start_offset:08x}.{binary_format}"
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
			original_bytes_lst, strindex.settings.prefix_bytes, strindex.settings.suffix_bytes,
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
		data_from_string: Callable[[str], bytes],
	) -> bytearray:
		new_data = bytearray()

		update_dict = {
			"original_bytes": [],
			"replaced_bytes": [],
			"pointers": [],
			"switches": [],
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
			update_dict["original_bytes"], strindex.settings.prefix_bytes, strindex.settings.suffix_bytes,
		)

		self.update_references(update_dict["pointers"], update_dict["replaced_bytes"], update_dict["switches"])

		update_dict = {
			"replaced_bytes": [],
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
		offsets_lst: list[list[int]],
		replaced_bytes_lst: list[bytes],
		switches_lst: list[list[bool]] | None = None,
	):
		if switches_lst is None:
			switches_lst = [[True] * len(pointer) for pointer in offsets_lst]

		for i, (offsets, replaced_bytes, switches) in enumerate(
			zip(offsets_lst, replaced_bytes_lst, switches_lst, strict=True),
		):
			if offsets:
				if len(offsets) != len(switches):
					Print.warning(
						f"The number of switches for string #{i}\n"
						f"doesn't match the number of pointers ({len(switches)} != {len(offsets)})",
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
