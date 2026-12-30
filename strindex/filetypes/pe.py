# An huge thanks to Luigi Auriemma for his exestringz tool at https://aluigi.altervista.org/mytoolz.htm#exestringz
# and to n0p for his SectionDoubleP class at https://git.n0p.cc/SectionDoubleP.git
# Those two works provided the foundation for my implementation of PE file patching.

import pefile

from strindex.file import FileBuffer
from strindex.strindex import Strindex
from strindex.utils import ModuleSettings, Print

SETTINGS = ModuleSettings(
	magic_bytes=b"\x4d\x5a",
	default_byte_order="little",
	filter_after_create=False,
	supports_dynamic=True,
	supports_external=True,
)

SECTION_NAME = b".strdex"


class PEFileWrapper(pefile.PE):
	def __init__(self, data: bytearray):
		try:
			super().__init__(data=bytes(data), fast_load=True)
		except pefile.PEFormatError as e:
			raise ValueError("This PE file is invalid or corrupted.") from e

		if self.section_exists(SECTION_NAME):
			raise ValueError(
				f'This file contains a "{SECTION_NAME.decode("utf-8")}" section;\n'
				"It has likely already been patched once, and can't be patched again.",
			)

		if b"\0Cabinet.dll\0" in data:
			Print.warning(
				"This PE file is likely a self-extracting CAB file;\n"
				"You might want to extract the embedded files first.",
			)

		self.__data__ = bytearray(self.__data__)


	@staticmethod
	def _align_up(value: int, alignment: int) -> int:
		"""Round the value up to the next multiple of alignment (which must be a power of two)."""
		return (value + alignment - 1) & ~(alignment - 1)


	def get_next_section_rva(self) -> int:
		"""Return the RVA where a new PE section would start."""
		return self._align_up(self.OPTIONAL_HEADER.SizeOfImage, self.OPTIONAL_HEADER.SectionAlignment)

	def get_next_section_va(self) -> int:
		"""Return the VA where a new PE section would start."""
		return self.get_next_section_rva() + self.OPTIONAL_HEADER.ImageBase

	def get_va_from_offset(self, offset: int) -> int | None:
		"""Return the VA of the specified offset."""
		va = self.get_rva_from_offset(offset)
		return va + self.OPTIONAL_HEADER.ImageBase if va is not None else None


	def add_header_space(self) -> None:
		"""
		To make space for a new section header a buffer filled with nulls is added at the
		end of the headers. The buffer has the size of one file alignment.
		The data between the last section header and the end of the headers is copied to
		the new space (everything moved by the size of one file alignment).
		If any data directory entry points to the moved data the pointer is adjusted.
		"""

		data = b"\x00" * self.OPTIONAL_HEADER.FileAlignment

		# Adding the null buffer.
		self.__data__[self.OPTIONAL_HEADER.SizeOfHeaders:self.OPTIONAL_HEADER.SizeOfHeaders] = data

		section_table_offset = (
			self.DOS_HEADER.e_lfanew + 4 + self.FILE_HEADER.sizeof() + self.FILE_HEADER.SizeOfOptionalHeader
		)

		# Copying the data between the last section header and SizeOfHeaders to the newly allocated space.
		new_section_offset = section_table_offset + self.FILE_HEADER.NumberOfSections * 0x28
		data = self.get_data(new_section_offset, self.OPTIONAL_HEADER.SizeOfHeaders - new_section_offset)
		self.set_bytes_at_offset(new_section_offset + self.OPTIONAL_HEADER.FileAlignment, data)

		# Filling the space, from which the data was copied from, with NULLs.
		self.set_bytes_at_offset(new_section_offset, b"\x00" * self.OPTIONAL_HEADER.FileAlignment)

		data_directory_offset = section_table_offset - self.OPTIONAL_HEADER.NumberOfRvaAndSizes * 0x8

		# Checking data directories if anything points to the space between the last section header
		# and the former SizeOfHeaders. If that's the case the pointer is increased by FileAlignment.
		for data_offset in range(data_directory_offset, section_table_offset, 0x8):
			data_rva = self.get_dword_from_offset(data_offset)

			if new_section_offset <= data_rva < self.OPTIONAL_HEADER.SizeOfHeaders:
				self.set_dword_at_offset(data_offset, data_rva + self.OPTIONAL_HEADER.FileAlignment)

		# Adjusting the SizeOfHeaders value.
		self.set_dword_at_offset(
			self.OPTIONAL_HEADER.get_file_offset() + 0x3C,
			self.OPTIONAL_HEADER.SizeOfHeaders + self.OPTIONAL_HEADER.FileAlignment,
		)

		section_raw_address_offset = section_table_offset + 0x14

		# The raw addresses of the sections are adjusted.
		for section in self.sections:
			if section.PointerToRawData != 0:
				self.set_dword_at_offset(
					section_raw_address_offset,
					section.PointerToRawData + self.OPTIONAL_HEADER.FileAlignment,
				)

			section_raw_address_offset += 0x28

		# The SizeOfHeaders and the PointerToRawData of the sections are increased by FileAlignment.
		# This is untested! It might be necessary to reparse the pe file data again.
		self.OPTIONAL_HEADER.SizeOfHeaders += self.OPTIONAL_HEADER.FileAlignment

		for section in self.sections:
			if section.PointerToRawData:
				section.PointerToRawData += self.OPTIONAL_HEADER.FileAlignment


	def add_section(self, name: bytes, data: bytes, characteristics: int) -> None:
		"""
		Add the section, specified by the functions parameters, at the end of the section table.
		If the space to add an additional section header is insufficient, a buffer is inserted
		after SizeOfHeaders. Data between the last section header and the end of SizeOfHeaders
		is copied to +1 FileAlignment. Data directory entries pointing to this data are fixed.

		Tested with pefile 1.2.10-123 on 32bit PE executable files.
		An implementation to push a section header to the section table of a PE file.
		"""

		if self.FILE_HEADER.NumberOfSections != len(self.sections):
			raise ValueError(
				"The NumberOfSections specified in the file header "
				"and the size of the sections list of pefile don't match.",
			)

		if len(name) > 8:
			raise ValueError("The name is too long for a section.")

		if (len(data) % self.OPTIONAL_HEADER.FileAlignment) != 0:
			# Padding the data of the section.
			data += b"\x00" * (self.OPTIONAL_HEADER.FileAlignment - (len(data) % self.OPTIONAL_HEADER.FileAlignment))

		section_table_offset = (
			self.DOS_HEADER.e_lfanew + 4 + self.FILE_HEADER.sizeof() + self.FILE_HEADER.SizeOfOptionalHeader
		)

		# If the new section header exceeds the SizeOfHeaders there won't be enough space
		# for an additional section header. Besides that it's checked if the 0x28 bytes
		# (size of one section header) after the last current section header are filled
		# with nulls / are free to use.
		slot_offset = section_table_offset + self.FILE_HEADER.NumberOfSections * 0x28
		if (
			self.OPTIONAL_HEADER.SizeOfHeaders < slot_offset + 0x28 or
			any(self.__data__[slot_offset:slot_offset + 0x28])
		):
			if (
				self.OPTIONAL_HEADER.SizeOfHeaders + self.OPTIONAL_HEADER.FileAlignment <=
				min(s.VirtualAddress for s in self.sections)
			):
				Print.debug("Not enough space for a new section header; adding space.")
				self.add_header_space()
			else:
				raise ValueError("No more space can be added for the section header.")

		# The new section goes after everything else in the file (including any overlay),
		# so existing appended data doesn't shift.
		raw_address = self._align_up(len(self.__data__), self.OPTIONAL_HEADER.FileAlignment)
		self.__data__.extend(b"\x00" * (raw_address - len(self.__data__)))
		self.__data__.extend(data)

		# The security directory is cleared to avoid issues with signature verification.
		security = self.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
		security.VirtualAddress = 0
		security.Size = 0

		# Manually writing the data of the section header to the file.
		self.set_bytes_at_offset(slot_offset, name)
		self.set_dword_at_offset(slot_offset + 0x08, len(data))
		self.set_dword_at_offset(slot_offset + 0x0C, self.get_next_section_rva())
		self.set_dword_at_offset(slot_offset + 0x10, len(data))
		self.set_dword_at_offset(slot_offset + 0x14, raw_address)
		self.set_dword_at_offset(slot_offset + 0x18, 0x00000000)
		self.set_dword_at_offset(slot_offset + 0x1C, 0x00000000)
		self.set_word_at_offset( slot_offset + 0x20, 0x0000)
		self.set_word_at_offset( slot_offset + 0x22, 0x0000)
		self.set_dword_at_offset(slot_offset + 0x24, characteristics)

		self.FILE_HEADER.NumberOfSections += 1

		# Parsing the section table of the file again to add the new section to the sections list of pefile.
		self.parse_sections(section_table_offset)

		# SizeOfImage = ((VirtualAddress + VirtualSize) of the new last section)
		self.OPTIONAL_HEADER.SizeOfImage = self._align_up(
			self.sections[-1].VirtualAddress + self.sections[-1].Misc_VirtualSize,
			self.OPTIONAL_HEADER.SectionAlignment,
		)

		self.OPTIONAL_HEADER.SizeOfCode = 0
		self.OPTIONAL_HEADER.SizeOfInitializedData = 0
		self.OPTIONAL_HEADER.SizeOfUninitializedData = 0

		# Recalculating the sizes by iterating over every section and checking if
		# the appropriate characteristics are set.
		for section in self.sections:
			if section.Characteristics & 0x00000020:
				# Section contains code.
				self.OPTIONAL_HEADER.SizeOfCode += section.SizeOfRawData
			if section.Characteristics & 0x00000040:
				# Section contains initialized data.
				self.OPTIONAL_HEADER.SizeOfInitializedData += section.SizeOfRawData
			if section.Characteristics & 0x00000080:
				# Section contains uninitialized data.
				self.OPTIONAL_HEADER.SizeOfUninitializedData += section.SizeOfRawData


	def section_exists(self, section_name: bytes) -> bool:
		"""Check if a section with the specified name exists."""
		return any(sect.Name == section_name.ljust(8, b"\x00") for sect in self.sections)

	def get_section_range(self, section_name: bytes) -> range | None:
		"""Return the start and end offset of the specified section."""
		for sect in self.sections:
			if sect.Name == section_name.ljust(8, b"\x00"):
				return range(sect.PointerToRawData, sect.PointerToRawData + sect.SizeOfRawData)
		return None


	@property
	def byte_length(self) -> int:
		"""Return the byte length of the PE file."""
		return 4 if self.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE else 8


def create(data: FileBuffer, strindex: Strindex) -> Strindex:
	pe = PEFileWrapper(data)
	data.byte_length = pe.byte_length

	return data.create_pointers_macro(
		strindex,
		lambda offset: data.from_int(pe.get_va_from_offset(offset)),
	)


def patch(data: FileBuffer, strindex: Strindex) -> FileBuffer:
	"""
	Patch the PE file by adding a new section to the PE file, containing the new data.
	The pointers are changed to reference the new data RVAs'.
	"""

	pe = PEFileWrapper(data)
	data.byte_length = pe.byte_length

	STRDEX_SECTION_BASE_VA = pe.get_next_section_va()

	new_data = data.patch_pointers_macro(
		strindex,
		lambda offset: data.from_int(pe.get_va_from_offset(offset)),
		lambda offset: data.from_int(STRDEX_SECTION_BASE_VA + offset),
		lambda string: string.encode("utf-8") + b"\x00",
	)

	pe.__data__ = bytearray(data)
	pe.add_section(name=SECTION_NAME, data=new_data, characteristics=0xF0000040)

	return FileBuffer(pe.write())
