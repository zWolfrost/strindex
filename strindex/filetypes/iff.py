# For more information on the IFF file format, see
# https://github.com/panzi/cook-serve-hoomans/blob/master/fileformat.md

from strindex.file import FileBuffer
from strindex.strindex import Strindex
from strindex.utils import ModuleSettings

SETTINGS = ModuleSettings(
	magic_bytes=b"FORM",
	default_byte_length=4,
	default_byte_order="little",
	filter_after_create=False,
	supports_dynamic=True,
	supports_external=True,
)


def get_last_chunk_pointer(data: FileBuffer) -> int:
	data.cursor = 12
	while data.cursor < len(data):
		size = data.get_int()
		if size != 0:
			prev_offset = data.cursor - 4
		data.cursor += size + 4
	return prev_offset


def create(data: FileBuffer, strindex: Strindex) -> Strindex:
	return data.create_pointers_macro(
		strindex, (
			data.from_int if strindex.settings._external
			else (lambda offset: data.from_int(offset - data.byte_length))
		),
	)


def patch(data: FileBuffer, strindex: Strindex) -> FileBuffer:
	"""
	Patch the IFF file by increasing both
	the "FORM" chunk size and the last chunk size to fit the new data.
	The data is thus contained in the last chunk of the file,
	to avoid having to change the pointers of the other chunks as well.
	The pointers are changed to reference the new data.
	This works fine with gamemaker "data.win" files,
	and might also work with IFF files in general, but I haven't tested it.
	"""

	new_data = data.patch_pointers_macro(
		strindex,
		lambda offset: data.from_int(offset - data.byte_length),
		lambda offset: data.from_int(len(data) + offset),
		lambda string: data.from_int(len(string.encode("utf-8"))) + string.encode("utf-8") + b"\x00",
	)

	data.cursor = 4
	data.add_int(len(new_data))
	data.cursor = get_last_chunk_pointer(data)
	data.add_int(len(new_data))

	data += new_data

	return data
