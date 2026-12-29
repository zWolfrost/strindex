from strindex.file import FileBuffer
from strindex.strindex import Strindex
from strindex.utils import ModuleSettings, Print

SETTINGS = ModuleSettings(
	supports_dynamic=True,
	supports_external=True
)


def create(data: FileBuffer, strindex: Strindex) -> Strindex:
	for string, start_offset, _ in data.strings_find():
		strindex.pointers.append([start_offset])
		strindex.strings.append(string)

	Print.debug(f"Found {len(strindex)} strings.")

	return strindex


def patch(data: FileBuffer, strindex: Strindex) -> FileBuffer:
	strindex_original, _ = strindex.get_type_pointers(Strindex.Type.DYNAMIC)
	strindex.normalize_to_fixed([[p] for p in data.strings_search_ordered(strindex_original)], strindex_original)

	for string, offsets in zip(strindex.strings, strindex.pointers, strict=True):
		for offset in offsets:
			data.cursor = offset
			data.replace_string(string)

	return data
