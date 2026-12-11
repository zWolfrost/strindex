import argparse
import subprocess
import sys
from pathlib import Path

import strindex
from strindex.filetypes import ModuleWrapper
from strindex.utils import FileBuffer, Print, Progress, Strindex, StrindexSettings


def append_to_name(filepath: Path, suffix: str) -> Path:
	return filepath.with_name(filepath.name + suffix)

def append_to_stem(filepath: Path, suffix: str) -> Path:
	return filepath.with_name(filepath.stem + suffix + filepath.suffix)


def create(
	binary_filepath: str | Path,
	strindex_filepath: str | Path | None,
	settings: StrindexSettings
) -> str:
	"""
	Create a list of string replacement instructions (a strindex file)
	extracting them from a binary file.
	"""

	Progress.init_global_instance(4)

	binary_filepath = Path(binary_filepath)
	strindex_filepath = (
		append_to_name(binary_filepath, "_strindex.txt")
		if strindex_filepath is None
		else Path(strindex_filepath)
	)

	data = FileBuffer.read(binary_filepath)

	strindex = ModuleWrapper.detect_from_data(data).create(data, settings)

	strindex.write(strindex_filepath)

	return Print.success(f"Successfully created strindex file at\n{strindex_filepath}")


def patch(
	binary_filepath: str | Path,
	strindex_filepath: str | Path,
	binary_patched_filepath: str | Path | None
) -> str:
	"""
	Patch a binary file using a strindex, or, in other words,
	replace strings in the file following the strindex instructions.
	"""

	Progress.init_global_instance(6)

	binary_filepath = Path(binary_filepath)
	strindex_filepath = Path(strindex_filepath)

	data = FileBuffer.read(binary_filepath)
	strindex = Strindex.read(strindex_filepath)

	backup_filepath = append_to_name(binary_filepath, data.hash_backup_suffix)

	if backup_filepath.exists():
		Print.info("Detected backup file, patching that one instead.")
		data = FileBuffer.read(backup_filepath)
	else:
		Progress.global_instance()

	data = ModuleWrapper.detect_from_data(data).patch(data, strindex)

	if binary_patched_filepath is None:
		backup_filepath = backup_filepath if backup_filepath.exists() else binary_filepath
		backup_filepath.replace(append_to_name(binary_filepath, data.hash_backup_suffix))
		binary_patched_filepath = binary_filepath
	else:
		binary_patched_filepath = Path(binary_patched_filepath)

	data.write(binary_patched_filepath)

	return Print.success("File was patched successfully.")


def unpatch(binary_filepath: str | Path) -> str:
	"""
	Unpatch a binary file that was patched with a strindex,
	using the backup file that's created by default.
	"""

	Progress.init_global_instance(1)

	binary_filepath = Path(binary_filepath)

	backup_filepath = append_to_name(binary_filepath, FileBuffer.read(binary_filepath).hash_backup_suffix)

	if not backup_filepath.exists():
		raise FileNotFoundError("No backup file was found to restore from.")

	backup_filepath.replace(binary_filepath)

	return Print.success("File was restored from backup successfully.")


def update(
	binary_filepath: str | Path,
	strindex_filepath: str | Path,
	strindex_updated_filepath: str | Path | None,
	convert_type: Strindex.Type | None = None
) -> str:
	"""
	Update a strindex file pointers'
	with another version of a binary file.
	"""

	Progress.init_global_instance(6)

	binary_filepath = Path(binary_filepath)
	strindex_filepath = Path(strindex_filepath)
	strindex_updated_filepath = (
		append_to_stem(strindex_filepath, "_updated")
		if strindex_updated_filepath is None
		else Path(strindex_updated_filepath)
	)

	data = FileBuffer.read(binary_filepath)
	strindex = Strindex.read(strindex_filepath)

	backup_filepath = append_to_name(binary_filepath, data.hash_backup_suffix)

	if backup_filepath.exists():
		Print.info("Detected backup file, updating using that one instead.")
		data = FileBuffer.read(backup_filepath)
	else:
		Progress.global_instance()

	strindex_updated = ModuleWrapper.detect_from_data(data).create(data, strindex.settings)

	no_pointers_count = 0
	search_index = 0
	for i in range(strindex.count):
		try:
			if strindex.types[i] == Strindex.Type.FIXED:
				search_index = strindex_updated.pointers.index(strindex.pointers[i], search_index)
			if strindex.types[i] == Strindex.Type.DYNAMIC:
				search_index = strindex_updated.strings.index(strindex.pointers[i][0], search_index)
		except ValueError:
			strindex.pointers[i] = [] if strindex.types[i] == Strindex.Type.FIXED else strindex.pointers[i][:1]
			no_pointers_count += 1
		else:
			strindex.pointers[i] = strindex_updated.pointers[search_index]

			if convert_type:
				strindex.types[i] = convert_type

			if strindex.types[i] == Strindex.Type.DYNAMIC:
				strindex.pointers[i].insert(0, strindex_updated.strings[search_index])

			search_index += 1

	if no_pointers_count > 0:
		Print.warning(
			f"{no_pointers_count} strings could not be found and therefore\n"
			"will have no pointers in the updated strindex file."
		)
	else:
		Print.info("All strings were found and updated successfully.")

	Progress.global_instance()

	strindex.write(strindex_updated_filepath)

	return Print.success(f"Created updated strindex at\n{strindex_updated_filepath}")


def infer(binary_filepath: str | Path, strindex_filepath: str | Path) -> str:
	"""
	Infer the most suitable values for
	"prefix_bytes", "suffix_bytes" and "range"
	given a strindex, using heuristics.
	"""

	Progress.init_global_instance(5)

	binary_filepath = Path(binary_filepath)
	strindex_filepath = Path(strindex_filepath)

	infer_output = ""

	def flat_list(lst: list[list[int]]) -> list[int]:
		return [x for xs in lst for x in xs]

	MIN_AFFIXES_OCCURRENCE_RATIO = 1/20
	MAX_AFFIXES_COUNT = 8
	MAX_AFFIXES_LENGTH = 8

	data = FileBuffer.read(binary_filepath)

	strindex = Strindex.read(strindex_filepath)

	STRINDEX_FIXED_POINTERS = flat_list(strindex.get_type_pointers(Strindex.Type.FIXED))

	def infer_affixes(start_fun, end_fun):
		nonlocal infer_output

		got_any = False

		affixes = {}
		length = 1
		while length <= MAX_AFFIXES_LENGTH:
			for offsets in STRINDEX_FIXED_POINTERS:
				affix = bytes(data[start_fun(offsets, length) : end_fun(offsets, length)])
				affixes[affix] = affixes.get(affix, 0) + 1

			for affix, count in list(affixes.items()):
				if count / len(STRINDEX_FIXED_POINTERS) < MIN_AFFIXES_OCCURRENCE_RATIO:
					del affixes[affix]

			if not 0 < len(affixes) < MAX_AFFIXES_COUNT:
				break

			got_any = True
			infer_output += f"Length {length*2:02}: " + ", ".join(a.hex() for a in sorted(affixes)) + "\n"

			affixes.clear()
			length += 1

		return got_any

	if STRINDEX_FIXED_POINTERS:
		infer_output += "[PREFIXES]\n"
		if not infer_affixes(lambda offset, length: offset - length, lambda offset, _: offset):
			infer_output += "No suitable prefixes found.\n"

		infer_output += "\n[SUFFIXES]\n"
		if not infer_affixes(lambda offset, _: offset + 4, lambda offset, length: offset + 4 + length):
			infer_output += "No suitable suffixes found.\n"

		infer_output += f"\n[NARROWEST RANGE]\n{min(STRINDEX_FIXED_POINTERS):08x}:{max(STRINDEX_FIXED_POINTERS):08x}"

	Progress.global_instance()
	Print.info("")

	return Print.info(infer_output)


def filter(strindex_filepath: str | Path, strindex_filtered_filepath: str | Path | None) -> str:
	"""
	Filter a strindex by detected language, wordlist or length.
	Those can be specified in the strindex settings.
	"""

	Progress.init_global_instance(4)

	strindex_filepath = Path(strindex_filepath)
	strindex_filtered_filepath = (
		append_to_stem(strindex_filepath, "_filtered")
		if strindex_filtered_filepath is None
		else Path(strindex_filtered_filepath)
	)

	strindex = Strindex.read(strindex_filepath)
	initial_count = strindex.count

	if strindex.settings.source_language:
		try:
			from lingua import IsoCode639_1, LanguageDetectorBuilder
		except ImportError:
			if "__compiled__" in globals():
				Print.warning("Filtering by language is not supported in compiled builds.")
			else:
				raise ImportError(
					'Please install the "lingua" package (pip install lingua-language-detector) to filter by language.'
				) from None

		ALL_LANGUAGES = [code for code in vars(IsoCode639_1).values() if isinstance(code, IsoCode639_1)]
		SETTINGS_LANGUAGES = [IsoCode639_1.from_str(code.upper()) for code in strindex.settings.among_languages or []]

		detector = LanguageDetectorBuilder.from_iso_codes_639_1(*(SETTINGS_LANGUAGES or ALL_LANGUAGES)).build()

	Progress.global_instance()

	def is_source_language(string: str) -> bool:
		string_clean = strindex.settings.clean_string(string)
		confidence = detector.compute_language_confidence_values(string_clean)[0]
		isocode_639_1 = IsoCode639_1.from_str(strindex.settings.source_language.upper())
		return confidence.language.iso_code_639_1 == isocode_639_1 and confidence.value > 0.5

	for i, string in reversed(list(enumerate(strindex.get_overwrite_or_original()))):
		if (
			(len(string.encode("utf-8")) < strindex.settings.min_length) or
			(not strindex.settings.is_in_whitelist(string)) or
			(strindex.settings.source_language and not is_source_language(string))
		):
			strindex.delete_index(i)

	Progress.global_instance()

	strindex.write(strindex_filtered_filepath)

	return Print.success(
		f"Created strindex file with {strindex.count} strings out of {initial_count} at\n"
		f"{strindex_filtered_filepath}"
	)


def diff(
	strindex_1_filepath: str | Path,
	strindex_2_filepath: str | Path,
	strindex_diff_filepath: str | Path | None
) -> str:
	"""
	Subtract (remove) the entries of the first strindex file
	that are also present in the second strindex file.
	"""

	Progress.init_global_instance(4)

	strindex_1_filepath = Path(strindex_1_filepath)
	strindex_2_filepath = Path(strindex_2_filepath)
	strindex_diff_filepath = (
		append_to_stem(strindex_1_filepath, "_diff")
		if strindex_diff_filepath is None
		else Path(strindex_diff_filepath)
	)

	strindex_1 = Strindex.read(strindex_1_filepath)
	strindex_2 = Strindex.read(strindex_2_filepath)

	initial_count = strindex_1.count

	strindex_1_ids = strindex_1.get_identifications()
	strindex_2_ids = strindex_2.get_identifications()

	search_index = 0
	for i in range(strindex_2.count):
		try:
			search_index = strindex_1_ids.index(strindex_2_ids[i], search_index)
		except ValueError:
			pass
		else:
			strindex_1.pointers[search_index] = []
			search_index += 1

	for i in reversed(range(strindex_1.count)):
		if not strindex_1.pointers[i]:
			strindex_1.delete_index(i)

	Progress.global_instance()

	strindex_1.write(strindex_diff_filepath)

	return Print.success(
		f"Created diff strindex file with {strindex_1.count} strings out of {initial_count} at\n"
		f"{strindex_diff_filepath}"
	)


def merge(
	strindex_1_filepath: str | Path,
	strindex_2_filepath: str | Path,
	strindex_merged_filepath: str | Path | None
) -> str:
	"""
	Merge the first strindex file *into* the second one,
	overriding the entries of the second strindex file
	with the entries of the first one.
	"""

	Progress.init_global_instance(4)

	strindex_1_filepath = Path(strindex_1_filepath)
	strindex_2_filepath = Path(strindex_2_filepath)
	strindex_merged_filepath = (
		append_to_stem(strindex_2_filepath, "_merged")
		if strindex_merged_filepath is None
		else Path(strindex_merged_filepath)
	)

	strindex_1 = Strindex.read(strindex_1_filepath)
	strindex_2 = Strindex.read(strindex_2_filepath)

	strindex_1_ids = strindex_1.get_identifications()
	strindex_2_ids = strindex_2.get_identifications()

	merged_entries = 0
	search_index = 0
	for i in range(strindex_1.count):
		try:
			search_index = strindex_2_ids.index(strindex_1_ids[i], search_index)
		except ValueError:
			pass
		else:
			strindex_2.strings[search_index] = strindex_1.strings[i]
			search_index += 1
			merged_entries += 1

	Progress.global_instance()

	strindex_2.write(strindex_merged_filepath)

	return Print.success(
		f"Created merged strindex file with {merged_entries} entries merged out of {strindex_1.count} at\n"
		f"{strindex_merged_filepath}"
	)


def spellcheck(strindex_filepath: str | Path, strindex_spellcheck_filepath: str | Path | None) -> str:
	"""
	Spellcheck a strindex, and write the results to a file.
	The target language can be specified in the strindex settings.
	"""
	strindex_filepath = Path(strindex_filepath)
	strindex_spellcheck_filepath = (
		append_to_stem(strindex_filepath, "_spellcheck")
		if strindex_spellcheck_filepath is None
		else Path(strindex_spellcheck_filepath)
	)

	try:
		from language_tool_python import LanguageTool
	except ImportError:
		raise ImportError(
			'Please install the "language-tool-python" package (pip install language-tool-python) to use this feature.'
		) from None

	strindex = Strindex.read(strindex_filepath)

	if not strindex.settings.target_language:
		raise ValueError(
			'Please specify the target language to spellcheck in the strindex file header ("target_language").'
		)

	lang = LanguageTool(strindex.settings.target_language)
	Print.debug("Created language tool.")

	Progress.init_global_instance(strindex.count, 1)

	with strindex_spellcheck_filepath.open("w", encoding="utf-8", newline="\n") as f:
		for i, string in enumerate(strindex.strings, start=1):
			Progress.global_instance(i)
			string_clean = strindex.settings.clean_string(string)
			f.writelines("\n".join(str(error).split("\n")[-3:]) + "\n" for error in lang.check(string_clean))

	return Print.success(f"Created spellcheck file at\n{strindex_spellcheck_filepath}")


def gui() -> None:
	"""
	Open strindex in GUI mode.
	"""

	try:
		from strindex.gui import MainStrindexGUI
	except ModuleNotFoundError:
		raise ImportError(
			'Please install the "PySide6" package (pip install pyside6) to use this feature.'
		) from None

	MainStrindexGUI().exec_and_exit()



def help_whitelist():
	prnt = Print.info("Available whitelist character sets:\n", end="")
	for key, value in StrindexSettings.CHARACTER_SETS.items():
		prnt += Print.info(f'\n"{key}":', end="")
		if key == "_default":
			prnt += Print.info(" (enabled by default)", end="")
		prnt += Print.debug(f"\n{repr(value)[1:-1]}\n", end="")
	return prnt


def get_parser() -> argparse.ArgumentParser:
	ACTIONS = (create, patch, unpatch, infer, update, filter, diff, merge, spellcheck, gui)

	parser = argparse.ArgumentParser(
		prog="strindex",
		exit_on_error=False,
		formatter_class=argparse.RawTextHelpFormatter
	)

	parser.description = (
		strindex.__description__ + "\n\n" +
		"\033[1m\033[34mactions:\033[0m\n" +
		"\n".join(
			(f"  \033[1m\033[36m{action.__name__: <12}\033[0m"
			+ action.__doc__.strip().replace("\n", "\n" + " "*16).replace("\t", ""))
			for action in ACTIONS
		) +
		"\n\n  Strindex files compressed with gzip are also supported, for all actions."
	)

	parser.add_argument("action", type=str, nargs=argparse.OPTIONAL, choices=[a.__name__ for a in ACTIONS],
		help="Action to perform.")
	parser.add_argument("files", type=Path, nargs=argparse.ZERO_OR_MORE,
		help="One or more binary/strindex files to pass to the action.")
	parser.add_argument("-o", "--output", type=Path,
		help="Output file path.\nIf not specified, a default one will be used.")
	parser.add_argument("-q", "--quiet", action="store_true",
		help="Suppress all output except for errors.")
	parser.add_argument("-v", "--verbose", action="store_true",
		help="Print full error messages.")
	parser.add_argument("--version", action="version", version=strindex.__version__,
		help="Show the version of strindex and exit.")

	write_parser = parser.add_argument_group("[create] exclusive writing options")
	write_parser.add_argument("-D", "--dynamic", action="store_true",
		help=StrindexSettings.get_doc("_dynamic"))
	write_parser.add_argument("-R", "--references", action="store_true",
		help=StrindexSettings.get_doc("_references"))
	write_parser.add_argument("-M", "--minimal", action="store_true",
		help=StrindexSettings.get_doc("_minimal"))
	write_parser.add_argument("-C", "--comment", action="store_true",
		help=StrindexSettings.get_doc("_comment"))

	APPEND_SPECIFY_INFO = "\nCan be specified multiple times."

	create_parser = parser.add_argument_group("[create] exclusive options")
	create_parser.add_argument("-f", "--force-mode", action="store_true",
		help=StrindexSettings.get_doc("force_mode"))
	create_parser.add_argument("-m", "--min-length", type=int, default=3,
		help=StrindexSettings.get_doc("min_length"))
	create_parser.add_argument("-p", "--prefix-bytes", type=str, action="append", default=[],
		help=(StrindexSettings.get_doc("prefix_bytes") + APPEND_SPECIFY_INFO))
	create_parser.add_argument("-s", "--suffix-bytes", type=str, action="append", default=[],
		help=(StrindexSettings.get_doc("suffix_bytes") + APPEND_SPECIFY_INFO))
	create_parser.add_argument("-r", "--range", type=str, action="append", default=[],
		help=(StrindexSettings.get_doc("ranges") + APPEND_SPECIFY_INFO))
	create_parser.add_argument("-w", "--whitelist", type=str, action="append", default=[],
		help=(StrindexSettings.get_doc("whitelist") + APPEND_SPECIFY_INFO))

	create_parser.description = (
		"For more information about the following options,\n"
		"as well a showcase of a valid strindex file, please refer to\n"
		"https://github.com/zWolfrost/strindex/blob/main/strindex_example.txt"
	)

	update_parser = parser.add_argument_group("[update] exclusive options").add_mutually_exclusive_group()
	update_parser.add_argument("--convert-to-dynamic", action="store_true",
		help="Convert all of the fixed pointers\nin the strindex to dynamic ones.")
	update_parser.add_argument("--convert-to-fixed", action="store_true",
		help="Convert all of the dynamic pointers\nin the strindex to fixed ones.")

	return parser


def main(sysargs=None):
	try:
		if sys.platform == "win32":
			subprocess.run("", shell=True, check=False) # HACK: Fixes color on cmd.exe

		Print.quiet_mode = False

		args = get_parser().parse_args(sysargs)

		Print.quiet_mode = args.quiet
		Print.color_mode = sys.stdout and sys.stdout.isatty()

		if "help" in args.whitelist:
			help_whitelist()
			return

		if args.action is None:
			raise ValueError("No action specified. Use -h / --help to see the available actions.")

		for file in args.files:
			if not file.is_file():
				raise FileNotFoundError(f"File '{file}' is not a file or does not exist.")

		if "__compiled__" in globals() and args.action == "spellcheck":
			raise ImportError("Spellchecking is not supported in compiled builds.")

		def require_files_num(n: int):
			if len(args.files) != n:
				raise ValueError(f'Expected {n} file(s) for "{args.action}" action, got {len(args.files)}.')

		match args.action:
			case "create":
				require_files_num(1)
				create(*args.files, args.output,
					StrindexSettings(
						_dynamic = args.dynamic,
						_references = args.references,
						_minimal = args.minimal,
						_comment = args.comment,
						force_mode = args.force_mode,
						min_length = args.min_length,
						prefix_bytes = args.prefix_bytes,
						suffix_bytes = args.suffix_bytes,
						ranges = args.range,
						whitelist = args.whitelist
					)
				)
			case "patch":
				require_files_num(2)
				patch(*args.files, args.output)
			case "unpatch":
				require_files_num(1)
				unpatch(*args.files)
			case "infer":
				require_files_num(2)
				infer(*args.files)
			case "update":
				require_files_num(2)
				update(
					*args.files, args.output,
					convert_type = (
						Strindex.Type.FIXED if args.convert_to_fixed else
						Strindex.Type.DYNAMIC if args.convert_to_dynamic else None
					)
				)
			case "filter":
				require_files_num(1)
				filter(*args.files, args.output)
			case "diff":
				require_files_num(2)
				diff(*args.files, args.output)
			case "merge":
				require_files_num(2)
				merge(*args.files, args.output)
			case "spellcheck":
				require_files_num(1)
				spellcheck(*args.files, args.output)
			case "gui":
				require_files_num(0)
				gui()
	except KeyboardInterrupt:
		Print.error("Interrupted by user.")
	except Exception as e:
		if "args" in locals() and args.verbose:
			raise
		Print.error(f"[{type(e).__name__}] {e}\nPlease use -v / --verbose to see the full traceback.")


if __name__ == "__main__":
	main()
