import argparse
import sys
from collections.abc import Callable
from pathlib import Path

import strindex
from strindex.file import FileBuffer
from strindex.module import ModuleWrapper
from strindex.strindex import Strindex, StrindexSettings
from strindex.utils import Print, Progress


def append_to_name(filepath: Path, suffix: str) -> Path:
	return filepath.with_name(filepath.name + suffix)

def append_to_stem(filepath: Path, suffix: str) -> Path:
	return filepath.with_name(filepath.stem + suffix + filepath.suffix)


def create(
	binary_filepath: str | Path,
	output_strindex_path: str | Path | None,
	settings: StrindexSettings,
) -> str:
	"""
	Create a list of string replacement instructions (a strindex file)
	extracting them from a binary file.
	"""

	Progress.init_global_instance(4)

	binary_filepath = Path(binary_filepath)
	output_strindex_path = (
		append_to_name(binary_filepath, "_strindex.txt")
		if output_strindex_path is None
		else Path(output_strindex_path)
	)

	data = FileBuffer.read(binary_filepath)

	strindex = ModuleWrapper.detect_from_data(data).create(data, settings)

	strindex.write(output_strindex_path)

	return Print.success(f"Successfully created strindex file at\n{output_strindex_path}")


def patch(
	binary_filepath: str | Path,
	strindex_filepath: str | Path,
	output_binary_filepath: str | Path | None,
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

	if output_binary_filepath is None:
		backup_filepath = backup_filepath if backup_filepath.exists() else binary_filepath
		backup_filepath.replace(append_to_name(binary_filepath, data.hash_backup_suffix))
		output_binary_filepath = binary_filepath
	else:
		output_binary_filepath = Path(output_binary_filepath)

	data.write(output_binary_filepath)

	return Print.success("File was patched successfully.")


def unpatch(
	binary_filepath: str | Path,
) -> str:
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
	output_strindex_filepath: str | Path | None,
	convert_type: Strindex.Type | None = None,
) -> str:
	"""
	Update a strindex file pointers'
	with another version of a binary file.
	"""

	Progress.init_global_instance(7)

	binary_filepath = Path(binary_filepath)
	strindex_filepath = Path(strindex_filepath)
	output_strindex_filepath = (
		append_to_stem(strindex_filepath, "_updated").with_suffix(".txt")
		if output_strindex_filepath is None
		else Path(output_strindex_filepath)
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
	for i in range(len(strindex)):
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
			"will have no pointers in the updated strindex file.",
		)
	else:
		Print.info("All strings were found and updated successfully.")

	Progress.global_instance()

	strindex.write(output_strindex_filepath)

	return Print.success(f"Created updated strindex at\n{output_strindex_filepath}")


def infer(
	binary_filepath: str | Path,
	strindex_filepath: str | Path,
) -> str:
	"""
	Infer the most suitable values for
	"prefix_bytes", "suffix_bytes" and "range"
	given a strindex, using heuristics.
	"""

	Progress.init_global_instance(3)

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

	def infer_affixes(start_fun: Callable, end_fun: Callable) -> bool:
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
	else:
		infer_output += "No fixed pointers found in the strindex file."

	Progress.global_instance()

	return Print.info(infer_output)


def filter( # noqa: A001
	strindex_filepath: str | Path,
	output_strindex_filepath: str | Path | None,
) -> str:
	"""
	Filter a strindex by detected language, wordlist or length.
	Those can be specified in the strindex settings.
	"""

	Progress.init_global_instance(4)

	strindex_filepath = Path(strindex_filepath)
	output_strindex_filepath = (
		append_to_stem(strindex_filepath, "_filtered").with_suffix(".txt")
		if output_strindex_filepath is None
		else Path(output_strindex_filepath)
	)

	strindex = Strindex.read(strindex_filepath)
	initial_count = len(strindex)

	if strindex.settings.source_language:
		try:
			from lingua import IsoCode639_1, LanguageDetectorBuilder
		except ImportError:
			if "__compiled__" in globals():
				Print.warning("Filtering by language is not supported in compiled builds.")
			else:
				raise ImportError(
					'Please install the "lingua" package (pip install lingua-language-detector) to filter by language.',
				) from None

		ALL_LANGUAGES = [code for code in vars(IsoCode639_1).values() if isinstance(code, IsoCode639_1)]
		SETTINGS_LANGUAGES = [IsoCode639_1.from_str(code.upper()) for code in strindex.settings.among_languages or []]

		detector = LanguageDetectorBuilder.from_iso_codes_639_1(*(SETTINGS_LANGUAGES or ALL_LANGUAGES)).build()

	Progress.global_instance()

	def is_source_language(string: str) -> bool:
		MIN_CONFIDENCE_VALUE = 0.5
		string_clean = strindex.settings.clean_string(string)
		confidence = detector.compute_language_confidence_values(string_clean)[0]
		isocode_639_1 = IsoCode639_1.from_str(strindex.settings.source_language.upper())
		return confidence.language.iso_code_639_1 == isocode_639_1 and confidence.value > MIN_CONFIDENCE_VALUE

	for i, string in reversed(list(enumerate(strindex.get_overwrite_or_original()))):
		if (
			(len(string.encode("utf-8")) < strindex.settings.min_length) or
			(not strindex.settings.is_in_whitelist(string)) or
			(strindex.settings.source_language and not is_source_language(string))
		):
			del strindex[i]

	Progress.global_instance()

	strindex.write(output_strindex_filepath)

	return Print.success(
		f"Created strindex file with {len(strindex)} strings out of {initial_count} at\n"
		f"{output_strindex_filepath}",
	)


def diff(
	strindex_1_filepath: str | Path,
	strindex_2_filepath: str | Path,
	output_strindex_filepath: str | Path | None,
) -> str:
	"""
	Subtract (remove) the entries of the first strindex file
	that are also present in the second strindex file.
	"""

	Progress.init_global_instance(4)

	strindex_1_filepath = Path(strindex_1_filepath)
	strindex_2_filepath = Path(strindex_2_filepath)
	output_strindex_filepath = (
		append_to_stem(strindex_1_filepath, "_diff").with_suffix(".txt")
		if output_strindex_filepath is None
		else Path(output_strindex_filepath)
	)

	strindex_1 = Strindex.read(strindex_1_filepath)
	strindex_2 = Strindex.read(strindex_2_filepath)

	strindex_diff = strindex_1 - strindex_2

	strindex_diff.write(output_strindex_filepath)

	return Print.success(
		f"Created diff strindex file with {len(strindex_diff)} strings out of {len(strindex_1)} at\n"
		f"{output_strindex_filepath}",
	)


def merge(
	strindex_1_filepath: str | Path,
	strindex_2_filepath: str | Path,
	output_strindex_filepath: str | Path | None,
) -> str:
	"""
	Merge the first strindex file *into* the second one,
	overriding the entries of the second strindex file
	with the entries of the first one.
	"""

	Progress.init_global_instance(4)

	strindex_1_filepath = Path(strindex_1_filepath)
	strindex_2_filepath = Path(strindex_2_filepath)
	output_strindex_filepath = (
		append_to_stem(strindex_2_filepath, "_merged").with_suffix(".txt")
		if output_strindex_filepath is None
		else Path(output_strindex_filepath)
	)

	strindex_1 = Strindex.read(strindex_1_filepath)
	strindex_2 = Strindex.read(strindex_2_filepath)

	strindex_merged = strindex_2 | strindex_1

	changed_entries = sum(1 for i in range(len(strindex_2)) if strindex_2.strings[i] != strindex_merged.strings[i])

	strindex_merged.write(output_strindex_filepath)

	return Print.success(
		f"Created merged strindex file with {changed_entries} changed entries out of {len(strindex_1)} at\n"
		f"{output_strindex_filepath}",
	)


def export_csv(
	strindex_filepath: str | Path,
	output_csv_filepath: str | Path | None,
) -> str:
	"""
	Export a strindex to a CSV file.
	This is a lossy operation, and the CSV file can only be merged
	back into its original strindex by using the merge_csv function.
	"""

	strindex_filepath = Path(strindex_filepath)
	output_csv_filepath = (
		append_to_stem(strindex_filepath, "_exported").with_suffix(".csv")
		if output_csv_filepath is None
		else Path(output_csv_filepath)
	)

	strindex = Strindex.read(strindex_filepath)

	strindex.export_csv(output_csv_filepath)

	return Print.success(f"Created CSV file with {len(strindex)} entries at\n{output_csv_filepath}")


def merge_csv(
	strindex_filepath: str | Path,
	csv_filepath: str | Path,
	output_strindex_filepath: str | Path | None,
) -> str:
	"""
	Merge a CSV file created with the export_csv function
	into its original strindex file.
	"""

	strindex_filepath = Path(strindex_filepath)
	csv_filepath = Path(csv_filepath)
	output_strindex_filepath = (
		append_to_stem(strindex_filepath, "_merged").with_suffix(".txt")
		if output_strindex_filepath is None
		else Path(output_strindex_filepath)
	)

	strindex = Strindex.read(strindex_filepath)

	original_strings = strindex.strings.copy()

	strindex.merge_csv(csv_filepath)

	changed_entries = sum(1 for i in range(len(original_strings)) if original_strings[i] != strindex.strings[i])

	strindex.write(output_strindex_filepath)

	return Print.success(
		f"Created merged strindex file with {changed_entries} changed entries out of {len(original_strings)}"
		f" at\n{output_strindex_filepath}",
	)


def gui():
	"""Open strindex in GUI mode."""

	try:
		from strindex.gui import MainStrindexGUI
	except ModuleNotFoundError:
		raise ImportError(
			'Please install the "PySide6" package\n(pip install pyside6) to use this feature.',
		) from None

	return MainStrindexGUI().exec()



def help_whitelist() -> str:
	prnt = Print.info("Available whitelist character sets:\n", end="")
	for key, value in StrindexSettings.CHARACTER_SETS.items():
		prnt += Print.info(f'\n"{key}":', end="")
		if key == "_default":
			prnt += Print.info(" (enabled by default)", end="")
		prnt += Print.debug(f"\n{repr(value)[1:-1]}\n", end="")
	return prnt


def get_parser() -> argparse.ArgumentParser:
	ACTIONS = (create, patch, unpatch, update, infer, filter, diff, merge, export_csv, merge_csv, gui)

	parser = argparse.ArgumentParser(
		prog="strindex",
		exit_on_error=False,
		formatter_class=argparse.RawTextHelpFormatter,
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
	write_parser.add_argument("-E", "--external", action="store_true",
		help=StrindexSettings.get_doc("_external"))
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
		"as well as a showcase of a valid strindex file, please refer to\n"
		"https://github.com/zWolfrost/strindex/blob/main/strindex_example.txt"
	)

	update_parser = parser.add_argument_group("[update] exclusive options").add_mutually_exclusive_group()
	update_parser.add_argument("--convert-to-dynamic", action="store_true",
		help="Convert all of the fixed pointers\nin the strindex to dynamic ones.")
	update_parser.add_argument("--convert-to-fixed", action="store_true",
		help="Convert all of the dynamic pointers\nin the strindex to fixed ones.")

	return parser


def main(sysargs: list[str] | None = None) -> str | None:
	try:
		Print.quiet_mode = False

		args = get_parser().parse_args(sysargs)

		Print.quiet_mode = args.quiet
		Print.color_mode = sys.stdout and sys.stdout.isatty()

		if "help" in args.whitelist:
			return help_whitelist()

		if args.action is None:
			raise ValueError("No action specified. Use -h / --help to see the available actions.")

		for file in args.files:
			if not file.is_file():
				raise FileNotFoundError(f"File '{file}' is not a file or does not exist.")

		def require_files_num(n: int):
			if len(args.files) != n:
				raise ValueError(f'Expected {n} file(s) for "{args.action}" action, got {len(args.files)}.')

		match args.action:
			case "create":
				require_files_num(1)
				message = create(*args.files, args.output,
					StrindexSettings(
						_dynamic = args.dynamic,
						_external = args.external,
						_references = args.references,
						_minimal = args.minimal,
						_comment = args.comment,
						force_mode = args.force_mode,
						min_length = args.min_length,
						prefix_bytes = args.prefix_bytes,
						suffix_bytes = args.suffix_bytes,
						ranges = args.range,
						whitelist = args.whitelist,
					),
				)
			case "patch":
				require_files_num(2)
				message = patch(*args.files, args.output)
			case "unpatch":
				require_files_num(1)
				message = unpatch(*args.files)
			case "infer":
				require_files_num(2)
				message = infer(*args.files)
			case "update":
				require_files_num(2)
				message = update(
					*args.files, args.output,
					convert_type = (
						Strindex.Type.FIXED if args.convert_to_fixed else
						Strindex.Type.DYNAMIC if args.convert_to_dynamic else None
					),
				)
			case "filter":
				require_files_num(1)
				message = filter(*args.files, args.output)
			case "diff":
				require_files_num(2)
				message = diff(*args.files, args.output)
			case "merge":
				require_files_num(2)
				message = merge(*args.files, args.output)
			case "export_csv":
				require_files_num(1)
				message = export_csv(*args.files, args.output)
			case "merge_csv":
				require_files_num(2)
				message = merge_csv(*args.files, args.output)
			case "gui":
				require_files_num(0)
				message = gui()
				sys.exit(message)
	except KeyboardInterrupt:
		Print.error("Interrupted by user.")
	except Exception as e:
		if "args" in locals() and args.verbose:
			raise
		Print.error(f"[{type(e).__name__}] {e}\nPlease use -v / --verbose to see the full traceback.")
	else:
		return message


if __name__ == "__main__":
	main()
