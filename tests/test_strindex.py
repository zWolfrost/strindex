# noqa: INP001

import tempfile
from collections.abc import Callable
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path

import pytest
from PySide6.QtCore import QTimer

import strindex
from strindex import FileBuffer, MainStrindexGUI, Strindex, StrindexSettings


def main(*args: list[str]) -> str:
	return strindex.main([*args, "--quiet"])

@contextmanager
def temp_open(*args, **kwargs):
	kwargs["delete"] = False

	with tempfile.NamedTemporaryFile(*args, **kwargs) as f:
		f: tempfile._TemporaryFileWrapper
		try:
			yield f
		finally:
			name = f.name
			f.close()
			Path(name).unlink(missing_ok=True)

def fixture(func: Callable):
	return pytest.fixture(scope="module")(func)

def get_file_path(filename: str) -> str:
	for file_path in (Path(filename), Path(__file__).parent / "data" / filename):
		if file_path.exists():
			return file_path.resolve().as_posix()
	raise FileNotFoundError("File not found", filename)

def get_file_hash(file: str) -> str:
	return FileBuffer.read(file).hash

def get_strindex_hash(strindex_obj: Strindex) -> str:
	with temp_open() as temp_strindex:
		strindex_obj.write(temp_strindex.name)
		return get_file_hash(temp_strindex.name)

def get_strindex(filename: str, settings: list[str]) -> Strindex:
	with temp_open() as temp_strindex:
		main("create", get_file_path(filename), "-o", temp_strindex.name, *settings)
		return Strindex.read(temp_strindex.name)

def convert_strindex_to_dynamic(strindex_obj: Strindex) -> Strindex:
	strindex_obj = deepcopy(strindex_obj)
	strindex_obj.types = [Strindex.Type.DYNAMIC] * len(strindex_obj)
	strindex_obj.pointers = [[s, *p] for p, s in zip(strindex_obj.pointers, strindex_obj.strings, strict=True)]
	return strindex_obj



@fixture
def strindex_example() -> Strindex:
	return Strindex.read(get_file_path("strindex_example.txt"))

@fixture
def kz_pe_strindex_force_fixed() -> Strindex:
	return get_strindex("Katana ZERO.exe", [
		"--minimal",
		"--force-mode",
		"--min-length", "3",
	])

@fixture
def kz_pe_strindex_full_fixed() -> Strindex:
	return get_strindex("Katana ZERO.exe", [
		"--minimal",
		"--min-length", "1",
	])

@fixture
def kz_pe_strindex_full_dynamic(kz_pe_strindex_full_fixed: Strindex) -> Strindex:
	return convert_strindex_to_dynamic(kz_pe_strindex_full_fixed)

@fixture
def kz_pe_strindex_part_fixed() -> Strindex:
	return get_strindex("Katana ZERO.exe", [
		"--minimal",
		"--min-length", "3",
		"--prefix-bytes", "24c7442404",
		"--prefix-bytes", "ec04c70424",
		"--range", "00441078:0060e501",
	])

@fixture
def kz_pe_strindex_part_dynamic(kz_pe_strindex_part_fixed: Strindex) -> Strindex:
	return convert_strindex_to_dynamic(kz_pe_strindex_part_fixed)

@fixture
def kz_iff_strindex_part_fixed() -> Strindex:
	return get_strindex("data.win", [
		"--minimal",
		"--min-length", "3",
		"--prefix-bytes", "01",
		"--range", "0104cd6c:010521e8",
	])

@fixture
def kz_iff_strindex_external() -> Strindex:
	return get_strindex("data.win", [
		"--minimal",
		"--external",
		"--min-length", "1",
	])

@fixture
def mole_locres_strindex_full_fixed() -> Strindex:
	return get_strindex("Game.locres", [
		"--minimal",
		"--min-length", "1",
	])

@fixture
def mole_locres_strindex_full_dynamic(mole_locres_strindex_full_fixed: Strindex) -> Strindex:
	return convert_strindex_to_dynamic(mole_locres_strindex_full_fixed)



def test_strindex_rw(strindex_example: Strindex):
	assert get_strindex_hash(strindex_example) == get_file_hash(get_file_path("strindex_example.txt"))

def test_strindex_settings_rw(strindex_example: Strindex):
	strindex_example = deepcopy(strindex_example)
	strindex_example.settings._raw = None

	for i in reversed(range(len(strindex_example))):
		del strindex_example[i]

	assert get_strindex_hash(strindex_example) == "8c023319"

def test_create_force(kz_pe_strindex_force_fixed: Strindex):
	assert get_strindex_hash(kz_pe_strindex_force_fixed) == "1f41523f"

def test_create_pe(
	kz_pe_strindex_full_fixed: Strindex,
	kz_pe_strindex_full_dynamic: Strindex,
	kz_pe_strindex_part_fixed: Strindex,
):
	assert get_strindex_hash(kz_pe_strindex_full_fixed) == "cd301438"
	assert get_strindex_hash(kz_pe_strindex_full_dynamic) == "1099f92c"
	assert get_strindex_hash(kz_pe_strindex_part_fixed) == "280e4df6"

def test_create_iff(kz_iff_strindex_part_fixed: Strindex):
	assert get_strindex_hash(kz_iff_strindex_part_fixed) == "e9defe3d"

def test_create_iff_external(kz_iff_strindex_external: Strindex):
	assert get_strindex_hash(kz_iff_strindex_external) == "daee7f68"

def test_create_locres(mole_locres_strindex_full_fixed: Strindex):
	assert get_strindex_hash(mole_locres_strindex_full_fixed) == "d5462d92"

def test_patch_pe(kz_pe_strindex_full_fixed: Strindex, kz_pe_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		main("patch", get_file_path("Katana ZERO.exe"), get_file_path("kz_exe.tar.gz"), "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "2008561c"

		kz_pe_strindex_full_fixed.write(temp_strindex.name)
		main("patch", get_file_path("Katana ZERO.exe"), temp_strindex.name, "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "05c1cef5"

		kz_pe_strindex_part_fixed.write(temp_strindex.name)
		main("patch", get_file_path("Katana ZERO.exe"), temp_strindex.name, "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "044cbfd3"

def test_patch_iff(kz_iff_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		kz_iff_strindex_part_fixed.write(temp_strindex.name)
		main("patch", get_file_path("data.win"), temp_strindex.name, "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "c6f81fa5"

def test_patch_iff_external():
	with temp_open() as temp_file:
		main("patch", get_file_path("data.win"), get_file_path("kz_datawin.tar.gz"), "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "9b1c139a"

def test_patch_locres(mole_locres_strindex_full_fixed: Strindex, mole_locres_strindex_full_dynamic: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		for mole_locres_strindex in (mole_locres_strindex_full_fixed, mole_locres_strindex_full_dynamic):
			mole_locres_strindex.write(temp_strindex.name)
			main("patch", get_file_path("Game.locres"), temp_strindex.name, "-o", temp_file.name)
			assert get_file_hash(temp_file.name) == get_file_hash(get_file_path("Game.locres"))

		main("patch", get_file_path("Game.locres"), get_file_path("locres_strindex.txt"), "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "811cc32e"

def test_patch_force(kz_pe_strindex_force_fixed: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		kz_pe_strindex_force_fixed.write(temp_strindex.name)
		main("patch", get_file_path("Katana ZERO.exe"), temp_strindex.name, "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == get_file_hash(get_file_path("Katana ZERO.exe"))

		temp_strindex_force = Strindex.read(get_file_path("locres_strindex.txt"))
		temp_strindex_force.settings._raw = None
		temp_strindex_force.settings.force_mode = True
		temp_strindex_force.pointers[0][0] += 8
		temp_strindex_force.pointers[2][0] += 8
		temp_strindex_force.write(temp_strindex.name)
		main("patch", get_file_path("Game.locres"), temp_strindex.name, "-o", temp_file.name)
		assert get_file_hash(temp_file.name) == "6cd4358f"

def test_update(kz_pe_strindex_part_dynamic: Strindex):
	with temp_open() as temp_strindex_in, temp_open() as temp_strindex_out:
		kz_pe_strindex_part_dynamic = deepcopy(kz_pe_strindex_part_dynamic)
		kz_pe_strindex_part_dynamic.pointers[0] = kz_pe_strindex_part_dynamic.pointers[0][:1]
		kz_pe_strindex_part_dynamic.write(temp_strindex_in.name)

		main("update", get_file_path("Katana ZERO.exe"), temp_strindex_in.name, "-o", temp_strindex_out.name)

		kz_pe_strindex_part_dynamic.pointers[0] = Strindex.read(temp_strindex_out.name).pointers[0].copy()

		assert get_strindex_hash(kz_pe_strindex_part_dynamic) == get_file_hash(temp_strindex_out.name)

def test_update_conversion(kz_pe_strindex_part_dynamic: Strindex):
	with temp_open() as temp_strindex:
		kz_pe_strindex_part_dynamic.write(temp_strindex.name)

		main("update", get_file_path("Katana ZERO.exe"), temp_strindex.name, "-o", temp_strindex.name, "-CF")
		main("update", get_file_path("Katana ZERO.exe"), temp_strindex.name, "-o", temp_strindex.name, "-CD")

		assert get_strindex_hash(kz_pe_strindex_part_dynamic) == get_file_hash(temp_strindex.name)

def test_infer(kz_pe_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex_in:
		kz_pe_strindex_part_fixed.write(temp_strindex_in.name)

		infer = main("infer", get_file_path("Katana ZERO.exe"), temp_strindex_in.name)

		assert FileBuffer(infer.encode()).hash == "74ab0352"

def test_filter():
	with temp_open() as temp_strindex_in, temp_open() as temp_strindex_out:
		kz_exe_tar_gz = Strindex.read(get_file_path("kz_exe.tar.gz"))
		kz_exe_tar_gz.settings = StrindexSettings(min_length=5, whitelist=["latin"])
		kz_exe_tar_gz.write(temp_strindex_in.name)

		main("filter", temp_strindex_in.name, "-o", temp_strindex_out.name)

		assert len(Strindex.read(temp_strindex_out.name)) == 706

def test_diff(kz_pe_strindex_full_fixed: Strindex, kz_pe_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex_in1, temp_open() as temp_strindex_in2, temp_open() as temp_strindex_out:
		diff_count = len(kz_pe_strindex_full_fixed) - len(kz_pe_strindex_part_fixed)

		kz_pe_strindex_full_fixed.write(temp_strindex_in1.name)
		kz_pe_strindex_part_fixed.write(temp_strindex_in2.name)

		main("diff", temp_strindex_in1.name, temp_strindex_in2.name, "-o", temp_strindex_out.name)

		assert len(Strindex.read(temp_strindex_out.name)) == diff_count

def test_merge(kz_pe_strindex_full_dynamic: Strindex):
	with temp_open() as temp_strindex_in2, temp_open() as temp_strindex_out:
		kz_pe_strindex_full_dynamic.write(temp_strindex_in2.name)

		res = main("merge", get_file_path("kz_exe.tar.gz"), temp_strindex_in2.name, "-o", temp_strindex_out.name)

		assert str(len(Strindex.read(get_file_path("kz_exe.tar.gz")))) in res

def test_csv_rw(kz_pe_strindex_full_dynamic: Strindex):
	with temp_open() as temp_strindex_in, temp_open() as temp_csv_out, temp_open() as temp_strindex_out:
		kz_pe_strindex_full_dynamic.write(temp_strindex_in.name)

		main("export_csv", temp_strindex_in.name, "-o", temp_csv_out.name)
		main("import_csv", temp_strindex_in.name, temp_csv_out.name, "-o", temp_strindex_out.name)

		assert get_strindex_hash(kz_pe_strindex_full_dynamic) == get_file_hash(temp_strindex_out.name)

def test_gui():
	strindex_gui = MainStrindexGUI()

	QTimer.singleShot(200, strindex_gui.app.quit)

	assert strindex_gui.app.exec() == 0
