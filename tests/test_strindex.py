import tempfile
from collections.abc import Callable
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path

import pytest

import strindex.core
from strindex.utils import FileBuffer, Strindex, StrindexSettings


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

def get_strindex_hash(strindex: Strindex) -> str:
	with temp_open() as temp_strindex:
		strindex.write(temp_strindex.name)
		return get_file_hash(temp_strindex.name)

def get_strindex(filename: str, settings: StrindexSettings) -> Strindex:
	with temp_open() as temp_strindex:
		strindex.core.create(get_file_path(filename), temp_strindex.name, settings)
		return Strindex.read(temp_strindex.name)

def convert_strindex_to_dynamic(strindex: Strindex) -> Strindex:
	strindex = deepcopy(strindex)
	strindex.types = [Strindex.Type.DYNAMIC] * len(strindex)
	strindex.pointers = [[s, *p] for p, s in zip(strindex.pointers, strindex.strings, strict=True)]
	return strindex



@fixture
def strindex_example() -> Strindex:
	return Strindex.read(get_file_path("strindex_example.txt"))

@fixture
def kz_pe_strindex_force_fixed() -> Strindex:
	return get_strindex("Katana ZERO.exe", StrindexSettings(
		_minimal=True,
		force_mode=True,
		min_length=3
	))

@fixture
def kz_pe_strindex_full_fixed() -> Strindex:
	return get_strindex("Katana ZERO.exe", StrindexSettings(
		_minimal=True
	))

@fixture
def kz_pe_strindex_full_dynamic(kz_pe_strindex_full_fixed: Strindex) -> Strindex:
	return convert_strindex_to_dynamic(kz_pe_strindex_full_fixed)

@fixture
def kz_pe_strindex_part_fixed() -> Strindex:
	return get_strindex("Katana ZERO.exe", StrindexSettings(
		_minimal=True,
		min_length=3,
		prefix_bytes=["24c7442404", "ec04c70424"],
		ranges=["00441078:0060e501"]
	))

@fixture
def kz_pe_strindex_part_dynamic(kz_pe_strindex_part_fixed: Strindex) -> Strindex:
	return convert_strindex_to_dynamic(kz_pe_strindex_part_fixed)

@fixture
def ut_iff_strindex_part_fixed() -> Strindex:
	return get_strindex("data.win", StrindexSettings(
		_minimal=True,
		min_length=3,
		prefix_bytes=["d000"],
		ranges=["00c96ce0:00c98410"]
	))

@fixture
def mole_locres_strindex_full_fixed() -> Strindex:
	return get_strindex("Game.locres", StrindexSettings(
		_minimal=True
	))

@fixture
def mole_locres_strindex_full_dynamic(mole_locres_strindex_full_fixed: Strindex) -> Strindex:
	return convert_strindex_to_dynamic(mole_locres_strindex_full_fixed)



def test_test_data():
	# FILES NEEDED FOR TESTING (in ./tests/data/ folder):

	for filepath, file_hash in (
		("strindex_example.txt", "b0127a79"), # from this repo
		("locres_strindex.txt",  "791dc7ab"), # from this repo
		("kz_exe.tar.gz",        "ef517fdd"), # from this repo
		("Katana ZERO.exe",      "b40bda78"), # from Katana ZERO
		("rtu_v2_NFB.exe",       "25f09c38"), # from Radio the Universe Demo
		("data.win",             "d3d27c56"), # from Undertale
		("Game.locres",          "e4175036"), # from MOLE
	):
		assert get_file_hash(get_file_path(filepath)) == file_hash

def test_strindex_rw(strindex_example: Strindex):
	assert get_strindex_hash(strindex_example) == get_file_hash(get_file_path("strindex_example.txt"))

def test_strindex_settings_rw(strindex_example: Strindex):
	strindex_example = deepcopy(strindex_example)
	strindex_example.settings._raw = None

	for i in reversed(range(len(strindex_example))):
		del strindex_example[i]

	assert get_strindex_hash(strindex_example) == "8c023319"

def test_create_force(kz_pe_strindex_force_fixed: Strindex):
	assert get_strindex_hash(kz_pe_strindex_force_fixed) == "02a48611"

def test_create_pe(
	kz_pe_strindex_full_fixed: Strindex,
	kz_pe_strindex_full_dynamic: Strindex,
	kz_pe_strindex_part_fixed: Strindex
):
	assert get_strindex_hash(kz_pe_strindex_full_fixed) == "167d88c6"
	assert get_strindex_hash(kz_pe_strindex_full_dynamic) == "73a5b40d"
	assert get_strindex_hash(kz_pe_strindex_part_fixed) == "dd301364"

def test_create_iff(ut_iff_strindex_part_fixed: Strindex):
	assert get_strindex_hash(ut_iff_strindex_part_fixed) == "72f1fd5c"

def test_create_locres(mole_locres_strindex_full_fixed: Strindex):
	assert get_strindex_hash(mole_locres_strindex_full_fixed) == "d5462d92"

def test_patch_pe(kz_pe_strindex_full_fixed: Strindex, kz_pe_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		strindex.core.patch(get_file_path("Katana ZERO.exe"), get_file_path("kz_exe.tar.gz"), temp_file.name)
		assert get_file_hash(temp_file.name) == "bbb584b4"

		kz_pe_strindex_full_fixed.write(temp_strindex.name)
		strindex.core.patch(get_file_path("Katana ZERO.exe"), temp_strindex.name, temp_file.name)
		assert get_file_hash(temp_file.name) == "19c53dfe"

		kz_pe_strindex_part_fixed.write(temp_strindex.name)
		strindex.core.patch(get_file_path("Katana ZERO.exe"), temp_strindex.name, temp_file.name)
		assert get_file_hash(temp_file.name) == "cb29b02d"

def test_patch_pe_external():
	with temp_open() as temp_strindex, temp_open() as temp_file_in, temp_open() as temp_file_out:
		rtu_exe = FileBuffer.read(get_file_path("rtu_v2_NFB.exe"))

		FileBuffer(rtu_exe[0x02990bf8:0x0b8fa176]).write(temp_file_in.name)
		FileBuffer(b"@f 0223c388\n<< " + temp_file_in.name.encode()).write(temp_strindex.name)

		strindex.core.patch(get_file_path("rtu_v2_NFB.exe"), temp_strindex.name, temp_file_out.name)

		assert get_file_hash(temp_file_out.name) == "1cab35d4"

def test_patch_iff(ut_iff_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		ut_iff_strindex_part_fixed.write(temp_strindex.name)
		strindex.core.patch(get_file_path("data.win"), temp_strindex.name, temp_file.name)
		assert get_file_hash(temp_file.name) == "1f3a3685"

def test_patch_locres(mole_locres_strindex_full_fixed: Strindex, mole_locres_strindex_full_dynamic: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		for mole_locres_strindex in (mole_locres_strindex_full_fixed, mole_locres_strindex_full_dynamic):
			mole_locres_strindex.write(temp_strindex.name)
			strindex.core.patch(get_file_path("Game.locres"), temp_strindex.name, temp_file.name)
			assert get_file_hash(temp_file.name) == get_file_hash(get_file_path("Game.locres"))

		strindex.core.patch(get_file_path("Game.locres"), get_file_path("locres_strindex.txt"), temp_file.name)
		assert get_file_hash(temp_file.name) == "811cc32e"

def test_patch_force(kz_pe_strindex_force_fixed: Strindex):
	with temp_open() as temp_strindex, temp_open() as temp_file:
		kz_pe_strindex_force_fixed.write(temp_strindex.name)
		strindex.core.patch(get_file_path("Katana ZERO.exe"), temp_strindex.name, temp_file.name)
		assert get_file_hash(temp_file.name) == get_file_hash(get_file_path("Katana ZERO.exe"))

		temp_strindex_force = Strindex.read(get_file_path("locres_strindex.txt"))
		temp_strindex_force.settings._raw = None
		temp_strindex_force.settings.force_mode = True
		temp_strindex_force.pointers[0][0] += 8
		temp_strindex_force.pointers[2][0] += 8
		temp_strindex_force.write(temp_strindex.name)
		strindex.core.patch(get_file_path("Game.locres"), temp_strindex.name, temp_file.name)
		assert get_file_hash(temp_file.name) == "6cd4358f"

def test_update(kz_pe_strindex_part_dynamic: Strindex):
	with temp_open() as temp_strindex_in, temp_open() as temp_strindex_out:
		kz_pe_strindex_part_dynamic = deepcopy(kz_pe_strindex_part_dynamic)
		kz_pe_strindex_part_dynamic.pointers[0] = kz_pe_strindex_part_dynamic.pointers[0][:1]
		kz_pe_strindex_part_dynamic.write(temp_strindex_in.name)

		strindex.core.update(get_file_path("Katana ZERO.exe"), temp_strindex_in.name, temp_strindex_out.name)

		kz_pe_strindex_part_dynamic.pointers[0] = Strindex.read(temp_strindex_out.name).pointers[0].copy()

		assert get_strindex_hash(kz_pe_strindex_part_dynamic) == get_file_hash(temp_strindex_out.name)

def test_update_conversion(kz_pe_strindex_part_dynamic: Strindex):
	with temp_open() as temp_strindex:
		kz_pe_strindex_part_dynamic.write(temp_strindex.name)

		strindex.core.update(
			get_file_path("Katana ZERO.exe"), temp_strindex.name, temp_strindex.name,
			convert_type=Strindex.Type.FIXED
		)

		strindex.core.update(
			get_file_path("Katana ZERO.exe"), temp_strindex.name, temp_strindex.name,
			convert_type=Strindex.Type.DYNAMIC
		)

		assert get_strindex_hash(kz_pe_strindex_part_dynamic) == get_file_hash(temp_strindex.name)

def test_infer(kz_pe_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex_in:
		kz_pe_strindex_part_fixed.write(temp_strindex_in.name)

		infer = strindex.core.infer(get_file_path("Katana ZERO.exe"), temp_strindex_in.name)

		assert FileBuffer(infer.encode()).hash == "74ab0352"

def test_filter():
	with temp_open() as temp_strindex_in, temp_open() as temp_strindex_out:
		kz_exe_tar_gz = Strindex.read(get_file_path("kz_exe.tar.gz"))
		kz_exe_tar_gz.settings = StrindexSettings(min_length=5, whitelist=["latin"])
		kz_exe_tar_gz.write(temp_strindex_in.name)

		strindex.core.filter(temp_strindex_in.name, temp_strindex_out.name)

		assert len(Strindex.read(temp_strindex_out.name)) == 706

def test_diff(kz_pe_strindex_full_fixed: Strindex, kz_pe_strindex_part_fixed: Strindex):
	with temp_open() as temp_strindex_in1, temp_open() as temp_strindex_in2, temp_open() as temp_strindex_out:
		diff_count = len(kz_pe_strindex_full_fixed) - len(kz_pe_strindex_part_fixed)

		kz_pe_strindex_full_fixed.write(temp_strindex_in1.name)
		kz_pe_strindex_part_fixed.write(temp_strindex_in2.name)

		strindex.core.diff(temp_strindex_in1.name, temp_strindex_in2.name, temp_strindex_out.name)

		assert len(Strindex.read(temp_strindex_out.name)) == diff_count

def test_merge(kz_pe_strindex_full_dynamic: Strindex):
	with temp_open() as temp_strindex_in2, temp_open() as temp_strindex_out:
		kz_pe_strindex_full_dynamic.write(temp_strindex_in2.name)

		res = strindex.core.merge(get_file_path("kz_exe.tar.gz"), temp_strindex_in2.name, temp_strindex_out.name)

		assert str(len(Strindex.read(get_file_path("kz_exe.tar.gz")))) in res

def test_export_import_csv(kz_pe_strindex_full_dynamic: Strindex):
	with temp_open() as temp_strindex_in, temp_open() as temp_csv_out, temp_open() as temp_strindex_out:
		kz_pe_strindex_full_dynamic.write(temp_strindex_in.name)

		strindex.core.export_csv(temp_strindex_in.name, temp_csv_out.name)
		strindex.core.merge_csv(temp_strindex_in.name, temp_csv_out.name, temp_strindex_out.name)

		assert get_strindex_hash(kz_pe_strindex_full_dynamic) == get_file_hash(temp_strindex_out.name)

def test_gui():
	strindex_gui = strindex.gui.MainStrindexGUI()

	strindex.gui.QTimer.singleShot(100, lambda: strindex_gui.app.quit())

	assert strindex_gui.app.exec() == 0
