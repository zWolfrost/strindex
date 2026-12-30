from strindex.core import create, diff, export_csv, filter, import_csv, infer, main, merge, patch, unpatch, update  # noqa: A004
from strindex.file import FileBuffer
from strindex.module import ModuleWrapper
from strindex.strindex import Strindex, StrindexSettings
from strindex.utils import ModuleSettings, Print, Progress

try:
	from strindex.gui import BaseStrindexGUI, MainStrindexGUI
except ImportError:
	MainStrindexGUI = None

__all__ = [
	"BaseStrindexGUI",
	"FileBuffer",
	"MainStrindexGUI",
	"ModuleSettings",
	"ModuleWrapper",
	"Print",
	"Progress",
	"Strindex",
	"StrindexSettings",
	"create",
	"diff",
	"export_csv",
	"filter",
	"import_csv",
	"infer",
	"main",
	"merge",
	"patch",
	"unpatch",
	"update",
]
__version__ = "5.3.0"
__license__ = "MIT"
__description__ = (
	"A command line utility program that can extract, modify and patch back\n"
	"the strings embedded in a few supported filetypes."
)
