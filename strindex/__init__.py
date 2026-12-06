from strindex import core, utils

try:
	from strindex import gui
except ImportError:
	gui = None

__all__ = ["core", "gui", "utils"]
__version__ = "5.2.0"
__license__ = "MIT"
__description__ = (
	"A command line utility program that can extract, modify and patch back\n"
	"the strings embedded in a few supported filetypes."
)
