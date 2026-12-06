# nuitka-project: --product-name=strindex
# nuitka-project: --company-name=zWolfrost
# nuitka-project-set: STRINDEX_VERSION = __import__("strindex").__version__
# nuitka-project: --product-version={STRINDEX_VERSION}

# nuitka-project-if: {OS} == "Windows":
#   nuitka-project: --mode=onefile
#   nuitka-project: --include-windows-runtime-dlls=yes
#   nuitka-project: --output-filename=strindex-v{STRINDEX_VERSION}-win.exe
#   nuitka-project: --windows-console-mode=disable
#   nuitka-project: --windows-icon-from-ico=assets/icon.ico
# nuitka-project-else:
#   nuitka-project: --mode=app-dist
#   nuitka-project: --linux-create-installer
#   nuitka-project: --linux-installer-output=strindex-v{STRINDEX_VERSION}-linux.AppImage
#   nuitka-project: --linux-app-icon=assets/icon.png
#   nuitka-project: --linux-app-license=MIT

# nuitka-project: --enable-plugin=pyside6
# nuitka-project: --noinclude-qt-plugins=egldeviceintegrations,iconengines,imageformats
# nuitka-project: --noinclude-qt-plugins=platformthemes,printsupport,tls,webview,xcbglintegrations
# nuitka-project: --noinclude-dlls=libQt6Network*
# nuitka-project: --noinclude-dlls=libQt6OpenGL*
# nuitka-project: --noinclude-dlls=libQt6Svg*
# nuitka-project: --noinclude-dlls=libQt6EglFS*

# nuitka-project: --nofollow-import-to=_hashlib
# nuitka-project: --noinclude-dlls=libcrypto*
# nuitka-project: --noinclude-dlls=libssl*

# nuitka-project: --nofollow-import-to=lingua
# nuitka-project: --nofollow-import-to=language_tool_python

import sys

from strindex.core import main

if __name__ == "__main__":
	if "__compiled__" in globals() and len(sys.argv) <= 1:
		main(["gui", "--verbose"])
	else:
		main()
