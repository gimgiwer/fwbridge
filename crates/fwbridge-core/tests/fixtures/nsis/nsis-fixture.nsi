; SPDX-License-Identifier: GPL-3.0-or-later
Unicode true
Name "fwbridge extraction fixture"
OutFile "${OUTPUT}"
RequestExecutionLevel user
SilentInstall silent
AutoCloseWindow true
CRCCheck off
SetDateSave off
!ifdef SOLID
SetCompressor /SOLID zlib
!else
SetCompressor zlib
!endif

Section
  SetOutPath "$INSTDIR"
  File /oname=readme.txt "readme.txt"
  SetOutPath "$INSTDIR\nested\config"
  File /oname=settings.ini "settings.ini"
  File /oname=payload.txt "payload.txt"
  SetOutPath "$PLUGINSDIR\helpers"
  File /oname=plugin.txt "readme.txt"
  SetOutPath "$TEMP\scratch"
  File /oname=temp.txt "readme.txt"
SectionEnd
