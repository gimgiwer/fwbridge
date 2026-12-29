# NSIS extraction fixtures

These installers contain only project-owned text files. Tests parse their bytes; they never execute the installers, invoke a compiler, or access the network. The same source produces zlib solid and non-solid installers with nested `$INSTDIR`, `$PLUGINSDIR`, and `$TEMP` destinations. `payload.txt` contains `b"fwbridge benign NSIS payload.\n"` repeated 1024 times to exercise decompression limits.

Build with NSIS 3.13 (`makensis -VERSION`: `v3.13-1`) from this directory:

```sh
makensis -V2 -DOUTPUT=nsis-zlib.exe nsis-fixture.nsi
makensis -V2 -DSOLID -DOUTPUT=nsis-zlib-solid.exe nsis-fixture.nsi
sha256sum nsis-zlib*.exe
```

Both files were rebuilt locally and compared byte-for-byte:

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `nsis-zlib.exe` | 120218 | `b9bcf439f1ba2de3820da3a81563efe715225d90bc7eee34551416c28b4efb18` |
| `nsis-zlib-solid.exe` | 121241 | `78e784db0d1a759ee7006dec31968f2f3dba25a0db2079bb2a975f36794fc120` |

The compiler and unmodified NSIS stubs came from the public Debian packages [nsis_3.13-1_amd64.deb](https://deb.debian.org/debian/pool/main/n/nsis/nsis_3.13-1_amd64.deb) (SHA-256 `12a93aea3d2ee7f54c6c6449cc0b72ed7fbf7de8f53b639974a0a983175c5f06`) and [nsis-common_3.13-1_all.deb](https://deb.debian.org/debian/pool/main/n/nsis/nsis-common_3.13-1_all.deb) (SHA-256 `5d66cf54a09214dd7874a038a94af42894066d1fb136d662619528b0c7ed1c8c`). Packages were extracted into a local scratch directory without installation. `NSISDIR` pointed to its `usr/share/nsis` directory.

The fixture script and payloads use the repository's GPL-3.0-or-later license. The executables include NSIS runtime code, copyright NSIS Contributors and the other holders listed in [NSIS-LICENSE.txt](NSIS-LICENSE.txt). That file preserves Debian's complete upstream copyright and license notices, including the zlib license for NSIS and its zlib stub. No firmware or vendor installer content is included.
