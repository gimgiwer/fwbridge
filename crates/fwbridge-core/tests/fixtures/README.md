# Synthetic binary fixtures

- `pe-digest.bin` and `pe-sha*.bin` are generated PE32 data with a single physical section and a synthetic CMS digest for SHA-256, SHA-1, SHA-384 or SHA-512. The CMS contains no real signer or trusted certificate.
- `inno-setup.bin` is a synthetic Inno Setup 5.0.0 container containing three entries for one 20-byte file location. Two entries share the destination `{code:GetExtractPath|}\bios\test.fd`, and the third uses `{tmp}\bios\copy.fd`. It includes a minimal MZ header, loader offset table, CRC-32 protected stored metadata and a stored payload with its MD5 checksum. It cannot run as a Windows installer.
- The [NSIS fixtures](nsis/README.md) include their own build source and upstream license notices.

The synthetic data is project-owned test input. No vendor firmware is present. Tests parse these files without executing them.

Regenerate them into an empty directory with `python3 generate_synthetic.py /path/to/fixtures`. Compare the generated files with the checked-in fixtures.
