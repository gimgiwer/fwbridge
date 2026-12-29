"""Generate the synthetic PE digest and Inno metadata test fixtures."""

import argparse
import hashlib
from pathlib import Path
from struct import pack, pack_into
from zlib import crc32


def der(tag, content):
    length = len(content)
    encoded_length = bytes([length]) if length < 128 else bytes([0x81, length])
    return bytes([tag]) + encoded_length + content


def sequence(*parts):
    return der(0x30, b"".join(parts))


def oid(value):
    return der(6, bytes.fromhex(value))


def pe_with_digest(algorithm, digest_oid):
    pe = bytearray(1024)
    pe[:2] = b"MZ"
    pack_into("<I", pe, 60, 128)
    pack_into("<4sHHIIIHH", pe, 128, b"PE", 0x14C, 1, 0, 0, 0, 224, 0)
    pack_into("<H", pe, 152, 0x10B)
    pack_into("<II", pe, 184, 4096, 512)
    pack_into("<II", pe, 208, 8192, 512)
    pe[244] = 16
    pack_into("<8sIIII", pe, 376, b".data", 4, 4096, 512, 512)
    pe[512:516] = b"test"

    # Authenticode omits the checksum and certificate directory.
    digest = hashlib.new(algorithm, pe[:216] + pe[220:280] + pe[288:]).digest()
    null = b"\x05\x00"
    one = b"\x02\x01\x01"
    algorithm_id = sequence(oid(digest_oid), null)
    image = sequence(oid("2b06010401823702010f"), sequence())
    indirect = sequence(image, sequence(algorithm_id, der(4, digest)))
    content = sequence(oid("2b060104018237020104"), der(0xA0, indirect))
    signer = sequence(
        one,
        sequence(sequence(), one),
        algorithm_id,
        sequence(oid("2a864886f70d010101"), null),
        der(4, b""),
    )
    signed_data = sequence(one, der(0x31, algorithm_id), content, der(0x31, signer))
    cms = sequence(oid("2a864886f70d010702"), der(0xA0, signed_data))
    size = (len(cms) + 15) // 8 * 8
    pack_into("<II", pe, 280, len(pe), size)
    return bytes(pe) + pack("<IHH", size, 0x200, 2) + cms.ljust(size - 8, b"\0")


def u32(value):
    return pack("<I", value)


def crc(data):
    return u32(crc32(data))


def inno_stored_block(data):
    header = pack("<IB", len(data) + 4, 0)
    return crc(header) + header + crc(data) + data


def inno_file_entry(path):
    # Inno 5.0.0 ANSI FileEntry. All three records refer to location 0.
    return bytes(4) + u32(len(path)) + path + bytes(64) + b"\xff\xff" + bytes(5)


def inno_fixture():
    payload = b"fwbridge test image\n"
    header = bytearray(288)
    pack_into("<II", header, 168, 3, 1)  # Files and file locations.
    entries = inno_file_entry(rb"{code:GetExtractPath|}\bios\test.fd") * 2
    entries += inno_file_entry(rb"{tmp}\bios\copy.fd")
    location = bytes(20) + pack("<QQ", len(payload), len(payload))
    location += hashlib.md5(payload, usedforsecurity=False).digest() + bytes(17)
    setup = b"Inno Setup Setup Data (5.0.0)".ljust(64, b"\0")
    setup += inno_stored_block(header + entries + bytes(8))
    setup += inno_stored_block(location)

    prefix = bytearray(64)
    prefix[:2] = b"MZ"
    prefix[48:60] = b"Inno" + u32(64) + u32(0xFFFFFFBF)
    table = bytes.fromhex("72446c507453303787655678")
    table += pack("<6I", 0, 0, 0, 0, 108 + len(payload), 104)
    return bytes(prefix) + table + crc(table) + b"zlb\x1a" + payload + setup


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    target = parser.parse_args().destination
    target.mkdir(parents=True, exist_ok=True)
    for name, algorithm, digest_oid in [
        ("pe-sha1.bin", "sha1", "2b0e03021a"),
        ("pe-digest.bin", "sha256", "608648016503040201"),
        ("pe-sha384.bin", "sha384", "608648016503040202"),
        ("pe-sha512.bin", "sha512", "608648016503040203"),
    ]:
        with (target / name).open("xb") as file:
            file.write(pe_with_digest(algorithm, digest_oid))
    with (target / "inno-setup.bin").open("xb") as file:
        file.write(inno_fixture())
