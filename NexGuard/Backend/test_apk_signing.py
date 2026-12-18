import hashlib
import io
import os
import struct
import tempfile
import unittest
import zipfile

from analyzers.apk_signing import signing_fingerprints


def lp(value):
    return struct.pack("<I", len(value)) + value


def make_apk(schemes):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("AndroidManifest.xml", b'<manifest package="example.app"><application/></manifest>')
    raw = buf.getvalue()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        central = archive.start_dir
    pairs = b""
    for ident, cert in schemes:
        signed = lp(b"") + lp(lp(cert)) + lp(b"")
        value = lp(lp(lp(signed) + lp(b"") + lp(b"")))
        pairs += struct.pack("<QI", len(value) + 4, ident) + value
    size = len(pairs) + 24
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"
    result = bytearray(raw[:central] + block + raw[central:])
    eocd = result.rfind(b"PK\x05\x06")
    struct.pack_into("<I", result, eocd + 16, central + len(block))
    return result


class SigningTests(unittest.TestCase):
    def inspect(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sample.apk")
            with open(path, "wb") as file:
                file.write(content)
            return signing_fingerprints(path)

    def test_prefers_v3_and_hashes_embedded_bytes(self):
        cert = b"\x30\x03abc"
        result = self.inspect(make_apk([(0x7109871a, b"\x30old"), (0xf05368c0, cert)]))
        self.assertEqual(result, {"scheme": "v3", "sha256": [hashlib.sha256(cert).hexdigest()]})

    def test_unsigned_and_invalid_blocks_are_unavailable(self):
        self.assertIsNone(self.inspect(make_apk([])))
        raw = make_apk([(0x7109871a, b"invalid")])
        self.assertIsNone(self.inspect(raw))

    def test_truncated_length_is_rejected(self):
        raw = make_apk([(0x7109871a, b"\x30abc")])
        pos = raw.index(struct.pack("<I", 0x7109871a)) + 4
        struct.pack_into("<I", raw, pos, 0xffffffff)
        self.assertIsNone(self.inspect(raw))
