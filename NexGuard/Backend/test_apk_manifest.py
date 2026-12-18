import io
import os
import struct
import tempfile
import unittest
import zipfile

from analyzers.apk_manifest import binary_elements, read_manifest
from analyzers.apk_analyzer import apk_analyze_basic


def binary_manifest():
    strings = ['manifest', 'package', 'org.example.app', 'uses-permission', 'name', 'android.permission.CAMERA']
    encoded = [bytes((len(s), len(s))) + s.encode() + b'\0' for s in strings]
    offsets, pos = [], 0
    for s in encoded:
        offsets.append(pos)
        pos += len(s)
    pool_data = b''.join(encoded)
    pool_data += b'\0' * (-len(pool_data) % 4)
    start = 28 + 4 * len(strings)
    pool = struct.pack('<HHIIIIII', 1, 28, start + len(pool_data), len(strings), 0, 0x100, start, 0)
    pool += b''.join(struct.pack('<I', n) for n in offsets) + pool_data
    def element(tag, key, value):
        attr = struct.pack('<IIIHBBI', 0xffffffff, key, value, 8, 0, 3, value)
        return (struct.pack('<HHIII', 0x102, 16, 56, 1, 0xffffffff) +
                struct.pack('<IIHHHHHH', 0xffffffff, tag, 20, 20, 1, 0, 0, 0) + attr)
    body = pool + element(0, 1, 2) + element(3, 4, 5)
    return struct.pack('<HHI', 3, 8, len(body) + 8) + body


class ManifestTests(unittest.TestCase):
    def test_binary_manifest_and_basic_analysis(self):
        elements = list(binary_elements(binary_manifest()))
        self.assertEqual(elements[0][1]['package'], 'org.example.app')
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'sample.apk')
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('AndroidManifest.xml', binary_manifest())
            result = apk_analyze_basic(path)
            self.assertIsNone(result['error'])
            self.assertEqual(result['metadata']['requested_permissions'], 1)
            self.assertEqual(len(result['indicators']), 1)

    def test_malformed_and_entity_xml_rejected(self):
        with self.assertRaises(ValueError):
            list(binary_elements(b'\x03\x00\x08\x00'))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'sample.apk')
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('AndroidManifest.xml', b'<!DOCTYPE x [<!ENTITY x "test">]><manifest/>')
            self.assertIsNotNone(apk_analyze_basic(path)['error'])
