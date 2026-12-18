"""Bounded, read-only Android manifest inspection without native dependencies."""
import struct
import xml.etree.ElementTree as ET
import zipfile

MAX_MANIFEST = 1024 * 1024
NO_INDEX = 0xffffffff


def binary_elements(data):
    def u16(p):
        return struct.unpack_from('<H', data, p)[0]

    def u32(p):
        return struct.unpack_from('<I', data, p)[0]

    def length8(p, end):
        if p >= end:
            raise ValueError('Truncated string')
        n = data[p]
        if n & 0x80:
            if p + 1 >= end:
                raise ValueError('Truncated string')
            return ((n & 0x7f) << 8) | data[p + 1], p + 2
        return n, p + 1

    def length16(p, end):
        if p + 2 > end:
            raise ValueError('Truncated string')
        n = u16(p)
        if n & 0x8000:
            if p + 4 > end:
                raise ValueError('Truncated string')
            return ((n & 0x7fff) << 16) | u16(p + 2), p + 4
        return n, p + 2

    if len(data) < 8 or u16(0) != 3 or u32(4) != len(data):
        raise ValueError('Invalid binary XML')
    strings = []
    def string(index):
        if index == NO_INDEX:
            return ''
        if index >= len(strings):
            raise ValueError('Invalid string index')
        return strings[index]

    p, chunks = u16(2), 0
    if p < 8:
        raise ValueError('Invalid header')
    while p < len(data):
        chunks += 1
        if chunks > 8192 or p + 8 > len(data):
            raise ValueError('Too many or truncated chunks')
        typ, header, size = u16(p), u16(p + 2), u32(p + 4)
        end = p + size
        if header < 8 or size < header or end > len(data):
            raise ValueError('Invalid chunk')
        if typ == 1:
            if header < 28:
                raise ValueError('Invalid string pool')
            count, flags, start = u32(p + 8), u32(p + 16), u32(p + 20)
            if count > 4096 or header + count * 4 > start or start > size:
                raise ValueError('Invalid string offsets')
            strings = []
            for i in range(count):
                q = p + start + u32(p + header + 4 * i)
                if not p + start <= q < end:
                    raise ValueError('Invalid string offset')
                if flags & 0x100:
                    _, q = length8(q, end)
                    n, q = length8(q, end)
                    encoding = 'utf-8'
                else:
                    n, q = length16(q, end)
                    n *= 2
                    encoding = 'utf-16le'
                if n > 65536 or q + n > end:
                    raise ValueError('Invalid string length')
                strings.append(data[q:q+n].decode(encoding, errors='strict'))
        elif typ == 0x102:
            if header < 16 or p + 36 > end:
                raise ValueError('Invalid element')
            ext = p + header
            if ext + 20 > end:
                raise ValueError('Invalid attributes')
            name = string(u32(ext + 4))
            offset, width, count = u16(ext + 8), u16(ext + 10), u16(ext + 12)
            if width < 20 or count > 256 or offset < 20 or ext + offset + width * count > end:
                raise ValueError('Invalid attributes')
            attrs = {}
            for i in range(count):
                a = ext + offset + i * width
                key, raw, kind, value = string(u32(a + 4)), u32(a + 8), data[a + 15], u32(a + 16)
                if raw != NO_INDEX:
                    val = string(raw)
                elif kind == 3:
                    val = string(value)
                elif kind == 0x12:
                    val = 'true' if value else 'false'
                elif kind in (0x10, 0x11):
                    val = str(value)
                else:
                    continue
                attrs[key] = val[:300]
            yield name, attrs
        p = end


def read_manifest(path):
    with zipfile.ZipFile(path) as archive:
        entries = [i for i in archive.infolist() if i.filename == 'AndroidManifest.xml']
        if len(entries) != 1:
            raise ValueError('Manifest missing or duplicated')
        entry = entries[0]
        if entry.file_size > MAX_MANIFEST or entry.file_size > max(4096, entry.compress_size * 50):
            raise ValueError('Manifest exceeds limits')
        with archive.open(entry) as stream:
            data = stream.read(MAX_MANIFEST + 1)
        if len(data) > MAX_MANIFEST:
            raise ValueError('Manifest exceeds limits')
        if data.lstrip().startswith(b'<'):
            if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
                raise ValueError('Unsupported XML declarations')
            root = ET.fromstring(data)
            elements = ((e.tag.rsplit('}', 1)[-1], {k.rsplit('}', 1)[-1]: v[:300] for k, v in e.attrib.items()}) for e in root.iter())
        else:
            elements = binary_elements(data)
        metadata = {'manifest_parsed': False, 'debuggable': False, 'exported_activities': 0,
                    'exported_services': 0, 'exported_receivers': 0, 'exported_providers': 0,
                    'requested_permissions': 0, 'cert_sha256': 'Not verified', 'cert_subject': 'Unavailable'}
        permissions = []
        for index, (tag, attrs) in enumerate(elements):
            if index >= 8192:
                raise ValueError('Too many manifest elements')
            if tag == 'manifest':
                metadata.update(manifest_parsed=True, package_name=attrs.get('package', 'Unknown'),
                                version_name=attrs.get('versionName', 'Unknown'), version_code=attrs.get('versionCode', 'Unknown'))
            elif tag == 'uses-sdk':
                metadata.update(min_sdk=attrs.get('minSdkVersion', 'Unknown'), target_sdk=attrs.get('targetSdkVersion', 'Unknown'))
            elif tag in ('uses-permission', 'uses-permission-sdk-23'):
                if attrs.get('name'):
                    permissions.append(attrs['name'])
            elif tag == 'application':
                metadata['debuggable'] = attrs.get('debuggable', '').lower() == 'true'
            elif tag in ('activity', 'activity-alias', 'service', 'receiver', 'provider') and attrs.get('exported', '').lower() == 'true':
                key = {'activity': 'exported_activities', 'activity-alias': 'exported_activities',
                       'service': 'exported_services', 'receiver': 'exported_receivers', 'provider': 'exported_providers'}[tag]
                metadata[key] += 1
        if not metadata['manifest_parsed']:
            raise ValueError('Invalid manifest')
        metadata['requested_permissions'] = len(permissions)
        metadata['exported_total'] = sum(metadata[k] for k in ('exported_activities', 'exported_services', 'exported_receivers', 'exported_providers'))
        metadata['exported_scope'] = 'Explicit declarations only'
        return metadata, permissions
