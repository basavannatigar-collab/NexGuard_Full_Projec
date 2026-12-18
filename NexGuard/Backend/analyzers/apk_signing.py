"""Read bounded APK v2/v3 certificate fingerprints without verifying signatures."""
import hashlib
import struct
import zipfile

_MAGIC = b"APK Sig Block 42"
_SCHEMES = {0x7109871a: "v2", 0xf05368c0: "v3", 0x1b93ad61: "v3.1"}
_MAX_BLOCK = 1_000_000


def _field(data, offset=0, limit=None):
    if limit is None:
        limit = len(data)
    if offset + 4 > limit:
        raise ValueError("Truncated field")
    size = struct.unpack_from("<I", data, offset)[0]
    start = offset + 4
    end = start + size
    if end > limit:
        raise ValueError("Invalid field length")
    return data[start:end], end


def signing_fingerprints(path):
    """Return embedded signer fingerprints, without asserting signature validity."""
    try:
        with zipfile.ZipFile(path) as archive:
            central = archive.start_dir
        if central < 32:
            return None
        with open(path, "rb") as file:
            file.seek(central - 24)
            footer = file.read(24)
            if len(footer) != 24 or footer[8:] != _MAGIC:
                return None
            size = struct.unpack_from("<Q", footer)[0]
            if size < 24 or size > _MAX_BLOCK or size + 8 > central:
                return None
            file.seek(central - size - 8)
            block = file.read(size + 8)
        if len(block) != size + 8 or struct.unpack_from("<Q", block)[0] != size:
            return None
        offset, end = 8, len(block) - 24
        found = {}
        count = 0
        while offset < end:
            if offset + 12 > end or count >= 64:
                return None
            length, ident = struct.unpack_from("<QI", block, offset)
            if length < 4 or offset + 8 + length > end:
                return None
            if ident in _SCHEMES:
                value = memoryview(block)[offset + 12:offset + 8 + length]
                signers, _ = _field(value)
                pos, fingerprints = 0, []
                while pos < len(signers) and len(fingerprints) < 8:
                    signer, pos = _field(signers, pos)
                    signed, _ = _field(signer)
                    _, next_pos = _field(signed)
                    certificates, _ = _field(signed, next_pos)
                    cert, _ = _field(certificates)
                    if not 1 <= len(cert) <= 65536 or cert[0] != 0x30:
                        raise ValueError("Invalid certificate field")
                    fingerprints.append(hashlib.sha256(cert).hexdigest())
                if pos != len(signers) or not fingerprints:
                    raise ValueError("Invalid signer sequence")
                found[_SCHEMES[ident]] = fingerprints
            offset += 8 + length
            count += 1
        for scheme in ("v3.1", "v3", "v2"):
            if scheme in found:
                return {"scheme": scheme, "sha256": found[scheme]}
    except (OSError, ValueError, struct.error, zipfile.BadZipFile):
        return None
    return None
