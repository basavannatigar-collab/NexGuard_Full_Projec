"""Bounded structural inspection for hosted PE and PDF files. No execution."""
import os

MAX_BYTES = 4_000_000


def inspect(path, extension):
    if extension not in ('exe', 'dll', 'scr', 'pdf'):
        return None
    if os.path.getsize(path) > MAX_BYTES:
        return {'status': 'not_run', 'detail': 'File exceeds the hosted inspection limit.'}
    try:
        if extension != 'pdf':
            import pefile
            pe = pefile.PE(path, fast_load=True)
            try:
                if len(pe.sections) > 96:
                    return {'status': 'not_run', 'detail': 'PE section count exceeds the inspection limit.'}
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
                imports = [entry.dll.decode('ascii', 'replace')[:100] for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])[:100]]
                return {'status': 'completed', 'detail': f'Read PE headers and {len(imports)} imported library names.', 'imports': imports}
            finally:
                pe.close()
        from pypdf import PdfReader, apply_configuration
        with apply_configuration(maximum_declared_stream_length=1_000_000, zlib_maximum_output_length=1_000_000,
                                 stream_decoding_work_maximum_length=2_000_000, array_maximum_element_count=10000,
                                 dictionary_maximum_element_count=10000):
            reader = PdfReader(path, strict=True, root_object_recovery_limit=1000,
                               xref_stream_maximum_entries=10000, xref_rebuild_maximum_entries=10000)
            if reader.is_encrypted:
                return {'status': 'not_run', 'detail': 'Encrypted PDF cannot be inspected without a password.'}
            root = reader.trailer['/Root']
            names = root.get('/Names')
            names = names.get_object() if names else {}
            flags = [key for key in ('/JavaScript', '/EmbeddedFiles') if key in names]
            if '/OpenAction' in root or '/AA' in root:
                flags.append('/OpenAction or /AA')
            return {'status': 'warning_found' if flags else 'completed', 'detail':
                    'PDF catalog signals: ' + ', '.join(flags) if flags else 'Read PDF catalog; no listed active-content keys found.'}
    except ImportError:
        return {'status': 'unavailable', 'detail': 'Static format library is not installed.'}
    except Exception:
        return {'status': 'failed', 'detail': 'File could not be parsed within inspection limits.'}
