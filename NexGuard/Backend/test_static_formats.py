import os
import tempfile
import unittest

from analyzers.static_formats import inspect

try:
    from pypdf import PdfWriter
except ImportError:
    PdfWriter = None


class StaticFormatTests(unittest.TestCase):
    @unittest.skipIf(PdfWriter is None, 'pypdf is not installed')
    def test_generated_pdf_catalog(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'blank.pdf')
            writer = PdfWriter()
            writer.add_blank_page(width=72, height=72)
            writer.write(path)
            self.assertEqual(inspect(path, 'pdf')['status'], 'completed')

    def test_malformed_format_is_not_completed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'bad.exe')
            with open(path, 'wb') as stream:
                stream.write(b'not an executable')
            self.assertNotEqual(inspect(path, 'exe')['status'], 'completed')
