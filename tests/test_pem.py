# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import unittest
import sys
import os

from asn1crypto import pem, util

from .unittest_data import data_decorator, data
from ._unittest_compat import patch

patch()

if sys.version_info < (3,):
    byte_cls = str
    num_cls = long  # noqa
else:
    byte_cls = bytes
    num_cls = int


tests_root = os.path.dirname(__file__)
fixtures_dir = os.path.join(tests_root, 'fixtures')


@data_decorator
class PEMTests(unittest.TestCase):

    @staticmethod
    def detect_files():
        return (
            (
                'keys/test-der.crt',
                False
            ),
            (
                'keys/test-inter-der.crt',
                False
            ),
            (
                'keys/test-third-der.crt',
                False
            ),
            (
                'keys/test.crt',
                True
            ),
            (
                'keys/test-inter.crt',
                True
            ),
            (
                'keys/test-third.crt',
                True
            ),
        )

    @data('detect_files')
    def detect(self, relative_path, is_pem):
        with open(os.path.join(fixtures_dir, relative_path), 'rb') as f:
            byte_string = f.read()
        self.assertEqual(is_pem, pem.detect(byte_string))

    @staticmethod
    def unarmor_armor_files():
        return (
            (
                'keys/test.crt',
                'keys/test-der.crt',
                'CERTIFICATE',
                {}
            ),
            (
                'keys/test-inter.crt',
                'keys/test-inter-der.crt',
                'CERTIFICATE',
                {}
            ),
            (
                'keys/test-third.crt',
                'keys/test-third-der.crt',
                'CERTIFICATE',
                {}
            ),
            (
                'keys/test-pkcs8.key',
                'keys/test-pkcs8-der.key',
                'PRIVATE KEY',
                {}
            ),
            (
                'test-third.csr',
                'test-third-der.csr',
                'CERTIFICATE REQUEST',
                {}
            ),
            (
                'keys/test-aes128.key',
                'keys/test-aes128-der.key',
                'RSA PRIVATE KEY',
                util.OrderedDict([
                    ('Proc-Type', '4,ENCRYPTED'),
                    ('DEK-Info', 'AES-128-CBC,01F6EE04516C912788B11BD7377626C2')
                ])
            ),
        )

    @data('unarmor_armor_files')
    def unarmor(self, relative_path, expected_bytes_filename, expected_type_name, expected_headers):
        with open(os.path.join(fixtures_dir, relative_path), 'rb') as f:
            byte_string = f.read()

        type_name, headers, decoded_bytes = pem.unarmor(byte_string)
        self.assertEqual(expected_type_name, type_name)
        self.assertEqual(expected_headers, headers)
        with open(os.path.join(fixtures_dir, expected_bytes_filename), 'rb') as f:
            expected_bytes = f.read()
            self.assertEqual(expected_bytes, decoded_bytes)

    def test_unarmor_multiple(self):
        data = self.unarmor_armor_files()
        input_data = b''
        der_data = []
        for pem_file, der_file in ((data[0][0], data[0][1]), (data[1][0], data[1][1])):
            with open(os.path.join(fixtures_dir, pem_file), 'rb') as f:
                input_data += f.read() + b'\n'
            with open(os.path.join(fixtures_dir, der_file), 'rb') as f:
                der_data.append(f.read())
        i = 0
        for name, headers, der_bytes in pem.unarmor(input_data, True):
            self.assertEqual('CERTIFICATE', name)
            self.assertEqual({}, headers)
            self.assertEqual(der_data[i], der_bytes)
            i += 1
        self.assertEqual(2, i)

    @data('unarmor_armor_files')
    def unarmor_offsets(self, relative_path, expected_bytes_filename, expected_type_name, expected_headers):
        with open(os.path.join(fixtures_dir, relative_path), 'rb') as f:
            original_block = f.read()
        with open(os.path.join(fixtures_dir, expected_bytes_filename), 'rb') as f:
            expected_bytes = f.read()

        # Wrap the block in explanatory text that must not become evidence
        bundle = b'forensic collection notes for host web01\n' + original_block + \
            b'\nthis line is outside of the block\n'

        result = pem.unarmor(bundle, offsets=True)
        self.assertEqual(5, len(result))
        type_name, headers, decoded_bytes, block_start, block_end = result

        self.assertEqual(expected_type_name, type_name)
        self.assertEqual(expected_headers, headers)
        self.assertEqual(expected_bytes, decoded_bytes)

        # The range points back at the exact, unmodified original PEM block
        self.assertEqual(original_block, bundle[block_start:block_end])
        self.assertEqual(bundle.index(b'-----BEGIN'), block_start)
        self.assertNotIn(b'forensic collection notes', bundle[block_start:block_end])
        self.assertNotIn(b'outside of the block', bundle[block_start:block_end])

        # The re-sliced original fragment keeps the same identity and DER
        re_name, re_headers, re_der = pem.unarmor(bundle[block_start:block_end])
        self.assertEqual(type_name, re_name)
        self.assertEqual(headers, re_headers)
        self.assertEqual(decoded_bytes, re_der)

        # Offsets are plain ints forming a valid half-open range
        self.assertIsInstance(block_start, num_cls)
        self.assertIsInstance(block_end, num_cls)
        self.assertLessEqual(0, block_start)
        self.assertLess(block_start, block_end)
        self.assertLessEqual(block_end, len(bundle))

    def test_unarmor_offsets_default_unchanged(self):
        with open(os.path.join(fixtures_dir, 'keys/test.crt'), 'rb') as f:
            byte_string = f.read()

        # Without offsets the result stays the original 3-element tuple, both
        # for a single block and the generator form
        result = pem.unarmor(byte_string)
        self.assertEqual(3, len(result))
        for tuple_value in pem.unarmor(byte_string, multiple=True):
            self.assertEqual(3, len(tuple_value))

        result_offset = pem.unarmor(byte_string, offsets=True)
        self.assertEqual(result[0:3], result_offset[0:3])

    def test_unarmor_offsets_multiple(self):
        data = self.unarmor_armor_files()
        input_data = b''
        original_blocks = []
        for pem_file, der_file in ((data[0][0], data[0][1]), (data[1][0], data[1][1])):
            with open(os.path.join(fixtures_dir, pem_file), 'rb') as f:
                block = f.read()
            input_data += b'notes before block\n' + block + b'notes after block\n'
            original_blocks.append(block)

        results = list(pem.unarmor(input_data, multiple=True, offsets=True))
        self.assertEqual(2, len(results))

        previous_end = -1
        for i, (name, headers, der_bytes, block_start, block_end) in enumerate(results):
            self.assertEqual('CERTIFICATE', name)
            self.assertEqual({}, headers)
            fragment = input_data[block_start:block_end]

            # Exact original bytes, with all explanatory text excluded
            self.assertEqual(original_blocks[i], fragment)
            self.assertNotIn(b'notes before block', fragment)
            self.assertNotIn(b'notes after block', fragment)

            # Ranges are ordered and never overlap
            self.assertLess(previous_end, block_start)
            previous_end = block_end

            # Re-sliced fragment round-trips to the same identity and DER
            re_name, _, re_der = pem.unarmor(fragment)
            self.assertEqual(name, re_name)
            self.assertEqual(der_bytes, re_der)

    def test_unarmor_offsets_crlf(self):
        with open(os.path.join(fixtures_dir, 'keys/test.crt'), 'rb') as f:
            block = f.read()
        crlf_block = block.replace(b'\n', b'\r\n')
        bundle = b'windows line ending notes\r\n' + crlf_block + b'trailer'

        type_name, headers, der_bytes, block_start, block_end = pem.unarmor(bundle, offsets=True)
        # Original CRLF bytes are preserved verbatim in the evidence slice
        self.assertEqual(crlf_block, bundle[block_start:block_end])
        self.assertEqual(bundle.index(b'-----BEGIN'), block_start)
        self.assertEqual(len(bundle) - len(b'trailer'), block_end)

    def test_unarmor_offsets_no_trailing_newline(self):
        with open(os.path.join(fixtures_dir, 'keys/test.crt'), 'rb') as f:
            block = f.read().rstrip(b'\n')
        bundle = b'notes\n' + block

        type_name, headers, der_bytes, block_start, block_end = pem.unarmor(bundle, offsets=True)
        self.assertEqual(block, bundle[block_start:block_end])
        # A block ending at EOF has no line ending to include
        self.assertEqual(len(bundle), block_end)

    def test_unarmor_offsets_malformed(self):
        # Incomplete/invalid inputs keep their explainable failure boundary
        # regardless of whether offsets are requested
        for byte_string in (
            b'just plain text without any blocks\n',
            b'-----BEGIN CERTIFICATE-----\nAAAA\n',
            b'-----END CERTIFICATE-----\n',
        ):
            with self.assertRaises(ValueError):
                pem.unarmor(byte_string)
            with self.assertRaises(ValueError):
                pem.unarmor(byte_string, offsets=True)

        # The generator stays lazy and only fails when iterated
        generator = pem.unarmor(
            b'-----BEGIN CERTIFICATE-----\n',
            multiple=True,
            offsets=True
        )
        with self.assertRaises(ValueError):
            list(generator)

    @data('unarmor_armor_files')
    def armor(self, expected_bytes_filename, relative_path, type_name, headers):
        with open(os.path.join(fixtures_dir, relative_path), 'rb') as f:
            byte_string = f.read()

        encoded_bytes = pem.armor(type_name, byte_string, headers=headers)
        with open(os.path.join(fixtures_dir, expected_bytes_filename), 'rb') as f:
            expected_bytes = f.read()
            # In case a user on Windows has CRLF translation on in Git.
            # Ran into this with the GitHub Actions Windows environments.
            expected_bytes = expected_bytes.replace(b'\r\n', b'\n')
            self.assertEqual(expected_bytes, encoded_bytes)

    def test_armor_wrong_type(self):
        with self.assertRaisesRegex(TypeError, 'type_name must be a unicode string'):
            pem.armor(b'CERTIFICATE', b'')

    def test_armor_wrong_type2(self):
        with self.assertRaisesRegex(TypeError, 'der_bytes must be a byte string'):
            pem.armor('CERTIFICATE', '')

    def test_detect_wrong_type(self):
        with self.assertRaisesRegex(TypeError, 'byte_string must be a byte string'):
            pem.detect('CERTIFICATE')
