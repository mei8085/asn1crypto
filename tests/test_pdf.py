# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import os
import sys
import unittest

from asn1crypto import cms, crl, ocsp, pdf
from asn1crypto.core import ObjectIdentifier

from ._unittest_compat import patch

patch()

if sys.version_info < (3,):
    byte_cls = str
else:
    byte_cls = bytes

tests_root = os.path.dirname(__file__)
fixtures_dir = os.path.join(tests_root, 'fixtures')


def _signer_id(certificate_list, serial):
    return cms.SignerIdentifier({
        'issuer_and_serial_number': {
            'issuer': certificate_list['tbs_cert_list']['issuer'],
            'serial_number': serial,
        }
    })


def _signer_info(signer_id, signed_attrs=None, unsigned_attrs=None):
    return cms.SignerInfo({
        'version': 'v1',
        'sid': signer_id,
        'digest_algorithm': {'algorithm': 'sha256'},
        'signed_attrs': signed_attrs,
        'signature_algorithm': {'algorithm': 'sha256_rsa'},
        'signature': b'\x00' * 8,
        'unsigned_attrs': unsigned_attrs,
    })


def _signed_data(signer_infos, content=b'hello'):
    return cms.SignedData({
        'version': 'v3',
        'digest_algorithms': [{'algorithm': 'sha256'}],
        'encap_content_info': {
            'content_type': 'data',
            'content': content,
        },
        'signer_infos': signer_infos,
    })


def _content_info(signed_data):
    return cms.ContentInfo({
        'content_type': 'signed_data',
        'content': signed_data,
    })


def _resolve(content_info, location):
    node = content_info
    for segment in location:
        node = node[segment]
    return node


class RevocationArchivalStructureTests(unittest.TestCase):

    def test_attribute_oid_mappings(self):
        # The Adobe PDF spelling and the RFC 3852 spelling both map to the
        # RevocationInfoArchival value set.
        self.assertEqual(
            'adobe_revocation_info_archival',
            cms.CMSAttributeType('1.2.840.113583.1.1.8').native
        )
        self.assertEqual(
            'revocation_info_archival',
            cms.CMSAttributeType('1.2.840.113549.1.9.16.2.22').native
        )
        self.assertIs(
            cms.CMSAttribute._oid_specs['adobe_revocation_info_archival'],
            pdf.SetOfRevocationInfoArchival
        )
        self.assertIs(
            cms.CMSAttribute._oid_specs['revocation_info_archival'],
            pdf.SetOfRevocationInfoArchival
        )

    def test_roundtrip_preserves_encoding(self):
        with open(os.path.join(fixtures_dir, 'ocsp_response'), 'rb') as f:
            an_ocsp = ocsp.OCSPResponse.load(f.read())
        archival = pdf.RevocationInfoArchival({'ocsp': [an_ocsp]})
        reloaded = pdf.RevocationInfoArchival.load(archival.dump())
        self.assertEqual(archival.dump(), reloaded.dump())
        self.assertEqual(archival.native, reloaded.native)


class RevocationArchiveIndexTests(unittest.TestCase):

    def setUp(self):
        with open(os.path.join(fixtures_dir, 'eid2011.crl'), 'rb') as f:
            self.crl_bytes = f.read()
        with open(os.path.join(fixtures_dir, 'ocsp_response'), 'rb') as f:
            self.ocsp_bytes = f.read()
        self.a_crl = crl.CertificateList.load(self.crl_bytes)
        self.an_ocsp = ocsp.OCSPResponse.load(self.ocsp_bytes)
        self.other = pdf.OtherRevInfo({
            'type': '1.3.6.1.5.5.7.16.99',
            'value': b'\x01\x02\x03',
        })

    def _archival(self, **kwargs):
        return pdf.RevocationInfoArchival(kwargs)

    def _attribute(self, name, values):
        return cms.CMSAttribute({
            'type': name,
            'values': pdf.SetOfRevocationInfoArchival(values),
        })

    def test_indexes_all_categories_with_structure(self):
        archival_one = self._archival(
            crl=[self.a_crl],
            ocsp=[self.an_ocsp],
            other_rev_info=[self.other],
        )
        archival_two = self._archival(crl=[self.a_crl])
        adobe_attr = self._attribute(
            'adobe_revocation_info_archival',
            [archival_one, archival_two],
        )
        rfc_attr = self._attribute(
            'revocation_info_archival',
            [self._archival(ocsp=[self.an_ocsp])],
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 1),
                signed_attrs=cms.CMSAttributes([adobe_attr]),
                unsigned_attrs=cms.CMSAttributes([rfc_attr]),
            )
        ]))
        encoded = content_info.dump()
        parsed = cms.ContentInfo.load(encoded)

        index = pdf.revocation_archive_index(parsed)

        self.assertEqual(2, len(index['attributes']))
        self.assertEqual(
            ['adobe_revocation_info_archival', 'revocation_info_archival'],
            [a['attribute_type'] for a in index['attributes']]
        )

        evidence = index['evidence']
        self.assertEqual(5, len(evidence))
        self.assertEqual(
            ['crl', 'crl', 'ocsp', 'other_rev_info', 'ocsp'],
            [e['category'] for e in evidence]
        )
        self.assertEqual(['parsed'] * 5, [e['state'] for e in evidence])
        self.assertTrue(all(e['error'] is None for e in evidence))

        # Fixed key order for every entry.
        expected_keys = [
            'category', 'state', 'attribute_type', 'location',
            'evidence', 'info', 'error',
        ]
        for entry in evidence:
            self.assertEqual(expected_keys, list(entry.keys()))

        # Structured information is provided for the recognizable proofs.
        crl_info = evidence[0]['info']
        self.assertEqual(15752, crl_info['revoked_certificate_count'])
        self.assertIn('common_name', crl_info['issuer'])
        self.assertIsNotNone(crl_info['this_update'])

        ocsp_info = evidence[2]['info']
        self.assertEqual('successful', ocsp_info['response_status'])
        self.assertEqual('basic_ocsp_response', ocsp_info['response_type'])
        self.assertEqual(['good'], ocsp_info['cert_statuses'])
        self.assertEqual(1, ocsp_info['single_response_count'])
        self.assertIsNotNone(ocsp_info['produced_at'])

        other_info = evidence[3]['info']
        self.assertEqual('1.3.6.1.5.5.7.16.99', other_info['type'])
        self.assertEqual(b'\x01\x02\x03', other_info['value'])

    def test_locations_resolve_to_original_encoding(self):
        attr = self._attribute(
            'adobe_revocation_info_archival',
            [self._archival(crl=[self.a_crl], ocsp=[self.an_ocsp])],
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 2),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        encoded = content_info.dump()
        parsed = cms.ContentInfo.load(encoded)
        index = pdf.revocation_archive_index(parsed)

        # Every evidence location walks back to the exact embedded bytes.
        for entry in index['evidence']:
            resolved = _resolve(parsed, entry['location'])
            self.assertEqual(resolved.dump(), entry['evidence'])

        # Attribute locations resolve to the exact original attribute object.
        for attribute in index['attributes']:
            resolved = _resolve(parsed, attribute['location'])
            self.assertEqual(resolved.dump(), attribute['encoding'])

        # The raw evidence is byte-for-byte the embedded CRL/OCSP encoding.
        by_category = dict((e['category'], e) for e in index['evidence'])
        self.assertEqual(self.crl_bytes, by_category['crl']['evidence'])
        self.assertEqual(self.ocsp_bytes, by_category['ocsp']['evidence'])

    def test_indexing_does_not_rewrite_the_message(self):
        attr = self._attribute(
            'adobe_revocation_info_archival',
            [self._archival(ocsp=[self.an_ocsp])],
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 3),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        encoded = content_info.dump()
        parsed = cms.ContentInfo.load(encoded)
        snapshot = parsed.dump()

        pdf.revocation_archive_index(parsed)

        self.assertEqual(snapshot, parsed.dump())
        self.assertEqual(encoded, parsed.dump())

    def test_accepts_encoded_byte_string(self):
        attr = self._attribute(
            'revocation_info_archival',
            [self._archival(ocsp=[self.an_ocsp])],
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 4),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        encoded = content_info.dump()

        from_bytes = pdf.revocation_archive_index(encoded)
        from_object = pdf.revocation_archive_index(
            cms.ContentInfo.load(encoded)
        )
        self.assertEqual(
            [e['location'] for e in from_bytes['evidence']],
            [e['location'] for e in from_object['evidence']]
        )
        self.assertEqual(1, len(from_bytes['evidence']))

    def test_non_archival_attributes_are_ignored(self):
        message_digest = cms.CMSAttribute({
            'type': 'message_digest',
            'values': cms.SetOfOctetString([b'abc']),
        })
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 5),
                signed_attrs=cms.CMSAttributes([message_digest]),
            )
        ]))
        index = pdf.revocation_archive_index(content_info)
        self.assertEqual([], index['attributes'])
        self.assertEqual([], index['evidence'])

    def test_unparseable_proof_keeps_raw_evidence_and_category(self):
        # A structurally valid archival whose ocsp field contains something
        # that is not an OCSPResponse.
        bad_proof = b'\x30\x03\x02\x01\x01'
        inner_sequence_of = b'\x30' + byte_cls([len(bad_proof)]) + bad_proof
        ocsp_explicit = b'\xa1' + byte_cls([len(inner_sequence_of)]) + \
            inner_sequence_of
        archival_bytes = b'\x30' + byte_cls([len(ocsp_explicit)]) + \
            ocsp_explicit
        archival = pdf.RevocationInfoArchival.load(archival_bytes)

        attr = self._attribute(
            'adobe_revocation_info_archival', [archival]
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 6),
                signed_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        encoded = content_info.dump()
        parsed = cms.ContentInfo.load(encoded)
        index = pdf.revocation_archive_index(parsed)

        self.assertEqual(1, len(index['evidence']))
        entry = index['evidence'][0]
        self.assertEqual('unparseable', entry['state'])
        self.assertEqual('ocsp', entry['category'])
        self.assertEqual(bad_proof, entry['evidence'])
        self.assertIsNone(entry['info'])
        self.assertIn('ValueError', entry['error'])
        # The raw evidence remains traceable through the location path.
        self.assertEqual(bad_proof, _resolve(parsed, entry['location']).dump())
        # The message itself is untouched.
        self.assertEqual(encoded, parsed.dump())

    def test_unexplained_archival_value_kept_as_unknown_format(self):
        # An attribute value that parses as a SEQUENCE but has none of the
        # three tagged RevocationInfoArchival fields.
        bad_value = b'\x30\x03\x02\x01\x05'
        oid = ObjectIdentifier('1.2.840.113583.1.1.8').dump()
        value_set = b'\x31' + byte_cls([len(bad_value)]) + bad_value
        attribute_bytes = b'\x30' + byte_cls([len(oid) + len(value_set)]) + \
            oid + value_set
        attr = cms.CMSAttribute.load(attribute_bytes)

        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 7),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        encoded = content_info.dump()
        parsed = cms.ContentInfo.load(encoded)
        index = pdf.revocation_archive_index(parsed)

        # The attribute is still recorded with its full raw encoding.
        self.assertEqual(1, len(index['attributes']))
        self.assertEqual(1, len(index['evidence']))
        entry = index['evidence'][0]
        self.assertEqual('unknown_format', entry['state'])
        self.assertIsNone(entry['category'])
        self.assertEqual(bad_value, entry['evidence'])
        self.assertIsNone(entry['info'])
        self.assertTrue(len(entry['error']) > 0)
        self.assertEqual(bad_value, _resolve(parsed, entry['location']).dump())

    def test_multiple_signer_infos_are_indexed_separately(self):
        archival = self._archival(ocsp=[self.an_ocsp])

        def make_signer(serial):
            attr = self._attribute(
                'revocation_info_archival', [archival]
            )
            return _signer_info(
                _signer_id(self.a_crl, serial),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )

        content_info = _content_info(_signed_data([
            make_signer(10), make_signer(11),
        ]))
        index = pdf.revocation_archive_index(content_info)

        self.assertEqual(2, len(index['evidence']))
        signer_indices = [
            entry['location'][2] for entry in index['evidence']
        ]
        self.assertEqual([0, 1], signer_indices)
        for entry in index['evidence']:
            self.assertEqual('ocsp', entry['category'])
            self.assertEqual('parsed', entry['state'])

    def test_empty_archival_records_attribute_but_no_evidence(self):
        # A valid, empty RevocationInfoArchival carries no proofs, but the
        # containing attribute must still be on record.
        empty_archival = pdf.RevocationInfoArchival.load(b'\x30\x00')
        attr = self._attribute(
            'adobe_revocation_info_archival', [empty_archival]
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 9),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        encoded = content_info.dump()
        parsed = cms.ContentInfo.load(encoded)
        index = pdf.revocation_archive_index(parsed)

        self.assertEqual(1, len(index['attributes']))
        self.assertEqual([], index['evidence'])
        self.assertEqual(encoded, parsed.dump())

    def test_invalid_input_raises_type_error(self):
        with self.assertRaises(TypeError):
            pdf.revocation_archive_index(42)

    def test_ocsp_response_without_response_bytes_is_summarized(self):
        # A status-only OCSP response (no response_bytes) must summarize
        # without raising, recording only the status.
        status_only = ocsp.OCSPResponse.load(bytes.fromhex('30030a0102'))
        info = pdf._summarize_ocsp(status_only)
        self.assertEqual('internal_error', info['response_status'])
        self.assertIsNone(info['response_type'])
        self.assertIsNone(info['responder_id'])
        self.assertEqual(0, info['single_response_count'])
        self.assertEqual([], info['cert_statuses'])

    def test_ber_envelope_preserves_evidence_bytes(self):
        from asn1crypto import parser

        attr = self._attribute(
            'adobe_revocation_info_archival',
            [self._archival(ocsp=[self.an_ocsp])],
        )
        content_info = _content_info(_signed_data([
            _signer_info(
                _signer_id(self.a_crl, 8),
                unsigned_attrs=cms.CMSAttributes([attr]),
            )
        ]))
        der = content_info.dump()

        # Re-encode only the outer ContentInfo TLV as indefinite-length BER,
        # leaving every nested element (and the evidence) in DER.
        (cls, method, tag, header, content, trailer), consumed = parser._parse(
            der, len(der), 0
        )
        ber = byte_cls([cls * 64 + 32 + tag]) + b'\x80' + content + b'\x00\x00'

        parsed = cms.ContentInfo.load(ber)
        index = pdf.revocation_archive_index(parsed)
        self.assertEqual(1, len(index['evidence']))
        entry = index['evidence'][0]
        self.assertEqual(self.ocsp_bytes, entry['evidence'])
        self.assertEqual(
            self.ocsp_bytes,
            _resolve(parsed, entry['location']).dump()
        )
