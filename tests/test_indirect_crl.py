# coding: utf-8
"""
Integration tests for indirect CRL handling, based on the ordering semantics
and issuer inheritance rules of RFC 5280.

RFC 5280 5.2.5 defines the indirectCRL boolean of the issuing distribution
point extension: when TRUE, the CRL may contain revocation records for
certificates issued by CAs other than the CRL issuer.

RFC 5280 5.3.3 defines the certificateIssuer CRL entry extension:

 - it MUST be non-critical;
 - it identifies the certificate issuer associated with the entry;
 - entries without the extension belong to the certificate issuer named in
   the preceding entry (the "last seen" issuer), and the initial current
   certificate issuer is the CRL issuer from tbsCertList.issuer.

The tests below drive the full evidence-reading path - DER/PEM decoding,
per-entry interpretation (serial number, revocation reason, effective
certificate issuer) and re-encoding - against locally generated revocation
material in tests/fixtures/indirect_crl/. The expected effective issuer of
every entry is computed from the RFC rules in the test itself, so the
assertions encode the normative semantics rather than the library's current
feature set: information the library does not surface (cross-entry issuer
inheritance) is never treated as information the standard permits to be
missing.
"""

from __future__ import unicode_literals, division, absolute_import, print_function

import os
import unittest

from asn1crypto import crl, pem, x509

from ._unittest_compat import patch

patch()


tests_root = os.path.dirname(__file__)
fixtures_dir = os.path.join(tests_root, 'fixtures', 'indirect_crl')

UNKNOWN_CRL_EXT_OID = '1.2.840.113549.1.9.9.999.1'
UNKNOWN_ENTRY_EXT_OID = '1.2.840.113549.1.9.9.999.2'


def load_der(fixture_name):
    with open(os.path.join(fixtures_dir, fixture_name), 'rb') as f:
        return crl.CertificateList.load(f.read())


def directory_name_from_general_names(general_names):
    """
    Extracts the directoryName choice from a GeneralNames value, mirroring
    the selection rule used by RevokedCertificate.issuer_name.

    :param general_names:
        An x509.GeneralNames object or None

    :return:
        An x509.Name object or None
    """

    if general_names is None:
        return None
    for general_name in general_names:
        if general_name.name == 'directory_name':
            return general_name.chosen
    return None


def resolve_entry_issuers(cert_list):
    """
    Applies the RFC 5280 5.3.3 issuer inheritance rules to the entries of a
    CRL, walking the revokedCertificates sequence in its encoded order.

    The current certificate issuer starts as the CRL issuer. An entry that
    carries a certificateIssuer extension updates the current issuer; every
    other entry is attributed to the current issuer. This works for direct
    CRLs unchanged, since their entries never name an issuer and the current
    issuer therefore remains the CRL issuer throughout.

    :param cert_list:
        A crl.CertificateList object

    :return:
        A list of (RevokedCertificate, x509.Name) tuples in entry order
    """

    current_issuer = cert_list.issuer
    resolved = []
    for entry in cert_list['tbs_cert_list']['revoked_certificates']:
        named_issuer = directory_name_from_general_names(
            entry.certificate_issuer_value
        )
        if named_issuer is not None:
            current_issuer = named_issuer
        # Every entry has a determinable certificate issuer per RFC 5280;
        # None here would mean the input is not an interpretable CRL.
        resolved.append((entry, current_issuer))
    return resolved


class IndirectCRLTests(unittest.TestCase):

    # --- Decoding: RFC 5280 5.2.5 / 5.3.3 semantics -----------------------

    def test_indirect_crl_is_marked_indirect(self):
        cert_list = load_der('indirect.crl')
        idp = cert_list.issuing_distribution_point_value
        self.assertIsNotNone(idp)
        self.assertTrue(idp['indirect_crl'].native)
        self.assertIn('issuing_distribution_point', cert_list.critical_extensions)

    def test_direct_crl_is_not_marked_indirect(self):
        cert_list = load_der('direct.crl')
        idp = cert_list.issuing_distribution_point_value
        self.assertIsNotNone(idp)
        # Absent/default FALSE means the CRL is direct
        self.assertFalse(idp['indirect_crl'].native)

    def test_indirect_crl_entry_issuers_follow_inheritance_chain(self):
        cert_list = load_der('indirect.crl')
        crl_issuer = cert_list.issuer

        def expected_name(common_name):
            return x509.Name.build({
                'country_name': 'US',
                'organization_name': 'Indirect CRL Test Organization',
                'common_name': common_name,
            })

        expected_names = {
            'Evidence CRL Issuer': crl_issuer,
            'Issuing CA Alpha': expected_name('Issuing CA Alpha'),
            'Issuing CA Bravo': expected_name('Issuing CA Bravo'),
            'Issuing CA Charlie': expected_name('Issuing CA Charlie'),
        }
        expected_chain = [
            (0x1101, 'key_compromise', 'Evidence CRL Issuer'),
            (0x2201, 'ca_compromise', 'Issuing CA Alpha'),
            (0x2202, 'affiliation_changed', 'Issuing CA Alpha'),
            (0x3301, 'cessation_of_operation', 'Issuing CA Bravo'),
            (0x3302, 'certificate_hold', 'Issuing CA Bravo'),
            (0x1102, 'superseded', 'Evidence CRL Issuer'),
            (0x4401, 'privilege_withdrawn', 'Issuing CA Charlie'),
        ]

        resolved = resolve_entry_issuers(cert_list)
        self.assertEqual(len(expected_chain), len(resolved))
        for (entry, effective_issuer), expected in zip(resolved, expected_chain):
            serial, reason, issuer_cn = expected
            # Serial number and reason must be attributed to the actual
            # certificate issuer, not just the CRL issuer
            self.assertEqual(serial, entry['user_certificate'].native)
            self.assertEqual(reason, entry.crl_reason_value.native)
            self.assertIsNotNone(effective_issuer)
            # Compare the RDNSequence contents (RFC 5280 7.1 Name equality),
            # independent of the explicit [4] GeneralName tagging
            self.assertEqual(
                expected_names[issuer_cn],
                effective_issuer
            )

    def test_inherited_entries_have_no_certificate_issuer_extension(self):
        # The inheritance rule only applies because the entries omit the
        # extension; assert the structural precondition explicitly so the
        # expected attribution cannot silently come from per-entry data
        cert_list = load_der('indirect.crl')
        inherited_serials = {0x1101, 0x2202, 0x3302}
        for entry in cert_list['tbs_cert_list']['revoked_certificates']:
            if entry['user_certificate'].native in inherited_serials:
                self.assertIsNone(entry.certificate_issuer_value)

    def test_certificate_issuer_extension_is_non_critical(self):
        # RFC 5280 5.3.3: the certificateIssuer extension MUST NOT be marked
        # critical in a conforming CRL
        cert_list = load_der('indirect.crl')
        for entry in cert_list['tbs_cert_list']['revoked_certificates']:
            self.assertNotIn('certificate_issuer', entry.critical_extensions)

    def test_direct_crl_entries_belong_to_crl_issuer(self):
        cert_list = load_der('direct.crl')
        crl_issuer = cert_list.issuer
        expected = [
            (0x5501, 'key_compromise'),
            (0x5502, 'unspecified'),
            (0x5503, 'remove_from_crl'),
        ]
        resolved = resolve_entry_issuers(cert_list)
        self.assertEqual(len(expected), len(resolved))
        for (entry, effective_issuer), (serial, reason) in zip(resolved, expected):
            # Direct CRLs are interpreted against their own issuer; no entry
            # is allowed to redirect attribution via certificateIssuer
            self.assertIsNone(entry.certificate_issuer_value)
            self.assertEqual(serial, entry['user_certificate'].native)
            self.assertEqual(reason, entry.crl_reason_value.native)
            self.assertEqual(crl_issuer, effective_issuer)

    # --- Library capability boundary -------------------------------------

    def test_library_does_not_surface_inherited_issuer_identity(self):
        # Documents the current library gap without normalizing it: the
        # per-entry issuer_name convenience property only reflects an explicit
        # certificateIssuer extension and returns None for entries whose
        # issuer identity comes from the RFC 5280 inheritance rule. The
        # inherited identity is nonetheless recoverable from the encoded
        # evidence (see resolve_entry_issuers) and must not be treated as an
        # information loss permitted by the standard.
        cert_list = load_der('indirect.crl')
        inherited_serials = {0x1101, 0x2202, 0x3302}
        saw_inherited = False
        for entry in cert_list['tbs_cert_list']['revoked_certificates']:
            if entry['user_certificate'].native in inherited_serials:
                saw_inherited = True
                self.assertIsNone(entry.issuer_name)
        self.assertTrue(saw_inherited)

        # Entries that do carry the extension expose the directory name
        explicit = {
            0x2201: 'Issuing CA Alpha',
            0x3301: 'Issuing CA Bravo',
            0x1102: 'Evidence CRL Issuer',
            0x4401: 'Issuing CA Charlie',
        }
        for entry in cert_list['tbs_cert_list']['revoked_certificates']:
            serial = entry['user_certificate'].native
            if serial in explicit:
                self.assertIsNotNone(entry.issuer_name)
                self.assertEqual(
                    explicit[serial],
                    entry.issuer_name.native['common_name']
                )

    # --- Ordering and evidence traceability -------------------------------

    def test_entry_order_is_preserved_through_decode_and_reencode(self):
        cert_list = load_der('indirect.crl')
        original_serials = [
            entry['user_certificate'].native
            for entry in cert_list['tbs_cert_list']['revoked_certificates']
        ]
        self.assertEqual(
            [0x1101, 0x2201, 0x2202, 0x3301, 0x3302, 0x1102, 0x4401],
            original_serials
        )
        reencoded = crl.CertificateList.load(cert_list.dump())
        reencoded_serials = [
            entry['user_certificate'].native
            for entry in reencoded['tbs_cert_list']['revoked_certificates']
        ]
        self.assertEqual(original_serials, reencoded_serials)

    def test_unrecognized_crl_level_extension_survives_reencode(self):
        cert_list = load_der('indirect.crl')
        raw_extensions = [
            ext for ext in cert_list['tbs_cert_list']['crl_extensions']
            if ext['extn_id'].native == UNKNOWN_CRL_EXT_OID
        ]
        self.assertEqual(1, len(raw_extensions))
        unknown_ext = raw_extensions[0]
        self.assertFalse(unknown_ext['critical'].native)
        original_value = unknown_ext['extn_value'].native

        reencoded = crl.CertificateList.load(cert_list.dump())
        reencoded_unknown = [
            ext for ext in reencoded['tbs_cert_list']['crl_extensions']
            if ext['extn_id'].native == UNKNOWN_CRL_EXT_OID
        ]
        self.assertEqual(1, len(reencoded_unknown))
        self.assertEqual(original_value, reencoded_unknown[0]['extn_value'].native)

    def test_unrecognized_entry_extension_survives_reencode(self):
        def find_entry(cert_list, serial):
            for entry in cert_list['tbs_cert_list']['revoked_certificates']:
                if entry['user_certificate'].native == serial:
                    return entry
            self.fail('entry with serial %#x not found' % serial)

        def find_unknown(entry):
            extensions = [
                ext for ext in entry['crl_entry_extensions']
                if ext['extn_id'].native == UNKNOWN_ENTRY_EXT_OID
            ]
            self.assertEqual(1, len(extensions))
            return extensions[0]

        cert_list = load_der('indirect.crl')
        entry = find_entry(cert_list, 0x3302)
        unknown_ext = find_unknown(entry)
        # Criticality and opaque value must both remain traceable
        self.assertTrue(unknown_ext['critical'].native)
        self.assertIn(UNKNOWN_ENTRY_EXT_OID, entry.critical_extensions)
        original_value = unknown_ext['extn_value'].native
        # Known extensions next to it remain interpretable
        self.assertEqual('certificate_hold', entry.crl_reason_value.native)

        reencoded = crl.CertificateList.load(cert_list.dump())
        reencoded_entry = find_entry(reencoded, 0x3302)
        reencoded_unknown = find_unknown(reencoded_entry)
        self.assertTrue(reencoded_unknown['critical'].native)
        self.assertEqual(original_value, reencoded_unknown['extn_value'].native)
        self.assertEqual(
            'certificate_hold',
            reencoded_entry.crl_reason_value.native
        )

    def test_full_reencode_is_der_stable_and_evidence_identical(self):
        for fixture_name in ('indirect.crl', 'direct.crl'):
            with open(os.path.join(fixtures_dir, fixture_name), 'rb') as f:
                original_der = f.read()
            cert_list = crl.CertificateList.load(original_der)
            # DER round trip must reproduce the exact evidence bytes
            self.assertEqual(original_der, cert_list.dump(), fixture_name)
            reloaded = crl.CertificateList.load(cert_list.dump())
            self.assertEqual(original_der, reloaded.dump(), fixture_name)

    def test_pem_evidence_decodes_to_same_revocation_records(self):
        with open(os.path.join(fixtures_dir, 'indirect.pem'), 'rb') as f:
            pem_bytes = f.read()
        object_name, _headers, pem_der = pem.unarmor(pem_bytes)
        self.assertEqual('X509 CRL', object_name)

        with open(os.path.join(fixtures_dir, 'indirect.crl'), 'rb') as f:
            der_bytes = f.read()
        self.assertEqual(der_bytes, pem_der)

        pem_cert_list = crl.CertificateList.load(pem_der)
        resolved = resolve_entry_issuers(pem_cert_list)
        serials = [entry['user_certificate'].native for entry, _issuer in resolved]
        self.assertEqual(
            [0x1101, 0x2201, 0x2202, 0x3301, 0x3302, 0x1102, 0x4401],
            serials
        )
