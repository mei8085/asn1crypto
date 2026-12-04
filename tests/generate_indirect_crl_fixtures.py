# coding: utf-8
"""
Generates the local certificate revocation fixtures used by the indirect CRL
integration tests.

The generated CertificateList structures are built solely from asn1crypto
ASN.1 type classes - no real certificates, keys or signing operations are
involved. The signatureAlgorithm/signature fields carry a placeholder value
because these tests exercise the revocation record semantics of RFC 5280
(sections 5.2.5 and 5.3.3), not signature validation.

Two CRLs are emitted into tests/fixtures/indirect_crl/:

 - indirect.crl / indirect.pem
   A v2 indirect CRL (issuingDistributionPoint has indirectCRL=TRUE) whose
   revoked entries cover several certificate issuers. Entries without a
   certificateIssuer extension rely on the RFC 5280 "last seen issuer"
   inheritance rule. Both CRL-level and entry-level unrecognized extensions
   are included so their traceability through re-encoding can be checked.

 - direct.crl
   A v2 direct CRL (indirectCRL absent, i.e. FALSE). No entry carries a
   certificateIssuer extension, so every entry is attributed to the CRL
   issuer itself.

Run with:

    python -I tests/generate_indirect_crl_fixtures.py
"""

from __future__ import unicode_literals, division, absolute_import, print_function

import os
import sys

# Allow running both from the repository root and from inside tests/
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from asn1crypto import algos, core, crl, pem, x509  # noqa: E402


THIS_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = os.path.join(THIS_DIR, 'fixtures', 'indirect_crl')

# Unrecognized, privately-allocated extension OIDs
UNKNOWN_CRL_EXT_OID = '1.2.840.113549.1.9.9.999.1'
UNKNOWN_ENTRY_EXT_OID = '1.2.840.113549.1.9.9.999.2'

# Fixed timestamps so the generated DER is deterministic
THIS_UPDATE = core.UTCTime('261201000000Z')
NEXT_UPDATE = core.UTCTime('270101000000Z')

SIG_ALGO = algos.SignedDigestAlgorithm({'algorithm': 'sha256_rsa'})
# Placeholder signature; no key material exists for these test CRLs
SIGNATURE = core.OctetBitString(b'\x00' * 16)


def build_name(common_name):
    """
    :param common_name:
        A unicode string used as the CN of a US-based distinguished name

    :return:
        An asn1crypto.x509.Name object
    """

    return x509.Name.build({
        'country_name': 'US',
        'organization_name': 'Indirect CRL Test Organization',
        'common_name': common_name,
    })


CRL_ISSUER = build_name('Evidence CRL Issuer')
ISSUER_ALPHA = build_name('Issuing CA Alpha')
ISSUER_BRAVO = build_name('Issuing CA Bravo')
ISSUER_CHARLIE = build_name('Issuing CA Charlie')


def extension(ext_id, value, critical=False):
    """
    Builds a CRL entry extension from a parsed value or raw bytes.

    :param ext_id:
        A unicode string of an extension name/OID, or an OID object
    :param value:
        Either an asn1crypto.core.Asn1Value object (re-encoded through
        ParsableOctetString) or raw extension value bytes
    :param critical:
        A boolean for the critical flag

    :return:
        A crl.CRLEntryExtension object
    """

    if isinstance(value, core.Asn1Value):
        extn_value = core.ParsableOctetString(parsed=value)
    else:
        extn_value = core.ParsableOctetString(value)
    return crl.CRLEntryExtension({
        'extn_id': ext_id,
        'critical': critical,
        'extn_value': extn_value,
    })


def reason_ext(reason_name):
    return extension('crl_reason', crl.CRLReason(reason_name))


def certificate_issuer_ext(name):
    # RFC 5280 5.3.3: the certificateIssuer extension MUST be non-critical
    general_names = x509.GeneralNames([
        x509.GeneralName(name='directory_name', value=name)
    ])
    return extension('certificate_issuer', general_names, critical=False)


def unknown_entry_ext(critical, payload):
    # Raw OCTET STRING content: the library must keep unrecognized extension
    # values as opaque bytes rather than attempt to parse them
    return extension(
        crl.CRLEntryExtensionId(UNKNOWN_ENTRY_EXT_OID),
        core.OctetString(payload).dump(),
        critical=critical
    )


def revoked_entry(serial_number, revocation_date, extensions=None):
    source = {
        'user_certificate': core.Integer(serial_number),
        'revocation_date': core.UTCTime(revocation_date),
    }
    if extensions:
        source['crl_entry_extensions'] = crl.CRLEntryExtensions(extensions)
    return crl.RevokedCertificate(source)


def issuing_distribution_point_ext(indirect):
    idp = crl.IssuingDistributionPoint({
        'only_contains_user_certs': core.Boolean(True),
        'indirect_crl': core.Boolean(indirect),
    })
    return crl.TBSCertListExtension({
        'extn_id': 'issuing_distribution_point',
        'critical': True,
        'extn_value': core.ParsableOctetString(parsed=idp),
    })


def crl_number_ext(number):
    return crl.TBSCertListExtension({
        'extn_id': 'crl_number',
        'extn_value': core.ParsableOctetString(parsed=core.Integer(number)),
    })


def unknown_crl_ext():
    payload = b'evidence-crl-level-private-extension'
    return crl.TBSCertListExtension({
        'extn_id': crl.TBSCertListExtensionId(UNKNOWN_CRL_EXT_OID),
        'critical': False,
        'extn_value': core.ParsableOctetString(core.OctetString(payload).dump()),
    })


def build_certificate_list(issuer, entries, indirect, crl_number):
    tbs = crl.TbsCertList({
        'version': 'v2',
        'signature': SIG_ALGO,
        'issuer': issuer,
        'this_update': THIS_UPDATE,
        'next_update': NEXT_UPDATE,
        'revoked_certificates': crl.RevokedCertificates(entries),
        'crl_extensions': crl.TBSCertListExtensions([
            issuing_distribution_point_ext(indirect),
            crl_number_ext(crl_number),
            unknown_crl_ext(),
        ]),
    })
    return crl.CertificateList({
        'tbs_cert_list': tbs,
        'signature_algorithm': SIG_ALGO,
        'signature': SIGNATURE,
    })


def build_indirect_crl():
    """
    Entry ordering deliberately exercises RFC 5280 5.3.3 inheritance:

      1. serial 0x1101 - no certificateIssuer; CRL issuer (initial current)
      2. serial 0x2201 - certificateIssuer=Alpha; current issuer becomes Alpha
      3. serial 0x2202 - no extension; inherits Alpha
      4. serial 0x3301 - certificateIssuer=Bravo; current issuer becomes Bravo
      5. serial 0x3302 - no extension; inherits Bravo, plus unknown ext
      6. serial 0x1102 - certificateIssuer=CRL issuer; current resets
      7. serial 0x4401 - certificateIssuer=Charlie; current becomes Charlie
    """

    entries = [
        revoked_entry(
            0x1101, '261105090000Z',
            [reason_ext('key_compromise')]
        ),
        revoked_entry(
            0x2201, '261106100000Z',
            [reason_ext('ca_compromise'), certificate_issuer_ext(ISSUER_ALPHA)]
        ),
        revoked_entry(
            0x2202, '261107110000Z',
            [reason_ext('affiliation_changed')]
        ),
        revoked_entry(
            0x3301, '261108120000Z',
            [reason_ext('cessation_of_operation'), certificate_issuer_ext(ISSUER_BRAVO)]
        ),
        revoked_entry(
            0x3302, '261109130000Z',
            [reason_ext('certificate_hold'), unknown_entry_ext(True, b'bravo-private')]
        ),
        revoked_entry(
            0x1102, '261110140000Z',
            [reason_ext('superseded'), certificate_issuer_ext(CRL_ISSUER)]
        ),
        revoked_entry(
            0x4401, '261111150000Z',
            [reason_ext('privilege_withdrawn'), certificate_issuer_ext(ISSUER_CHARLIE)]
        ),
    ]
    return build_certificate_list(CRL_ISSUER, entries, indirect=True, crl_number=1001)


def build_direct_crl():
    """
    A direct CRL: indirectCRL is FALSE and no entry names a certificate
    issuer, so every revoked serial/reason belongs to the CRL issuer.
    """

    entries = [
        revoked_entry(
            0x5501, '261112160000Z',
            [reason_ext('key_compromise')]
        ),
        revoked_entry(
            0x5502, '261113170000Z',
            [reason_ext('unspecified')]
        ),
        revoked_entry(
            0x5503, '261114180000Z',
            [reason_ext('remove_from_crl'), unknown_entry_ext(False, b'direct-private')]
        ),
    ]
    direct_issuer = build_name('Direct Evidence CRL Issuer')
    return build_certificate_list(direct_issuer, entries, indirect=False, crl_number=2002)


def main():
    if not os.path.exists(OUT_DIR):
        os.makedirs(OUT_DIR)

    indirect = build_indirect_crl()
    indirect_der = indirect.dump()
    with open(os.path.join(OUT_DIR, 'indirect.crl'), 'wb') as f:
        f.write(indirect_der)
    with open(os.path.join(OUT_DIR, 'indirect.pem'), 'wb') as f:
        f.write(pem.armor('X509 CRL', indirect_der))

    direct = build_direct_crl()
    with open(os.path.join(OUT_DIR, 'direct.crl'), 'wb') as f:
        f.write(direct.dump())

    print('Wrote fixtures to %s:' % OUT_DIR)
    for name in sorted(os.listdir(OUT_DIR)):
        path = os.path.join(OUT_DIR, name)
        print('  %s (%d bytes)' % (name, os.path.getsize(path)))


if __name__ == '__main__':
    main()
