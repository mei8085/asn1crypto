# coding: utf-8
"""
Unit tests for RSASSA-PSS parameter interpretation.

The tests in this module protect the two facts a signature audit needs for
every RSASSA-PSS AlgorithmIdentifier (OID 1.2.840.113549.1.1.10):

  1. the *effective* parameters the verifier must use, obtained after the
     ASN.1 DEFAULT values of RSASSA-PSS-params are applied; and
  2. the *declaration evidence* carried by the original DER bytes - which of
     the four fields were actually encoded, versus omitted so that the
     semantic default is invoked.

A semantic default and an omitted field are therefore deliberately treated
as different evidence.  The digest algorithm (``hashAlgorithm``) and the
hash inside the mask-generation algorithm (``maskGenAlgorithm.parameters``)
are independent parameters: the ASN.1 default for the latter is MGF1 with
SHA-1 even when ``hashAlgorithm`` is SHA-256 (RFC 4055 section 3.1; the
"same hash" advice in RFC 8017 section 9.1 is a recommendation, not the
ASN.1 DEFAULT).

All expected bytes and values are derived from the normative material in
``tests/pss_params_algorithm_material.md`` (RFC 4055 sections 2.1, 2.2,
3.1 and Appendix A; RFC 8017 section A.2.3/9.1; X.690 DER encoding rules).
The small DER oracle below is intentionally independent of asn1crypto's
ASN.1 classes so that the expectations are not copied from the
implementation under test.

The audit-evidence contract tests named ``test_audit_gap_*`` encode behaviour
the current implementation does not yet provide / gets wrong relative to
the specification.  They are intentionally left failing (not skipped or
weakened); each failure message and the material document pin the exact
node id, the spec clause and the implementation location.
"""
from __future__ import unicode_literals, division, absolute_import, print_function

import os
import unittest

from asn1crypto import algos, keys, pem, x509  # noqa: F401  (x509 used via fixture)

from ._unittest_compat import patch

patch()


tests_root = os.path.dirname(__file__)
fixtures_dir = os.path.join(tests_root, 'fixtures')


# ---------------------------------------------------------------------------
# Algorithm constants (OID arcs and hand-derived DER vectors)
# ---------------------------------------------------------------------------

OID_SHA1 = '1.3.14.3.2.26'
OID_SHA224 = '2.16.840.1.101.3.4.2.4'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
OID_SHA384 = '2.16.840.1.101.3.4.2.2'
OID_SHA512 = '2.16.840.1.101.3.4.2.3'
OID_SHA3_256 = '2.16.840.1.101.3.4.2.8'
OID_MGF1 = '1.2.840.113549.1.1.8'
OID_RSASSA_PSS = '1.2.840.113549.1.1.10'

OID_DOTTED_TO_NAME = {
    OID_SHA1: 'sha1',
    OID_SHA224: 'sha224',
    OID_SHA256: 'sha256',
    OID_SHA384: 'sha384',
    OID_SHA512: 'sha512',
    OID_SHA3_256: 'sha3_256',
    OID_MGF1: 'mgf1',
    OID_RSASSA_PSS: 'rsassa_pss',
}

PSS_FIELD_NAMES = (
    'hash_algorithm',
    'mask_gen_algorithm',
    'salt_length',
    'trailer_field',
)

# RSASSA-PSS-params ::= SEQUENCE { ... } with every field omitted.
# This is the DER encoding of the four ASN.1 DEFAULT values
# (sha1Identifier, mgf1SHA1Identifier, 20, trailerFieldBC).
EMPTY_PARAMS_HEX = '3000'

# RFC 4055 Appendix A constants encoded literally:
#   sha1Identifier     ::= { id-sha1, parameters NULL }
#   mgf1SHA1Identifier ::= { id-mgf1, parameters sha1Identifier }
# plus saltLength 20 and trailerField 1, each inside its [n] explicit tag.
DEFAULTS_EXPLICIT_NULL_HEX = (
    '3031'
    'a00b300906052b0e03021a0500'
    'a118301606092a864886f70d010108300906052b0e03021a0500'
    'a203020114'
    'a303020101'
)

# Same four declarations, but the hash AlgorithmIdentifiers omit the
# parameters field entirely - the encoding RFC 4055 section 2.1 calls the
# correct one for the hash OIDs ("The correct encoding is to omit the
# parameters field"; NULL and absent MUST be accepted as equivalent).
DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX = (
    '302d'
    'a009300706052b0e03021a'
    'a116301406092a864886f70d010108300706052b0e03021a'
    'a203020114'
    'a303020101'
)

# SHA-256 for both the PSS hash and the MGF1 hash, saltLength 32,
# trailerField 1 explicitly present.
SHA256_FULL_HEX = (
    '3035'
    'a00d300b0609608648016503040201'
    'a11a301806092a864886f70d010108300b0609608648016503040201'
    'a203020120'
    'a303020101'
)

# Only hashAlgorithm [0] = SHA-256 is encoded.  maskGenAlgorithm is absent,
# so its ASN.1 DEFAULT mgf1SHA1 (MGF1/SHA-1) applies; saltLength defaults
# to the ASN.1 DEFAULT 20 (not the SHA-256 hash length 32).
SHA256_HASH_ONLY_HEX = '300fa00d300b0609608648016503040201'

# hashAlgorithm = SHA-256 while the MGF1 parameters identify SHA-384:
# the two digest parameters must be interpreted independently.
HASH_SHA256_MGF_SHA384_HEX = (
    '302b'
    'a00d300b0609608648016503040201'
    'a11a301806092a864886f70d010108300b0609608648016503040202'
)

# Only saltLength [2] = 0 is encoded (a legal INTEGER octet count).
SALT_ZERO_HEX = '3005a203020100'

# Only trailerField [3] = 2 is encoded (outside the supported value 1;
# an audit parser must preserve the declared value instead of dropping it).
TRAILER_VALUE_TWO_HEX = '3005a303020102'

# The real-world RSASSA-PSS signature algorithm from the repository
# fixture tests/fixtures/keys/test-rsapss.crt (PEM): SHA-256 for both
# hashes and saltLength 222 (= 2048-bit modulus / 8 - 32 hash - 2 trailer),
# trailerField omitted.  Extracted independently with the oracle below.
CERT_PSS_PARAMS_HEX = (
    '3031'
    'a00d300b0609608648016503040201'
    'a11a301806092a864886f70d010108300b0609608648016503040201'
    'a204020200de'
)

CERT_PSS_ALGORITHM_ID_HEX = (
    '303e'
    '06092a864886f70d01010a'
    + CERT_PSS_PARAMS_HEX
)


# ---------------------------------------------------------------------------
# Independent, spec-derived DER oracle (no asn1crypto classes used)
# ---------------------------------------------------------------------------

def _der_length(length):
    if length < 0x80:
        return bytearray((length,))
    body = []
    while length:
        body.append(length & 0xFF)
        length >>= 8
    body.reverse()
    return bytearray((0x80 | len(body),)) + bytearray(body)


def der_tlv(tag, content):
    """Encode one DER TLV from a tag byte and content bytes."""
    return bytes(bytearray((tag,)) + _der_length(len(content)) + content)


def der_sequence(*items):
    return der_tlv(0x30, b''.join(items))


def der_explicit(tag_number, content):
    """Encode an EXPLICIT context-tagged element [tag_number] (0xA0..0xA3)."""
    return der_tlv(0xA0 | tag_number, content)  # context-specific, constructed


def der_integer(value):
    if value == 0:
        body = b'\x00'
    else:
        width = max(1, (value.bit_length() + 8) // 8)
        body = value.to_bytes(width, byteorder='big', signed=True)
    return der_tlv(0x02, body)


def encode_oid(dotted):
    """Encode a dotted OID string as a DER OBJECT IDENTIFIER TLV."""
    arcs = [int(part) for part in dotted.split('.')]
    content = bytearray((arcs[0] * 40 + arcs[1],))

    def base128(value):
        if value == 0:
            return b'\x00'
        groups = []
        while value:
            groups.append(value & 0x7F)
            value >>= 7
        groups.reverse()
        return bytes([group | 0x80 for group in groups[:-1]] + [groups[-1]])

    for arc in arcs[2:]:
        content += base128(arc)
    return der_tlv(0x06, bytes(content))


def decode_oid(content):
    """Decode DER OID content (the bytes inside the OID TLV) to dotted."""
    arcs = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            arcs.append(value)
            value = 0
    return '.'.join(str(arc) for arc in arcs)


def read_tlv(data, offset=0):
    """Minimal strict-enough DER TLV reader used by the evidence oracle."""
    start = offset
    tag = data[offset]
    offset += 1
    first_length = data[offset]
    offset += 1
    if first_length < 0x80:
        length = first_length
    else:
        length_count = first_length & 0x7F
        length = int.from_bytes(data[offset:offset + length_count], 'big')
        offset += length_count
    content = data[offset:offset + length]
    return {
        'tag': tag,
        'content': content,
        'raw': data[start:offset + length],
        'end': offset + length,
    }


def parse_algorithm_identifier(algorithm_id_der):
    """
    Parse an AlgorithmIdentifier SEQUENCE TLV with the independent reader.

    Returns the OID dotted/name and whether the optional parameters field
    was encoded, with its tag and raw bytes.
    """
    outer = read_tlv(algorithm_id_der, 0)
    assert outer['tag'] == 0x30, 'AlgorithmIdentifier must be a SEQUENCE'
    content = outer['content']
    oid_element = read_tlv(content, 0)
    assert oid_element['tag'] == 0x06, 'first AlgorithmIdentifier field is OID'
    dotted = decode_oid(oid_element['content'])
    result = {
        'oid_dotted': dotted,
        'oid_name': OID_DOTTED_TO_NAME.get(dotted),
        'parameters_present': False,
        'parameters_tag': None,
        'parameters_raw': None,
    }
    next_offset = oid_element['end']
    if next_offset < len(content):
        params = read_tlv(content, next_offset)
        result['parameters_present'] = True
        result['parameters_tag'] = params['tag']
        result['parameters_raw'] = params['raw']
    return result


def parse_pss_evidence(params_der):
    """
    Independent interpretation of RSASSA-PSS-params DER.

    Returns the set of fields actually encoded in the original bytes plus
    their raw declared values.  This is the specification-side evidence
    oracle; it never consults asn1crypto.
    """
    outer = read_tlv(params_der, 0)
    assert outer['tag'] == 0x30, 'RSASSA-PSS-params must be a SEQUENCE'
    content = outer['content']
    fields = {}
    order = []
    offset = 0
    while offset < len(content):
        element = read_tlv(content, offset)
        tag = element['tag']
        if 0xA0 <= tag <= 0xA3:
            tag_number = tag - 0xA0
            order.append(tag_number)
            if tag_number == 0:
                fields['hash_algorithm'] = {
                    'present': True,
                    'algorithm_identifier': parse_algorithm_identifier(element['content']),
                }
            elif tag_number == 1:
                mgf = parse_algorithm_identifier(element['content'])
                inner_hash = None
                if mgf['parameters_present'] and mgf['parameters_tag'] == 0x30:
                    inner_hash = parse_algorithm_identifier(mgf['parameters_raw'])
                fields['mask_gen_algorithm'] = {
                    'present': True,
                    'mask_gen': mgf,
                    'digest': inner_hash,
                }
            elif tag_number == 2:
                # element['content'] is the inner INTEGER TLV (explicit wrap)
                integer_element = read_tlv(element['content'], 0)
                assert integer_element['tag'] == 0x02
                fields['salt_length'] = {
                    'present': True,
                    'value': int.from_bytes(
                        integer_element['content'], 'big', signed=True),
                }
            elif tag_number == 3:
                integer_element = read_tlv(element['content'], 0)
                assert integer_element['tag'] == 0x02
                fields['trailer_field'] = {
                    'present': True,
                    'value': int.from_bytes(
                        integer_element['content'], 'big', signed=True),
                }
        offset = element['end']

    for name in PSS_FIELD_NAMES:
        fields.setdefault(name, {'present': False})

    return {
        'order': order,
        'fields': fields,
        'all_bytes_consumed': offset == len(content) and outer['end'] == len(params_der),
    }


def build_pss_parameters_der(
    hash_name=None, mgf_hash_name=None,
    salt_length=None, trailer_value=None,
    hash_parameters_null=False,
    mgf_inner_hash_null=False,
):
    """
    Build RSASSA-PSS-params DER from semantic values using the independent
    builders.  Fields left as None are omitted (DEFAULT invocation); an
    explicit value is wrapped in its [n] context tag.
    """
    parts = []
    if hash_name is not None:
        hash_ai = der_sequence(
            encode_oid(_dotted_for(hash_name))
            + (der_tlv(0x05, b'') if hash_parameters_null else b'')
        )
        parts.append(der_explicit(0, hash_ai))
    if mgf_hash_name is not None:
        inner_hash_ai = der_sequence(
            encode_oid(_dotted_for(mgf_hash_name))
            + (der_tlv(0x05, b'') if mgf_inner_hash_null else b'')
        )
        mgf_ai = der_sequence(encode_oid(OID_MGF1) + inner_hash_ai)
        parts.append(der_explicit(1, mgf_ai))
    if salt_length is not None:
        parts.append(der_explicit(2, der_integer(salt_length)))
    if trailer_value is not None:
        parts.append(der_explicit(3, der_integer(trailer_value)))
    return der_sequence(*parts)


def _dotted_for(name):
    for dotted, mapped in OID_DOTTED_TO_NAME.items():
        if mapped == name:
            return dotted
    raise KeyError(name)


def signed_digest_algorithm_der(params_der):
    """Wrap RSASSA-PSS-params in a SignedDigestAlgorithm AlgorithmIdentifier."""
    return der_sequence(encode_oid(OID_RSASSA_PSS) + params_der)


def library_effective_parameters(params):
    """Extract the effective (default-completed) interpretation via asn1crypto."""
    return {
        'hash_name': params['hash_algorithm']['algorithm'].native,
        'hash_oid': params['hash_algorithm']['algorithm'].dotted,
        'mgf_name': params['mask_gen_algorithm']['algorithm'].native,
        'mgf_oid': params['mask_gen_algorithm']['algorithm'].dotted,
        'mgf_hash_name': params['mask_gen_algorithm']['parameters']['algorithm'].native,
        'mgf_hash_oid': params['mask_gen_algorithm']['parameters']['algorithm'].dotted,
        'salt_length': params['salt_length'].native,
        'trailer_native': params['trailer_field'].native,
        'trailer_int': int(params['trailer_field']),
    }


class PSSParamsTests(unittest.TestCase):

    # ------------------------------------------------------------------
    # 0. The offline oracle and golden vectors must agree with the spec
    # ------------------------------------------------------------------

    def test_oid_encoder_matches_known_der_bytes(self):
        self.assertEqual(
            bytes.fromhex('06052b0e03021a'), encode_oid(OID_SHA1))
        self.assertEqual(
            bytes.fromhex('0609608648016503040201'), encode_oid(OID_SHA256))
        self.assertEqual(
            bytes.fromhex('06092a864886f70d010108'), encode_oid(OID_MGF1))
        self.assertEqual(
            bytes.fromhex('06092a864886f70d01010a'), encode_oid(OID_RSASSA_PSS))

    def test_oid_decoder_round_trips(self):
        for dotted in OID_DOTTED_TO_NAME:
            tlv_bytes = encode_oid(dotted)
            self.assertEqual(dotted, decode_oid(tlv_bytes[2:]))

    def test_rfc4055_appendix_a_default_constant_bytes(self):
        # sha1Identifier AlgorithmIdentifier ::= { id-sha1, parameters NULL }
        sha1_identifier = der_sequence(encode_oid(OID_SHA1), der_tlv(0x05, b''))
        self.assertEqual('300906052b0e03021a0500', sha1_identifier.hex())

        # mgf1SHA1Identifier ::= { id-mgf1, parameters sha1Identifier }
        mgf1_sha1 = der_sequence(encode_oid(OID_MGF1), sha1_identifier)
        self.assertEqual(
            '301606092a864886f70d010108300906052b0e03021a0500',
            mgf1_sha1.hex())

        # The full default RSASSA-PSS-params with every field explicit.
        built = build_pss_parameters_der(
            hash_name='sha1', mgf_hash_name='sha1',
            salt_length=20, trailer_value=1,
            hash_parameters_null=True, mgf_inner_hash_null=True)
        self.assertEqual(DEFAULTS_EXPLICIT_NULL_HEX, built.hex())

    def test_golden_vectors_are_well_formed_and_match_oracle(self):
        cases = (
            (EMPTY_PARAMS_HEX, [], 'sha1', 'sha1', 20, 1),
            (DEFAULTS_EXPLICIT_NULL_HEX, [0, 1, 2, 3], 'sha1', 'sha1', 20, 1),
            (DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX, [0, 1, 2, 3],
             'sha1', 'sha1', 20, 1),
            (SHA256_FULL_HEX, [0, 1, 2, 3], 'sha256', 'sha256', 32, 1),
            (SHA256_HASH_ONLY_HEX, [0], 'sha256', 'sha1', 20, 1),
            (HASH_SHA256_MGF_SHA384_HEX, [0, 1], 'sha256', 'sha384', 20, 1),
            (SALT_ZERO_HEX, [2], 'sha1', 'sha1', 0, 1),
            (TRAILER_VALUE_TWO_HEX, [3], 'sha1', 'sha1', 20, 2),
            (CERT_PSS_PARAMS_HEX, [0, 1, 2], 'sha256', 'sha256', 222, 1),
        )
        for hex_value, expected_order, hash_name, mgf_hash_name, salt, trailer in cases:
            with self.subTest(vector=hex_value):
                evidence = parse_pss_evidence(bytes.fromhex(hex_value))
                self.assertTrue(evidence['all_bytes_consumed'])
                self.assertEqual(expected_order, evidence['order'])

                hash_field = evidence['fields']['hash_algorithm']
                if hash_field['present']:
                    self.assertEqual(OID_DOTTED_TO_NAME[
                        hash_field['algorithm_identifier']['oid_dotted']],
                        hash_name)
                else:
                    self.assertEqual('sha1', hash_name)

                mgf_field = evidence['fields']['mask_gen_algorithm']
                if mgf_field['present']:
                    self.assertEqual('mgf1', mgf_field['mask_gen']['oid_name'])
                    self.assertEqual(
                        mgf_hash_name,
                        OID_DOTTED_TO_NAME[mgf_field['digest']['oid_dotted']])
                else:
                    self.assertEqual('sha1', mgf_hash_name)

                salt_field = evidence['fields']['salt_length']
                self.assertEqual(
                    salt,
                    salt_field['value'] if salt_field['present'] else 20)

                trailer_field = evidence['fields']['trailer_field']
                self.assertEqual(
                    trailer,
                    trailer_field['value'] if trailer_field['present'] else 1)

    def test_oracle_distinguishes_null_and_absent_hash_parameters(self):
        null_vector = parse_pss_evidence(
            bytes.fromhex(DEFAULTS_EXPLICIT_NULL_HEX))
        omit_vector = parse_pss_evidence(
            bytes.fromhex(DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX))

        null_hash_ai = null_vector['fields']['hash_algorithm']['algorithm_identifier']
        omit_hash_ai = omit_vector['fields']['hash_algorithm']['algorithm_identifier']
        self.assertTrue(null_hash_ai['parameters_present'])
        self.assertEqual(0x05, null_hash_ai['parameters_tag'])  # NULL
        self.assertFalse(omit_hash_ai['parameters_present'])

        null_mgf_digest = null_vector['fields']['mask_gen_algorithm']['digest']
        omit_mgf_digest = omit_vector['fields']['mask_gen_algorithm']['digest']
        self.assertTrue(null_mgf_digest['parameters_present'])
        self.assertFalse(omit_mgf_digest['parameters_present'])

    # ------------------------------------------------------------------
    # 1. Effective parameter interpretation through asn1crypto
    # ------------------------------------------------------------------

    def test_empty_params_apply_rfc4055_defaults(self):
        params = algos.RSASSAPSSParams.load(bytes.fromhex(EMPTY_PARAMS_HEX))
        effective = library_effective_parameters(params)

        self.assertEqual('sha1', effective['hash_name'])
        self.assertEqual(OID_SHA1, effective['hash_oid'])
        self.assertEqual('mgf1', effective['mgf_name'])
        self.assertEqual(OID_MGF1, effective['mgf_oid'])
        # The MGF default is MGF1 with SHA-1, independent of the PSS hash.
        self.assertEqual('sha1', effective['mgf_hash_name'])
        self.assertEqual(OID_SHA1, effective['mgf_hash_oid'])
        self.assertEqual(20, effective['salt_length'])
        self.assertEqual('trailer_field_bc', effective['trailer_native'])
        self.assertEqual(1, effective['trailer_int'])

        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(bytes.fromhex(EMPTY_PARAMS_HEX)))
        self.assertEqual('rsassa_pss', algorithm.signature_algo)
        self.assertEqual('sha1', algorithm.hash_algo)

    def test_explicit_rfc_default_constants_have_same_effective_values(self):
        params = algos.RSASSAPSSParams.load(
            bytes.fromhex(DEFAULTS_EXPLICIT_NULL_HEX))
        effective = library_effective_parameters(params)
        self.assertEqual('sha1', effective['hash_name'])
        self.assertEqual('sha1', effective['mgf_hash_name'])
        self.assertEqual(20, effective['salt_length'])
        self.assertEqual('trailer_field_bc', effective['trailer_native'])

        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(
                bytes.fromhex(DEFAULTS_EXPLICIT_NULL_HEX)))
        self.assertEqual('rsassa_pss', algorithm.signature_algo)
        self.assertEqual('sha1', algorithm.hash_algo)

    def test_default_hash_identifiers_without_null_are_equivalent(self):
        # RFC 4055 section 2.1: NULL and absent parameters are legal and
        # equivalent encodings for the hash AlgorithmIdentifiers.
        params = algos.RSASSAPSSParams.load(
            bytes.fromhex(DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX))
        effective = library_effective_parameters(params)
        self.assertEqual('sha1', effective['hash_name'])
        self.assertEqual('sha1', effective['mgf_hash_name'])
        self.assertEqual(20, effective['salt_length'])
        self.assertEqual('trailer_field_bc', effective['trailer_native'])

        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(
                bytes.fromhex(DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX)))
        self.assertEqual('sha1', algorithm.hash_algo)

    def test_sha256_hash_does_not_rewrite_mgf_default_sha1(self):
        # Core audit protection: hashAlgorithm and the MGF1 hash parameter
        # have separate meanings and separate ASN.1 defaults.  With only
        # [0] encoded, the effective MGF is still mgf1SHA1 and the ASN.1
        # salt default is still 20 (RFC 4055 3.1 DEFAULT 20; the SHA-256
        # hash length 32 is only the *recommended* salt length).
        params = algos.RSASSAPSSParams.load(
            bytes.fromhex(SHA256_HASH_ONLY_HEX))
        effective = library_effective_parameters(params)

        self.assertEqual('sha256', effective['hash_name'])
        self.assertEqual(OID_SHA256, effective['hash_oid'])
        self.assertEqual('mgf1', effective['mgf_name'])
        self.assertEqual('sha1', effective['mgf_hash_name'])
        self.assertEqual(OID_SHA1, effective['mgf_hash_oid'])
        self.assertEqual(20, effective['salt_length'])
        self.assertEqual('trailer_field_bc', effective['trailer_native'])

        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(bytes.fromhex(SHA256_HASH_ONLY_HEX)))
        self.assertEqual('sha256', algorithm.hash_algo)
        # The two digest OIDs must not be collapsed into one parameter.
        self.assertNotEqual(
            algorithm['parameters']['hash_algorithm']['algorithm'].dotted,
            algorithm['parameters']['mask_gen_algorithm']['parameters'][
                'algorithm'].dotted)

    def test_hash_and_mask_generation_hash_are_independent(self):
        params = algos.RSASSAPSSParams.load(
            bytes.fromhex(HASH_SHA256_MGF_SHA384_HEX))
        effective = library_effective_parameters(params)

        self.assertEqual('sha256', effective['hash_name'])
        self.assertEqual(OID_SHA256, effective['hash_oid'])
        self.assertEqual('mgf1', effective['mgf_name'])
        self.assertEqual('sha384', effective['mgf_hash_name'])
        self.assertEqual(OID_SHA384, effective['mgf_hash_oid'])
        self.assertEqual(20, effective['salt_length'])

        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(bytes.fromhex(HASH_SHA256_MGF_SHA384_HEX)))
        self.assertEqual('sha256', algorithm.hash_algo)
        self.assertEqual(
            'sha384',
            algorithm['parameters']['mask_gen_algorithm']['parameters'][
                'algorithm'].native)

    def test_sha256_full_parameters_interpretation(self):
        params = algos.RSASSAPSSParams.load(bytes.fromhex(SHA256_FULL_HEX))
        effective = library_effective_parameters(params)
        self.assertEqual('sha256', effective['hash_name'])
        self.assertEqual('sha256', effective['mgf_hash_name'])
        self.assertEqual(32, effective['salt_length'])
        self.assertEqual('trailer_field_bc', effective['trailer_native'])
        self.assertEqual(1, effective['trailer_int'])

        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(bytes.fromhex(SHA256_FULL_HEX)))
        self.assertEqual('sha256', algorithm.hash_algo)

    def test_salt_length_values_are_preserved(self):
        expectations = (
            (EMPTY_PARAMS_HEX, 20),          # omitted -> DEFAULT 20
            (DEFAULTS_EXPLICIT_NULL_HEX, 20),
            (SHA256_FULL_HEX, 32),
            (SHA256_HASH_ONLY_HEX, 20),      # omitted -> DEFAULT 20
            (SALT_ZERO_HEX, 0),               # explicit zero
            (CERT_PSS_PARAMS_HEX, 222),       # real 2048-bit RSA signature
        )
        for hex_value, expected_salt in expectations:
            with self.subTest(hex=hex_value):
                params = algos.RSASSAPSSParams.load(bytes.fromhex(hex_value))
                self.assertEqual(expected_salt, params['salt_length'].native)

    def test_trailer_field_declared_values_are_preserved(self):
        default_params = algos.RSASSAPSSParams.load(
            bytes.fromhex(DEFAULTS_EXPLICIT_NULL_HEX))
        self.assertEqual('trailer_field_bc',
                         default_params['trailer_field'].native)
        self.assertEqual(1, int(default_params['trailer_field']))

        unknown_params = algos.RSASSAPSSParams.load(
            bytes.fromhex(TRAILER_VALUE_TWO_HEX))
        # RFC 4055 says only 1 is supported, but an audit must retain the
        # declared integer instead of raising or silently substituting 1.
        self.assertEqual(2, unknown_params['trailer_field'].native)
        self.assertEqual(2, int(unknown_params['trailer_field']))

    def test_sha3_digest_oids_inside_pss_are_interpreted(self):
        # The OID table must keep protecting digest-parameter meaning for
        # newer hash algorithms as well.
        hash_ai = der_sequence(encode_oid(OID_SHA3_256))
        mgf_ai = der_sequence(encode_oid(OID_MGF1), hash_ai)
        params_der = der_sequence(
            der_explicit(0, hash_ai), der_explicit(1, mgf_ai))
        algorithm = algos.SignedDigestAlgorithm.load(
            signed_digest_algorithm_der(params_der))
        self.assertEqual('sha3_256', algorithm.hash_algo)
        self.assertEqual(
            'sha3_256',
            algorithm['parameters']['mask_gen_algorithm']['parameters'][
                'algorithm'].native)

    # ------------------------------------------------------------------
    # 2. Signature algorithm parsing <-> DER re-reading
    # ------------------------------------------------------------------

    def test_untouched_parse_preserves_original_der_bytes(self):
        vectors = (
            EMPTY_PARAMS_HEX,
            DEFAULTS_EXPLICIT_NULL_HEX,
            DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX,
            SHA256_FULL_HEX,
            SHA256_HASH_ONLY_HEX,
            HASH_SHA256_MGF_SHA384_HEX,
            SALT_ZERO_HEX,
            TRAILER_VALUE_TWO_HEX,
            CERT_PSS_PARAMS_HEX,
        )
        for hex_value in vectors:
            with self.subTest(hex=hex_value):
                original = bytes.fromhex(hex_value)
                params = algos.RSASSAPSSParams.load(original)
                # A non-mutating parse must re-emit the exact original TLV.
                self.assertEqual(original, params.dump())

    def test_signed_digest_algorithm_parse_and_reread(self):
        vectors = (
            (EMPTY_PARAMS_HEX, 'sha1'),
            (DEFAULTS_EXPLICIT_NULL_HEX, 'sha1'),
            (DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX, 'sha1'),
            (SHA256_FULL_HEX, 'sha256'),
            (SHA256_HASH_ONLY_HEX, 'sha256'),
            (HASH_SHA256_MGF_SHA384_HEX, 'sha256'),
            (SALT_ZERO_HEX, 'sha1'),
            (TRAILER_VALUE_TWO_HEX, 'sha1'),
            (CERT_PSS_PARAMS_HEX, 'sha256'),
        )
        for params_hex, expected_hash in vectors:
            with self.subTest(params=params_hex):
                outer = signed_digest_algorithm_der(bytes.fromhex(params_hex))

                algorithm = algos.SignedDigestAlgorithm.load(outer)
                self.assertEqual('rsassa_pss', algorithm.signature_algo)
                self.assertEqual(expected_hash, algorithm.hash_algo)
                # Ordinary dump of a parsed object is byte-faithful.
                self.assertEqual(outer, algorithm.dump())

                # DER re-read of the re-serialized AlgorithmIdentifier.
                reread = algos.SignedDigestAlgorithm.load(algorithm.dump())
                self.assertEqual('rsassa_pss', reread.signature_algo)
                self.assertEqual(expected_hash, reread.hash_algo)
                self.assertEqual(
                    algorithm['parameters'].native,
                    reread['parameters'].native)
                self.assertEqual(
                    outer,
                    algos.SignedDigestAlgorithm.load(reread.dump()).dump())

    def test_bytes_survive_full_interpretation_path(self):
        # An auditor typically touches .native / .hash_algo before dumping;
        # the cached original encoding must still be returned (normalized
        # regeneration is opt-in via force=True or mutation).
        for hex_value in (DEFAULTS_EXPLICIT_NULL_HEX, SHA256_HASH_ONLY_HEX,
                          HASH_SHA256_MGF_SHA384_HEX):
            with self.subTest(hex=hex_value):
                original = bytes.fromhex(hex_value)
                params = algos.RSASSAPSSParams.load(original)
                _ = params.native
                _ = library_effective_parameters(params)
                self.assertEqual(original, params.dump())

                outer = signed_digest_algorithm_der(original)
                algorithm = algos.SignedDigestAlgorithm.load(outer)
                _ = algorithm.native
                _ = algorithm.hash_algo
                self.assertEqual(outer, algorithm.dump())

    def test_normalized_defaults_are_canonical_empty_sequence(self):
        # force=True regenerates from the interpreted children and applies
        # the library's DEFAULT suppression.  For the RFC Appendix A vector
        # where every field is byte-equal to the library default encoding
        # (sha1Identifier WITH NULL), the normalized result is the canonical
        # all-omitted RSASSA-PSS-params.
        original = bytes.fromhex(DEFAULTS_EXPLICIT_NULL_HEX)
        params = algos.RSASSAPSSParams.load(original)
        normalized = params.dump(force=True)

        self.assertEqual(bytes.fromhex(EMPTY_PARAMS_HEX), normalized)
        # The normalized bytes are NOT the original declaration bytes.
        self.assertNotEqual(original, normalized)

        # Semantics are preserved across normalization + DER re-read.
        reread = algos.RSASSAPSSParams.load(normalized)
        self.assertEqual(
            algos.RSASSAPSSParams.load(original).native, reread.native)

        # The evidence oracle sees zero declared fields in the normalized
        # artifact but four in the original.
        self.assertEqual([], parse_pss_evidence(normalized)['order'])
        self.assertEqual([0, 1, 2, 3],
                         parse_pss_evidence(original)['order'])

    def test_parse_tree_raw_markers_carry_declaration_before_interpretation(self):
        # White-box view of the parse tree: before children are lazily built
        # into objects, encoded fields are retained as raw parse tuples and
        # omitted defaulted fields are materialized as default objects.
        # This is the only parse-time presence signal in asn1crypto today.
        params = algos.RSASSAPSSParams.load(
            bytes.fromhex(SHA256_HASH_ONLY_HEX))
        params._parse_children()
        markers = [
            params.children[index].__class__ is tuple
            for index in range(len(PSS_FIELD_NAMES))
        ]
        self.assertEqual([True, False, False, False], markers)

    # ------------------------------------------------------------------
    # 3. Real repository material: PSS certificate and PSS key identifiers
    # ------------------------------------------------------------------

    def test_real_rsapss_certificate_signature_chain(self):
        cert_path = os.path.join(fixtures_dir, 'keys', 'test-rsapss.crt')
        with open(cert_path, 'rb') as handle:
            _, _, cert_der = pem.unarmor(handle.read())

        certificate = x509.Certificate.load(cert_der)
        signature_algorithm = certificate['signature_algorithm']

        self.assertIsInstance(signature_algorithm,
                              algos.SignedDigestAlgorithm)
        self.assertEqual('rsassa_pss', signature_algorithm.signature_algo)
        self.assertEqual('sha256', signature_algorithm.hash_algo)

        # The exact signature AlgorithmIdentifier DER embedded in the cert.
        algorithm_der = signature_algorithm.dump()
        self.assertEqual(CERT_PSS_ALGORITHM_ID_HEX, algorithm_der.hex())

        params = signature_algorithm['parameters']
        self.assertIsInstance(params, algos.RSASSAPSSParams)
        self.assertEqual(CERT_PSS_PARAMS_HEX, params.dump().hex())

        effective = library_effective_parameters(params)
        self.assertEqual('sha256', effective['hash_name'])
        self.assertEqual('sha256', effective['mgf_hash_name'])
        self.assertEqual(222, effective['salt_length'])
        self.assertEqual('trailer_field_bc', effective['trailer_native'])

        # Independent evidence check on the bytes read out of the cert.
        evidence = parse_pss_evidence(params.dump())
        self.assertEqual([0, 1, 2], evidence['order'])
        self.assertEqual(222, evidence['fields']['salt_length']['value'])
        self.assertFalse(evidence['fields']['trailer_field']['present'])

        # Re-enter through the standalone signature-algorithm parser and
        # re-read the DER: interpretation must be stable.
        standalone = algos.SignedDigestAlgorithm.load(algorithm_der)
        self.assertEqual(
            signature_algorithm.native, standalone.native)
        reread = algos.SignedDigestAlgorithm.load(standalone.dump())
        self.assertEqual('sha256', reread.hash_algo)
        self.assertEqual(222, reread['parameters']['salt_length'].native)

    def test_rsapss_key_algorithm_identifiers_may_omit_parameters(self):
        # RFC 4055 sections 1 and 3.1: for id-RSASSA-PSS in a subject
        # public key information AlgorithmIdentifier the parameters field
        # may be absent (and if present must be RSASSA-PSS-params).  The
        # shipped PSS key fixtures encode exactly that absent form; this
        # is distinct from a *signature* algorithm identifier, where the
        # parameters MUST be present.
        private_path = os.path.join(
            fixtures_dir, 'keys', 'test-rsapss-der.key')
        with open(private_path, 'rb') as handle:
            private_key = keys.PrivateKeyInfo.load(handle.read())
        private_algorithm = private_key['private_key_algorithm']
        self.assertEqual('rsassa_pss',
                         private_algorithm['algorithm'].native)
        self.assertIsNone(private_algorithm['parameters'].native)

        public_path = os.path.join(
            fixtures_dir, 'keys', 'test-public-rsapss-der.key')
        with open(public_path, 'rb') as handle:
            public_key = keys.PublicKeyInfo.load(handle.read())
        public_algorithm = public_key['algorithm']
        self.assertEqual('rsassa_pss', public_algorithm['algorithm'].native)
        self.assertIsNone(public_algorithm['parameters'].native)

    # ------------------------------------------------------------------
    # 4. Audit-evidence contract gaps against the current implementation
    #
    # The following tests encode the audit semantics requested by the task
    # brief and the specification.  They currently fail against
    # asn1crypto 1.5.1 (snapshot task/779) and are retained as locatable
    # failures on purpose.  Each message points at the gap; the companion
    # document tests/pss_params_algorithm_material.md tracks root causes.
    # ------------------------------------------------------------------

    def test_audit_gap_default_constructor_encodes_all_defaults(self):
        # RSASSAPSSParams declares DEFAULT values for all four fields, so a
        # default-constructed parameter set represents the all-defaults
        # value and must DER-encode as the empty SEQUENCE 30 00 (RFC 4055
        # 3.1: generators MUST omit each defaulted field).  Today no value
        # was ever assigned and Sequence.dump() walks into a None contents.
        params = algos.RSASSAPSSParams()
        try:
            encoded = params.dump()
        except TypeError as exc:
            self.fail(
                'RSASSAPSSParams().dump() must encode the default '
                'RSASSA-PSS-params as 3000, but raised %s: %s. '
                'Root area: asn1crypto/core.py Sequence.dump/Asn1Value.dump '
                'with uninitialized contents; field defaults declared in '
                'asn1crypto/algos.py RSASSAPSSParams._fields.'
                % (type(exc).__name__, exc))
        self.assertEqual(bytes.fromhex(EMPTY_PARAMS_HEX), encoded)

    def test_audit_gap_native_roundtrip_does_not_promote_defaults(self):
        # Audit pipeline parse -> .native (default-completed view) ->
        # RSASSAPSSParams(native) -> DER re-encode.  The input 3000 declared
        # NOTHING; the rebuilt normalized artifact must still be the
        # all-omitted canonical encoding 3000 rather than manufacturing
        # explicit [0]/[1] declarations from the completed defaults.
        original = bytes.fromhex(EMPTY_PARAMS_HEX)
        interpreted = algos.RSASSAPSSParams.load(original).native
        rebuilt = algos.RSASSAPSSParams(interpreted).dump(force=True)

        self.assertEqual(
            original, rebuilt,
            msg=(
                'Default completion leaked into explicit declaration: '
                'parsing 3000 (all fields omitted) and round-tripping via '
                '.native produced %s, which explicitly encodes '
                'hashAlgorithm and maskGenAlgorithm.  Semantic defaults '
                'must not be reported/re-encoded as explicit declarations; '
                'normalized output must not be mistaken for the original '
                'bytes.  Root area: default objects synthesized in '
                'core.Sequence._parse_children and the NULL injection in '
                'algos._ForceNullParameters.__setitem__ combined with '
                'byte-equality default suppression in '
                'core.Sequence._set_contents.' % rebuilt.hex()))

    def test_audit_gap_equivalent_default_encodings_normalize_identically(self):
        # RFC 4055 2.1 mandates accepting NULL and absent hash parameters
        # as equivalent, and 3.1 mandates omitting defaulted PSS fields when
        # generating.  The two spec-equivalent vectors
        #   DEFAULTS_EXPLICIT_NULL_HEX (sha1Identifier with NULL, the Appendix
        #                              A constant shape) and
        #   DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX (hash parameters absent,
        #                              the preferred DER shape)
        # must canonicalize to the same all-omitted 3000 under force
        # re-encoding.  Today only the NULL-bearing vector is suppressed;
        # the absent-parameter vector is kept as a different normalized
        # byte string because default suppression compares raw bytes
        # against a default encoding that always contains NULL.
        original = bytes.fromhex(DEFAULTS_EXPLICIT_OMIT_HASH_PARAMS_HEX)
        normalized = algos.RSASSAPSSParams.load(original).dump(force=True)

        self.assertEqual(
            bytes.fromhex(EMPTY_PARAMS_HEX), normalized,
            msg=(
                'Spec-equivalent default encodings did not normalize to the '
                'same DER: expected 3000 for the vector whose hash '
                'AlgorithmIdentifiers omit parameters, got %s.  Root area: '
                'asn1crypto/core.py Sequence._set_contents default '
                'suppression (byte comparison against '
                'info[1](**info[2]).dump()) vs the semantic equivalence in '
                'RFC 4055 sections 2.1/3.1.' % normalized.hex()))

    def test_audit_gap_provenance_survives_standard_interpretation(self):
        # Signature auditing must be able to answer "which PSS fields were
        # explicitly declared in the original DER?" after running the
        # normal interpretation path (.native).  Today the parse tree keeps
        # raw-tuple markers only until children are lazily built; after
        # .native every child is a constructed value object and omitted
        # default fields are indistinguishable from explicitly declared
        # ones, and RSASSAPSSParams exposes no presence/provenance API
        # (note: `'hash_algorithm' in params` only iterates field names via
        # Sequence.__iter__ and is True even for 3000).
        params = algos.RSASSAPSSParams.load(
            bytes.fromhex(DEFAULTS_EXPLICIT_NULL_HEX))
        _ = params.native  # standard interpretation used by auditors

        presence_after_interpretation = {
            name: params.children[index].__class__ is tuple
            for index, name in enumerate(PSS_FIELD_NAMES)
        }
        self.assertEqual(
            {name: True for name in PSS_FIELD_NAMES},
            presence_after_interpretation,
            msg=(
                'Explicit-declaration provenance is erased by .native and '
                'no public presence API exists on RSASSAPSSParams; got %r. '
                'The audit contract requires distinguishing omitted fields '
                '(DEFAULT evidence) from explicitly encoded fields even '
                'after semantic default completion.  See the failure '
                'inventory in tests/pss_params_algorithm_material.md '
                '(declaration provenance).'
                % presence_after_interpretation))


if __name__ == '__main__':
    unittest.main()
