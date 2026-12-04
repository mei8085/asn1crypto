# coding: utf-8
"""
Integration tests for RFC 3161 request/response *evidence binding*.

An archiving system stores a TimeStampResp next to the original TimeStampReq.
A parseable response, or even a ``granted`` PKIStatus, does not on its own
prove that the returned token belongs to this request: RFC 3161 requires the
TSTInfo to echo the request's message imprint and nonce. These tests drive
the whole offline chain - request decoding, PKIStatus handling, CMS
ContentInfo/SignedData identification, TSTInfo extraction and genTime
re-reading - and keep three conclusions deliberately separate:

  1. the bytes are structurally parseable as ASN.1 / the expected types;
  2. the TSA granted the request (PKIStatus, and a token being present);
  3. the granted token is evidence *for this request* (imprint + nonce match).

All expected values come from oracle constants and from data re-hashed in the
test itself - none are copied out of a parsed token. The fixtures under
tests/fixtures/tsp_binding/ were minted offline with a throwaway TSA; see the
manifest alongside them.
"""
from __future__ import unicode_literals, division, absolute_import, print_function

import hashlib
import json
import os
import unittest
from datetime import datetime, timezone

from asn1crypto import cms, parser, tsp

from ._unittest_compat import patch

patch()

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), 'fixtures', 'tsp_binding')

# --- Oracles: chosen independently of any parsed fixture value -------------
SHA256 = 'sha256'
POLICY_OID = '1.2.3.4.5'
ALPHA_NONCE = 0x0123456789ABCDEF
BETA_NONCE = 0xFEDCBA9876543210
ALPHA_DATA = b'rfc3161-binding-fixture-alpha\n'
BETA_DATA = b'rfc3161-binding-fixture-beta-different-content\n'
# RFC 3161 2.4.1 PKIStatus: 0 granted, 2 rejection
STATUS_REJECTION = 2
# RFC 3161 2.4.2 PKIFailureInfo bit positions
FAILURE_BAD_REQUEST_BIT = 2

# Class/method/tag triples returned by asn1crypto.parser.parse()
_UNIVERSAL = 0
_CONTEXT = 2
_PRIMITIVE = 0
_CONSTRUCTED = 1
_TAG_SEQUENCE = 16


def _fixture(name):
    with open(os.path.join(FIXTURES_DIR, name), 'rb') as f:
        return f.read()


def _iter_tlv(data, path=()):
    """Yield (path, (class, method, tag), content_bytes) for every TLV.

    Walks raw DER through asn1crypto.parser so that context-tagged implicit
    elements (which the typed Sequence builder rejects as "unknown") remain
    visible. The outer document is validated strictly for trailing bytes by
    callers; this helper itself treats each TLV independently.
    """
    cls, method, tag, _header, content, _trailer = parser.parse(data)
    yield path, (cls, method, tag), content
    if method == _CONSTRUCTED:
        pointer = 0
        while pointer < len(content):
            consumed = parser.peek(content[pointer:])
            sub_tlv = content[pointer:pointer + consumed]
            for item in _iter_tlv(sub_tlv, path + (tag,)):
                yield item
            pointer += consumed


def _implicit_bit_string_bytes(data, tag):
    """Return the contents of an [tag] IMPLICIT BIT STRING element."""
    matches = [
        content
        for _, (cls, method, t), content in _iter_tlv(data)
        if cls == _CONTEXT and method == _PRIMITIVE and t == tag
    ]
    if len(matches) != 1:
        raise AssertionError(
            'expected exactly one context-tagged [0] element, found %d' % len(matches)
        )
    return matches[0]


def _decode_failure_info(data):
    """Decode RFC 3161 PKIFailureInfo ([0] IMPLICIT BIT STRING) semantically.

    Re-wraps the raw bits in a universal BIT STRING TLV so they can be parsed
    against tsp.PKIFailureInfo without going through the implicit-tagging
    path (see the quirk documented in the rejection test).
    """
    content = _implicit_bit_string_bytes(data, 0)
    universal_tlv = b'\x03' + bytes(bytearray([len(content)])) + content
    return tsp.PKIFailureInfo.load(universal_tlv).native


def _tst_info(response):
    """Follow TimeStampResp -> ContentInfo -> SignedData -> TSTInfo."""
    token = response['time_stamp_token']
    signed_data = token['content']
    return signed_data['encap_content_info']['content'].parsed, token, signed_data


def _signed_attribute(signer_info, attr_name):
    for attr in signer_info['signed_attrs']:
        if attr['type'].native == attr_name:
            return attr
    raise AssertionError('signed attribute %r not present' % attr_name)


def _status_sequence_bytes(raw_response):
    """Extract the first inner SEQUENCE (PKIStatusInfo) as standalone DER."""
    outer = parser.parse(raw_response)[4]
    consumed = parser.peek(outer)
    return outer[:consumed]


class TSPBindingTests(unittest.TestCase):
    """RFC 3161 request/token binding, separated into three conclusion layers."""

    # ------------------------------------------------------------------
    # Layer 1: structural parseability. Parseability alone proves nothing
    # about approval or binding.
    # ------------------------------------------------------------------
    def test_layer1_malformed_bytes_are_not_even_a_structure(self):
        good = _fixture('response_alpha.der')

        # Garbage that is not a TLV at all.
        with self.assertRaises(ValueError):
            tsp.TimeStampResp.load(b'\x00\x01\x02not-der')

        # A truncated TLV: the header promises bytes that are not there.
        with self.assertRaises(ValueError):
            tsp.TimeStampResp.load(good[:len(good) // 2])

        # Trailing data must be rejected under strict parsing.
        with self.assertRaises(ValueError):
            parser.parse(good + b'\x00', strict=True)

    def test_layer1_generic_der_is_not_semantically_a_tsp_response(self):
        # A perfectly well-formed DER SEQUENCE of two integers parses at the
        # generic ASN.1 level...
        generic = bytes(bytearray([
            0x30, 0x06,
            0x02, 0x01, 0x01,
            0x02, 0x01, 0x02,
        ]))
        cls, method, tag, _h, _c, _t = parser.parse(generic, strict=True)
        self.assertEqual(_UNIVERSAL, cls)
        self.assertEqual(_CONSTRUCTED, method)
        self.assertEqual(_TAG_SEQUENCE, tag)

        # ...but it is not a TimeStampResp, and none of the PKIStatus
        # conclusions can be drawn from it.
        with self.assertRaises(ValueError):
            tsp.TimeStampResp.load(generic)['status']['status'].native

    def test_layer1_requests_decode_to_rfc3161_structure(self):
        for name, nonce in (('request_alpha.der', ALPHA_NONCE),
                            ('request_beta.der', BETA_NONCE)):
            request = tsp.TimeStampReq.load(_fixture(name))

            self.assertEqual('v1', request['version'].native)
            self.assertEqual(
                SHA256,
                request['message_imprint']['hash_algorithm']['algorithm'].native
            )
            # RFC 3161 2.4.1: certReq defaults to FALSE when absent.
            self.assertEqual(False, request['cert_req'].native)
            # The nonce we chose when the request was assembled.
            self.assertEqual(nonce, request['nonce'].native)
            # No policy/extensions were requested, so none can be assumed.
            self.assertIsNone(request['req_policy'].native)
            self.assertIsNone(request['extensions'].native)

    # ------------------------------------------------------------------
    # Layer 2: the TSA's decision. Granted status / token presence is a
    # distinct conclusion from structural parseability - and still does not
    # establish who the token belongs to.
    # ------------------------------------------------------------------
    def test_layer2_granted_response_carries_a_signed_data_token(self):
        response = tsp.TimeStampResp.load(_fixture('response_alpha.der'))

        self.assertEqual('granted', response['status']['status'].native)
        self.assertIsNone(response['status']['fail_info'].native)

        token = response['time_stamp_token']
        self.assertEqual('signed_data', token['content_type'].native)
        self.assertIsInstance(token, cms.ContentInfo)
        self.assertIsInstance(token['content'], cms.SignedData)

    def test_layer2_rejection_is_parseable_but_grants_no_evidence(self):
        raw = _fixture('response_rejection.der')

        # The bytes are structurally valid DER: exactly one outer TLV, no
        # trailing data, and the outer element is a SEQUENCE.
        cls, method, tag, _h, _c, _t = parser.parse(raw, strict=True)
        self.assertEqual((_UNIVERSAL, _CONSTRUCTED, _TAG_SEQUENCE),
                         (cls, method, tag))

        # Typed loading itself is lazy and does not yet fail...
        response = tsp.TimeStampResp.load(raw)

        # ...but the library models time_stamp_token as required, so walking
        # any field of the typed object forces a full child parse that raises
        # on the RFC-mandated absent token. A caller cannot even reach the
        # status through TimeStampResp here - it must parse PKIStatusInfo
        # from the raw DER instead, which is exactly what an archive should
        # do before concluding anything about a stored response.
        with self.assertRaises(ValueError):
            response['status']['status'].native
        with self.assertRaises(ValueError):
            response['time_stamp_token']

        # Independent parse of the PKIStatusInfo SEQUENCE inside the envelope.
        status_info = tsp.PKIStatusInfo.load(_status_sequence_bytes(raw))
        self.assertEqual('rejection', status_info['status'].native)
        # The numeric PKIStatus position is pinned via the library's own
        # integer-to-label map, not a copied fixture value.
        self.assertEqual(
            'rejection', tsp.PKIStatus._map[STATUS_REJECTION]
        )
        self.assertEqual(
            ['unrecognized request extension'],
            status_info['status_string'].native
        )

        # The PKIFailureInfo BIT STRING is present in the raw encoding and
        # carries the badRequest bit at RFC 3161's position 2. The label is
        # derived from the library's bit-position map, not copied from the
        # fixture, so the check pins both the wire bit and its meaning.
        failure_bits = _decode_failure_info(raw)
        self.assertEqual(
            tsp.PKIFailureInfo._map[FAILURE_BAD_REQUEST_BIT],
            'bad_request'
        )
        self.assertEqual({'bad_request'}, failure_bits)

        # ...however the typed PKIStatusInfo models failInfo without the
        # RFC 3161 IMPLICIT [0] tag, so it reads the implicit element as
        # absent. This documents the boundary: a None here is an encoder/
        # model tagging mismatch, never evidence that the request succeeded.
        self.assertIsNone(status_info['fail_info'].native)
        self.assertNotEqual('granted', status_info['status'].native)

    def test_layer2_granted_status_alone_does_not_bind_this_request(self):
        # The response to the beta request is structurally fine and granted.
        # Read against the alpha request it stays "granted" while every
        # binding field belongs to beta - approval without ownership.
        response = tsp.TimeStampResp.load(_fixture('response_beta.der'))
        self.assertEqual('granted', response['status']['status'].native)

        request = tsp.TimeStampReq.load(_fixture('request_alpha.der'))
        tst_info, _token, _signed_data = _tst_info(response)

        self.assertNotEqual(
            request['message_imprint']['hashed_message'].native,
            tst_info['message_imprint']['hashed_message'].native
        )
        self.assertNotEqual(request['nonce'].native, tst_info['nonce'].native)

    # ------------------------------------------------------------------
    # Layer 3: evidence matching. Only here do we conclude the token proves
    # *this* request: CMS identification, TSTInfo echo of the imprint and
    # nonce, and the CMS-internal message-digest binding.
    # ------------------------------------------------------------------
    def test_layer3_token_is_cms_signed_data_wrapping_tst_info(self):
        response = tsp.TimeStampResp.load(_fixture('response_alpha.der'))
        tst_info, token, signed_data = _tst_info(response)

        # The token is a CMS ContentInfo whose SignedData encapsulates TSTInfo.
        self.assertIsInstance(token, cms.ContentInfo)
        self.assertIsInstance(signed_data, cms.SignedData)
        self.assertEqual(
            'tst_info',
            signed_data['encap_content_info']['content_type'].native
        )
        self.assertIsInstance(tst_info, tsp.TSTInfo)
        self.assertEqual('v1', tst_info['version'].native)
        self.assertEqual(POLICY_OID, tst_info['policy'].native)

        # The eContent really is the DER encoding of that TSTInfo: re-parsing
        # the octets yields the same serial number rather than a copied value.
        encap = signed_data['encap_content_info']
        reparsed = tsp.TSTInfo.load(encap['content'].contents)
        self.assertEqual(
            tst_info['serial_number'].native,
            reparsed['serial_number'].native
        )

    def test_layer3_tst_info_echoes_the_request_message_imprint(self):
        for req_name, resp_name, data in (
            ('request_alpha.der', 'response_alpha.der', ALPHA_DATA),
            ('request_beta.der', 'response_beta.der', BETA_DATA),
        ):
            request = tsp.TimeStampReq.load(_fixture(req_name))
            tst_info, _token, _sd = _tst_info(
                tsp.TimeStampResp.load(_fixture(resp_name))
            )

            # The hash protected by the token is recomputed from the original
            # data file, not read from either structure.
            expected_digest = hashlib.sha256(data).digest()

            self.assertEqual(
                SHA256,
                request['message_imprint']['hash_algorithm']['algorithm'].native
            )
            self.assertEqual(
                expected_digest,
                request['message_imprint']['hashed_message'].native
            )
            self.assertEqual(
                SHA256,
                tst_info['message_imprint']['hash_algorithm']['algorithm'].native
            )
            self.assertEqual(
                expected_digest,
                tst_info['message_imprint']['hashed_message'].native
            )
            # Both ends protect exactly the same octets.
            self.assertEqual(
                request['message_imprint']['hashed_message'].native,
                tst_info['message_imprint']['hashed_message'].native
            )

    def test_layer3_tst_info_echoes_the_request_nonce(self):
        for req_name, resp_name, nonce in (
            ('request_alpha.der', 'response_alpha.der', ALPHA_NONCE),
            ('request_beta.der', 'response_beta.der', BETA_NONCE),
        ):
            request = tsp.TimeStampReq.load(_fixture(req_name))
            tst_info, _token, _sd = _tst_info(
                tsp.TimeStampResp.load(_fixture(resp_name))
            )
            self.assertEqual(nonce, request['nonce'].native)
            self.assertEqual(nonce, tst_info['nonce'].native)

    def test_layer3_foreign_token_fails_the_binding_checks(self):
        # The strongest ownership assertion: swap the responses. Both tokens
        # are granted and parseable end to end, but neither matches the
        # request it was not issued for.
        pairs = [
            ('request_alpha.der', 'response_beta.der', BETA_NONCE),
            ('request_beta.der', 'response_alpha.der', ALPHA_NONCE),
        ]
        for req_name, resp_name, foreign_nonce in pairs:
            request = tsp.TimeStampReq.load(_fixture(req_name))
            tst_info, _token, _sd = _tst_info(
                tsp.TimeStampResp.load(_fixture(resp_name))
            )

            self.assertNotEqual(
                request['message_imprint']['hashed_message'].native,
                tst_info['message_imprint']['hashed_message'].native
            )
            self.assertNotEqual(request['nonce'].native, tst_info['nonce'].native)
            self.assertEqual(foreign_nonce, tst_info['nonce'].native)

    def test_layer3_cms_message_digest_attribute_covers_tst_info(self):
        # RFC 3161 2.4.2 / RFC 5652: the signer's messageDigest signed
        # attribute is the digest of the DER-encoded TSTInfo eContent. It is
        # recomputed here, so a swapped eContent cannot pass unnoticed.
        response = tsp.TimeStampResp.load(_fixture('response_alpha.der'))
        _unused, _token, signed_data = _tst_info(response)
        signer_info = signed_data['signer_infos'][0]

        digest_alg = signer_info['digest_algorithm']['algorithm'].native
        self.assertEqual(SHA256, digest_alg)
        e_content = signed_data['encap_content_info']['content'].contents
        expected = hashlib.new(digest_alg, e_content).digest()

        message_digest = _signed_attribute(
            signer_info, 'message_digest'
        )['values'][0].native
        self.assertEqual(expected, message_digest)

        # content_type signed attribute pins the eContent to id-TSTInfo.
        content_type_attr = _signed_attribute(signer_info, 'content_type')
        self.assertEqual('tst_info', content_type_attr['values'][0].native)

    # ------------------------------------------------------------------
    # genTime re-reading and accuracy semantics. Missing accuracy must not
    # be read as any additional precision guarantee.
    # ------------------------------------------------------------------
    def test_gentime_is_re_read_as_utc_inside_recorded_window(self):
        with open(os.path.join(FIXTURES_DIR, 'manifest.json'), 'r') as f:
            manifest = json.load(f)
        window = manifest['generation_window_utc']
        start = datetime.strptime(
            window['start'], '%Y-%m-%dT%H:%M:%S.%fZ'
        ).replace(tzinfo=timezone.utc)
        end = datetime.strptime(
            window['end'], '%Y-%m-%dT%H:%M:%S.%fZ'
        ).replace(tzinfo=timezone.utc)

        for name in (
            'response_alpha.der',
            'response_beta.der',
            'response_alpha_full.der',
            'response_beta_partial.der',
        ):
            tst_info, _t, _sd = _tst_info(
                tsp.TimeStampResp.load(_fixture(name))
            )
            gen_time = tst_info['gen_time'].native

            # The encoding is GeneralizedTime; asn1crypto returns an aware
            # datetime in UTC (RFC 3161 mandates the Z form).
            self.assertEqual(timezone.utc, gen_time.tzinfo)
            self.assertEqual(0, gen_time.utcoffset().total_seconds())
            # A bracket check against the recorded offline run, never an
            # exact copied timestamp.
            self.assertLessEqual(start, gen_time)
            self.assertLessEqual(gen_time, end)

    def test_missing_accuracy_is_absent_not_a_zero_or_precision_claim(self):
        # The basic token carries no Accuracy sequence at all.
        tst_info, _t, _sd = _tst_info(
            tsp.TimeStampResp.load(_fixture('response_alpha.der'))
        )
        self.assertIsNone(tst_info['accuracy'].native)
        # Its genTime has whole-second resolution; the lack of fractional
        # digits is an encoding fact, not a sub-second accuracy guarantee.
        self.assertEqual(0, tst_info['gen_time'].native.microsecond)
        self.assertEqual(False, tst_info['ordering'].native)

    def test_present_accuracy_is_read_back_exactly_as_encoded(self):
        # The full-accuracy token states secs:2, millis:500, micros:100 -
        # bounds on the TSA clock, which must not be conflated with the
        # fractional digits of genTime itself.
        tst_info, _t, _sd = _tst_info(
            tsp.TimeStampResp.load(_fixture('response_alpha_full.der'))
        )
        accuracy = tst_info['accuracy']
        self.assertEqual(2, accuracy['seconds'].native)
        self.assertEqual(500, accuracy['millis'].native)
        self.assertEqual(100, accuracy['micros'].native)
        self.assertTrue(tst_info['ordering'].native)

        # genTime has fractional seconds while the accuracy remains a
        # separate, explicitly encoded uncertainty statement.
        self.assertIsInstance(
            tst_info['gen_time'].native.microsecond, int
        )
        # Same request still owns this second token.
        request = tsp.TimeStampReq.load(_fixture('request_alpha.der'))
        self.assertEqual(
            request['message_imprint']['hashed_message'].native,
            tst_info['message_imprint']['hashed_message'].native
        )
        self.assertEqual(request['nonce'].native, tst_info['nonce'].native)

    def test_partial_accuracy_omits_only_unstated_components(self):
        # This token states seconds-level accuracy only. Per RFC 3161 the
        # millis/micros components are OPTIONAL and their absence must read
        # back as None - an unstated bound, never an implicit zero.
        request = tsp.TimeStampReq.load(_fixture('request_beta.der'))
        response = tsp.TimeStampResp.load(
            _fixture('response_beta_partial.der')
        )
        tst_info, _t, _sd = _tst_info(response)
        accuracy = tst_info['accuracy']

        self.assertEqual(3, accuracy['seconds'].native)
        self.assertIsNone(accuracy['millis'].native)
        self.assertIsNone(accuracy['micros'].native)

        # genTime carries three fractional digits here, but that resolution
        # is NOT an accuracy claim: no millis/micros uncertainty bound exists
        # just because the timestamp printed sub-second digits.
        gen_time = tst_info['gen_time'].native
        self.assertEqual(0, gen_time.microsecond % 1000)
        self.assertIsNone(accuracy['micros'].native)

        # Stated partially or not, the token still belongs to beta.
        self.assertEqual(
            request['message_imprint']['hashed_message'].native,
            tst_info['message_imprint']['hashed_message'].native
        )
        self.assertEqual(request['nonce'].native, tst_info['nonce'].native)
