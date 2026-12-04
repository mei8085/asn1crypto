#!/usr/bin/env python3
# coding: utf-8
"""
CMS signed-attribute signing-bytes forensic extractor (reference implementation).

Purpose
-------
Answer the forensic question: *which exact bytes does a CMS SignerInfo
signature commit to, and which bytes does the message_digest attribute commit
to?*

The module is deliberately read-only with respect to the evidence:

  * the original evidence byte buffer is the only source of the bytes that are
    hashed / verified;
  * asn1crypto is used for semantic parsing only; parsed objects are never
    mutated and ``dump(force=True)`` is never called on them;
  * the signedAttrs field TLV is recovered from the bytes that the parser
    preserved on the parsed object (``_header + _contents + _trailer``), and
    its absolute offsets are independently located with the low-level TLV
    scanner in ``asn1crypto.parser``.

The signing input per RFC 5652 section 5.4 (and identically RFC 2315
section 9.3 for PKCS#7) is a *separate* DER encoding of the
``SignedAttributes ::= SET OF Attribute`` value: the universal SET OF tag
(0x31) is used, never the IMPLICIT [0] tag (0xA0) that appears in the
SignerInfo field, and never a SEQUENCE tag (0x30) -- the latter is a
common misconception that is rejected by real signer certificates (see
experiment_diversity.py and cms-attribute-signing-bytes.md).  For a
well-formed DER message the forensic reconstruction is therefore the exact
on-wire field TLV with its first octet changed from 0xA0 to 0x31; every
length octet and every attribute encoding is preserved verbatim.

This module does not trust re-encoding: verification against the signer
certificate is the cryptographic anchor that proves the reconstructed bytes
are the signed preimage.  It verifies the RFC reconstruction first and also
tests diagnostic alternatives (raw A0 wire, the 0x30 substitution) so that
non-standard producers are detected and reported instead of silently
"corrected".
"""

from __future__ import print_function

import hashlib
import os
import sys

# Allow running directly from the scratch directory against the checkout above.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from asn1crypto import cms, core
from asn1crypto.parser import _parse

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


# ---------------------------------------------------------------------------
# Raw TLV scanning (independent of the typed object tree)
# ---------------------------------------------------------------------------

def scan_tlvs(data, start=0, end=None, depth=0, max_depth=16):
    """
    Yield dicts describing every TLV in ``data[start:end]``.

    Constructed TLVs are recursed into.  Each dict carries absolute offsets and
    the exact header/contents/trailer slices returned by the low-level parser.
    """
    end = len(data) if end is None else end
    p = start
    while p < end:
        # NB: do not forward our tree depth as _parse's ``depth`` -- that
        # parameter guards _parse's own indefinite-length EOC scan.
        info, consumed = _parse(data, end, pointer=p)
        class_, method, tag, header, contents, trailer = info
        content_start = p + len(header)
        content_end = content_start + len(contents)
        yield {
            'start': p,
            'end': consumed,
            'content_start': content_start,
            'content_end': content_end,
            'class_': class_,
            'method': method,
            'tag': tag,
            'header': header,
            'contents': contents,
            'trailer': trailer,
            'depth': depth,
        }
        if method == 1 and depth < max_depth and content_end > content_start:
            for sub in scan_tlvs(data, content_start, content_end, depth + 1, max_depth):
                yield sub
        p = consumed


def split_child_tlvs(contents):
    """Split a constructed contents blob into its child TLV byte strings."""
    out = []
    p = 0
    n = len(contents)
    while p < n:
        info, consumed = _parse(contents, n, pointer=p)
        _, _, _, header, content, trailer = info
        out.append(contents[p:consumed])
        p = consumed
    return out


def length_form(header):
    """Human-readable description of the length encoding in a TLV header."""
    if len(header) < 2:
        return 'unknown'
    first_len = header[1]
    if first_len == 0x80:
        return 'indefinite (BER)'
    if first_len < 0x80:
        return 'short-form (%d)' % first_len
    n = first_len & 0x7F
    raw_len = header[2:2 + n]
    value = int.from_bytes(raw_len, 'big') if hasattr(int, 'from_bytes') else \
        int(''.join('%02x' % b for b in raw_len), 16)
    minimal = (n == 1 and value >= 128 and raw_len[0] != 0) or n > 1 and raw_len[0] != 0
    return 'long-form %d octet(s), length=%d, %s' % (
        n, value, 'minimal-DER' if minimal else 'NON-MINIMAL')


def is_der_canonical(tlv):
    """
    Check DER canonicality of a complete TLV: minimal tag (parser guarantees
    this while parsing), definite minimal length, and recursively canonical
    children of constructed elements.
    """
    try:
        info, consumed = _parse(tlv, len(tlv))
    except ValueError:
        return False
    if consumed != len(tlv):
        return False
    class_, method, tag, header, contents, trailer = info
    if trailer:
        return False  # indefinite-length EOC trailer
    lf = length_form(header)
    if 'NON-MINIMAL' in lf or 'indefinite' in lf:
        return False
    if method == 1:
        for child in split_child_tlvs(contents):
            if not is_der_canonical(child):
                return False
    return True


# ---------------------------------------------------------------------------
# CMS extraction
# ---------------------------------------------------------------------------

def _load_cert_bytes(blob):
    """Load a certificate from DER or PEM bytes; return cryptography cert."""
    try:
        return cx509.load_der_x509_certificate(blob)
    except Exception:
        return cx509.load_pem_x509_certificate(blob)


def _embedded_cert_blobs(signed_data):
    """Return raw DER cert blobs carried in SignedData.certificates."""
    blobs = []
    try:
        cert_set = signed_data['certificates']
    except Exception:
        return blobs
    if cert_set is None or cert_set is core.VOID:
        return blobs
    try:
        if len(cert_set) == 0:
            return blobs
    except Exception:
        return blobs
    for choice in cert_set:
        # CertificateChoices is a Choice; prefer the resolved alternative.
        cand = choice
        chosen = getattr(cand, 'chosen', None)
        if chosen is not None:
            try:
                cand = chosen
            except Exception:
                cand = choice
        try:
            blobs.append(cand.dump())
        except Exception:
            try:
                blobs.append(choice.dump())
            except Exception:
                pass
    return blobs


# Import EC/DSA dispatch classes
from cryptography.hazmat.primitives.asymmetric import ec, dsa  # noqa: E402


def verify_signature(pub_key, signature, signed_input, digest_name, sig_alg_name):
    """Dispatch verification based on signature algorithm name."""
    alg = (sig_alg_name or '').lower()
    digest_name = (digest_name or 'sha256').lower()
    hash_cls = {
        'sha1': hashes.SHA1,
        'sha224': hashes.SHA224,
        'sha256': hashes.SHA256,
        'sha384': hashes.SHA384,
        'sha512': hashes.SHA512,
    }.get(digest_name, hashes.SHA256)
    try:
        if 'rsassa_pss' in alg or 'pss' in alg:
            pub_key.verify(
                signature, signed_input,
                padding.PSS(mgf=padding.MGF1(hash_cls()), salt_length=padding.PSS.MAX_LENGTH),
                hash_cls())
            return True
        if 'rsa' in alg:
            pub_key.verify(signature, signed_input, padding.PKCS1v15(), hash_cls())
            return True
        if 'ecdsa' in alg:
            pub_key.verify(signature, signed_input, ec.ECDSA(hash_cls()))
            return True
        if 'dsa' in alg:
            pub_key.verify(signature, signed_input, dsa.DSA(hash_cls()))
            return True
        # Fallback: try RSA PKCS1v15 with the digest
        pub_key.verify(signature, signed_input, padding.PKCS1v15(), hash_cls())
        return True
    except Exception:
        return False


def analyze_signer(raw, info, signed_data, signer, index, external_cert_blobs=()):
    r = {'signer_index': index}

    r['version'] = signer['version'].native
    sid = signer['sid']
    try:
        r['sid_type'] = sid.choice
    except Exception:
        r['sid_type'] = '?'
    try:
        r['sid_native'] = repr(sid.native)[:200]
    except Exception:
        r['sid_native'] = '?'

    digest_alg = signer['digest_algorithm']['algorithm'].native
    sig_alg = signer['signature_algorithm']['algorithm'].native
    r['digest_algorithm'] = digest_alg
    r['signature_algorithm'] = sig_alg
    signature = signer['signature'].native
    r['signature_len'] = len(signature)
    r['signature_sha256'] = hashlib.sha256(signature).hexdigest()

    # --- signedAttrs exact wire bytes -------------------------------------
    sa = signer['signed_attrs']
    if sa is None or sa is core.VOID:
        r['signed_attrs_present'] = False
        return r
    r['signed_attrs_present'] = True
    r['sa_class'] = sa.class_
    r['sa_tag'] = sa.tag
    r['sa_implicit'] = bool(sa.implicit)

    sa_tlv = sa._header + sa._contents + (sa._trailer or b'')
    r['sa_tlv_len'] = len(sa_tlv)
    r['sa_first_octet'] = '0x%02x' % sa_tlv[0]
    r['sa_header_hex'] = sa._header.hex()
    r['sa_length_form'] = length_form(sa._header)
    r['sa_dump_matches_cached_slices'] = (sa.dump() == sa_tlv)

    # Independent offset location in the evidence buffer
    matches = []
    try:
        matches = [t for t in scan_tlvs(raw) if raw[t['start']:t['end']] == sa_tlv]
    except ValueError:
        matches = []
    if not matches:
        # Fallback: plain byte search (still exact-slice matching).
        at = raw.find(sa_tlv)
        if at >= 0:
            matches = [{'start': at, 'end': at + len(sa_tlv)}]
    r['sa_occurrences_in_message'] = len(matches)
    if matches:
        m = matches[0]
        r['sa_offset_start'] = m['start']
        r['sa_offset_end'] = m['end']
        r['sa_offset_range'] = '%d-%d' % (m['start'], m['end'])

    r['sa_tlv_sha256'] = hashlib.sha256(sa_tlv).hexdigest()

    # RFC 5652 5.4 / RFC 2315 9.3: the digest input is a separate DER
    # encoding of the SignedAttributes SET OF value using the universal SET
    # OF tag 0x31 -- NOT the IMPLICIT [0] tag 0xA0 carried in SignerInfo,
    # and NOT a SEQUENCE tag 0x30.  Only the first tag octet is substituted;
    # the length octets and every Attribute TLV are the original wire bytes.
    if sa_tlv[0] == 0xA0:
        signed_input = b'\x31' + sa_tlv[1:]
        r['reconstruction'] = 'replace first octet 0xA0 (IMPLICIT [0]) with 0x31 (SET OF, RFC 5652 5.4)'
    elif sa_tlv[0] == 0x31:
        signed_input = sa_tlv
        r['reconstruction'] = 'field already carries universal SET OF tag 0x31'
    else:
        signed_input = sa_tlv
        r['reconstruction'] = 'UNEXPECTED first tag 0x%02x; no substitution applied' % sa_tlv[0]
    r['signed_input_tag'] = '0x31'
    r['signed_input_len'] = len(signed_input)
    r['signed_input_sha256'] = hashlib.sha256(signed_input).hexdigest()
    r['signed_input_prefix_hex'] = signed_input[:12].hex()

    # Diagnostic alternatives used to detect non-standard producers.
    candidates = {
        'rfc5652_set_0x31': signed_input,
        'wire_implicit_a0': sa_tlv,
        'sequence_0x30_substitution': b'\x30' + sa_tlv[1:],
        'attrs_contents_only': sa._contents,
    }
    r['candidate_sha256'] = {name: hashlib.sha256(data).hexdigest()
                             for name, data in candidates.items()}

    # --- attribute semantics / ordering / canonicality ---------------------
    attrs = list(sa)
    r['attr_count'] = len(attrs)
    r['attr_order_on_wire'] = [a['type'].native for a in attrs]
    raw_children = split_child_tlvs(sa._contents)
    r['attr_encoding_order_is_der_sorted'] = (raw_children == sorted(raw_children))
    r['signed_attrs_tlv_is_der_canonical'] = is_der_canonical(sa_tlv)
    r['sa_force_reencode_identical'] = None  # not invoked; computed by caller experiment

    # --- message_digest attribute vs eContent ------------------------------
    md_value = None
    content_type_attr = None
    for a in attrs:
        oid = a['type'].native
        if oid == 'message_digest':
            md_value = a['values'][0].native
        elif oid == 'content_type':
            content_type_attr = a['values'][0].native
    r['signed_content_type_attr'] = content_type_attr
    r['message_digest_attr_hex'] = md_value.hex() if md_value else None

    eci = signed_data['encap_content_info']
    ec = eci['content']
    if ec is core.VOID:
        # Detached signature (e.g. S/MIME .p7s): the payload is supplied
        # out-of-band, so the message_digest attribute cannot be checked here.
        r['econtent_present'] = False
        r['content_digest_check'] = 'skipped: detached signature, eContent absent'
    else:
        r['econtent_present'] = True
        econtent = bytes(ec)
        r['econtent_len'] = len(econtent)
        r['econtent_sha256'] = hashlib.sha256(econtent).hexdigest()
        try:
            r['econtent_preview'] = repr(econtent[:80])
        except Exception:
            pass
        if md_value is not None:
            actual = hashlib.new(digest_alg, econtent).digest()
            r['content_digest_matches_message_digest_attr'] = (actual == md_value)
            r['content_digest_computed_hex'] = actual.hex()

    # --- signature verification against available certs --------------------
    cert_blobs = _embedded_cert_blobs(signed_data) + list(external_cert_blobs)
    r['cert_candidates'] = len(cert_blobs)
    verifications = []
    matched_preimages = []
    for ci, blob in enumerate(cert_blobs):
        try:
            cert = _load_cert_bytes(blob)
            pub = cert.public_key() if callable(getattr(cert, 'public_key', None)) \
                else cert.public_key
            cn = cert.subject.rfc4514_string()
        except Exception as e:
            verifications.append({'cert_index': ci, 'error': '%s: %s' % (type(e).__name__, e)})
            continue
        cert_result = {
            'cert_index': ci,
            'subject': cn,
            'issuer': cert.issuer.rfc4514_string(),
            'serial': str(cert.serial_number),
            'candidate_results': {},
        }
        for cname, cdata in candidates.items():
            ok = verify_signature(pub, signature, cdata, digest_alg, sig_alg)
            cert_result['candidate_results'][cname] = ok
            if ok:
                matched_preimages.append({'cert_index': ci, 'subject': cn, 'preimage': cname})
        verifications.append(cert_result)
    r['verifications'] = verifications
    r['matched_preimages'] = matched_preimages
    r['signature_valid_with_available_cert'] = any(
        m['preimage'] == 'rfc5652_set_0x31' for m in matched_preimages)
    r['any_candidate_verifies'] = bool(matched_preimages)

    return r


def analyze_file(path, external_cert_paths=()):
    raw = open(path, 'rb').read()
    external_blobs = []
    for cp in external_cert_paths:
        external_blobs.append(open(cp, 'rb').read())

    report = {
        'path': path,
        'size': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
    }
    info = cms.ContentInfo.load(raw)
    report['outer_content_type'] = info['content_type'].native
    report['top_dump_byte_identical_without_mutation'] = (info.dump() == raw)

    if report['outer_content_type'] != 'signed_data':
        report['note'] = 'Not a SignedData ContentInfo; signer analysis skipped'
        return report

    signed_data = info['content']
    report['signed_data_version'] = signed_data['version'].native
    report['digest_algorithms'] = [a['algorithm'].native for a in signed_data['digest_algorithms']]

    signer_infos = signed_data['signer_infos']
    report['signer_count'] = len(signer_infos)
    report['signers'] = [
        analyze_signer(raw, info, signed_data, s, i, external_blobs)
        for i, s in enumerate(signer_infos)
    ]
    return report


def print_report(r, indent=0):
    pad = '  ' * indent
    for k, v in r.items():
        if k == 'signers':
            print('%s%s:' % (pad, k))
            for sr in v:
                print_report(sr, indent + 1)
        elif k == 'verifications':
            print('%s%s:' % (pad, k))
            for vv in v:
                print('%s  - %s' % (pad, vv))
        elif isinstance(v, (dict, list)):
            print('%s%s = %r' % (pad, k, v))
        else:
            print('%s%-52s %s' % (pad, k + ':', v))


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(description='CMS signed-attribute signing-bytes extractor')
    ap.add_argument('cms_file', help='CMS/PKCS#7 DER file')
    ap.add_argument('--cert', action='append', default=[], help='external signer cert (DER/PEM)')
    ap.add_argument('--json', action='store_true', help='emit JSON')
    args = ap.parse_args()
    rep = analyze_file(args.cms_file, args.cert)
    if args.json:
        import json
        print(json.dumps(rep, indent=2, default=str))
    else:
        print_report(rep)
