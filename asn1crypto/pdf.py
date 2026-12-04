# coding: utf-8

"""
ASN.1 type classes for PDF signature structures. Adds extra oid mapping and
value parsing to asn1crypto.x509.Extension() and asn1crypto.cms.CMSAttribute().

In addition to the ASN.1 type definitions, this module provides a revocation
archive evidence index (see :func:`revocation_archive_index`). Long-term
signature validation (PAdES/LTV) embeds revocation proofs - certificate
revocation lists (CRLs), OCSP responses and other revocation information -
inside CMS attributes instead of relying on externally available evidence.
The index walks a CMS structure and records, for every embedded proof, both
the raw evidence and exactly where it was found, so that a reviewer can trace
each proof back to the encoding of the CMS attribute it came from. The index
never modifies the original message, and it never judges whether the proofs
establish that a certificate is valid or revoked - it only records what was
embedded and how far the contents could be interpreted.
"""

from __future__ import unicode_literals, division, absolute_import, print_function

from .cms import CMSAttributes, CMSAttributeType, CMSAttribute, ContentInfo, SignerInfos
from .core import (
    Boolean,
    Integer,
    Null,
    ObjectIdentifier,
    OctetString,
    Sequence,
    SequenceOf,
    SetOf,
    Void,
)
from .crl import CertificateList
from .ocsp import OCSPResponse
from ._types import byte_cls
from .util import OrderedDict
from .x509 import (
    Extension,
    ExtensionId,
    GeneralName,
    KeyPurposeId,
)


# The attribute OIDs that carry archived revocation information. The Adobe
# OID is used by PDF (PAdES) signatures, while the OID from RFC 3852 is the
# standardized CMS spelling of the same RevocationInfoArchival structure.
REVOCATION_ARCHIVAL_ATTRIBUTE_OIDS = OrderedDict([
    ('1.2.840.113583.1.1.8', 'adobe_revocation_info_archival'),
    ('1.2.840.113549.1.9.16.2.22', 'revocation_info_archival'),
])

# The proof categories that a RevocationInfoArchival sequence can contain.
# The values double as the field names of RevocationInfoArchival.
REVOCATION_EVIDENCE_CATEGORIES = ('crl', 'ocsp', 'other_rev_info')

# Interpretation states recorded for every indexed piece of evidence.
REVOCATION_EVIDENCE_STATES = ('parsed', 'unparseable', 'unknown_format')


class AdobeArchiveRevInfo(Sequence):
    _fields = [
        ('version', Integer)
    ]


class AdobeTimestamp(Sequence):
    _fields = [
        ('version', Integer),
        ('location', GeneralName),
        ('requires_auth', Boolean, {'optional': True, 'default': False}),
    ]


class OtherRevInfo(Sequence):
    _fields = [
        ('type', ObjectIdentifier),
        ('value', OctetString),
    ]


class SequenceOfCertificateList(SequenceOf):
    _child_spec = CertificateList


class SequenceOfOCSPResponse(SequenceOf):
    _child_spec = OCSPResponse


class SequenceOfOtherRevInfo(SequenceOf):
    _child_spec = OtherRevInfo


class RevocationInfoArchival(Sequence):
    _fields = [
        ('crl', SequenceOfCertificateList, {'explicit': 0, 'optional': True}),
        ('ocsp', SequenceOfOCSPResponse, {'explicit': 1, 'optional': True}),
        ('other_rev_info', SequenceOfOtherRevInfo, {'explicit': 2, 'optional': True}),
    ]


class SetOfRevocationInfoArchival(SetOf):
    _child_spec = RevocationInfoArchival


ExtensionId._map['1.2.840.113583.1.1.9.2'] = 'adobe_archive_rev_info'
ExtensionId._map['1.2.840.113583.1.1.9.1'] = 'adobe_timestamp'
ExtensionId._map['1.2.840.113583.1.1.10'] = 'adobe_ppklite_credential'
Extension._oid_specs['adobe_archive_rev_info'] = AdobeArchiveRevInfo
Extension._oid_specs['adobe_timestamp'] = AdobeTimestamp
Extension._oid_specs['adobe_ppklite_credential'] = Null
KeyPurposeId._map['1.2.840.113583.1.1.5'] = 'pdf_signing'
for _oid, _name in REVOCATION_ARCHIVAL_ATTRIBUTE_OIDS.items():
    CMSAttributeType._map.setdefault(_oid, _name)
    CMSAttribute._oid_specs.setdefault(_name, SetOfRevocationInfoArchival)


def _walk_cms_attributes(content_info):
    """
    Yields every CMS attribute inside a ContentInfo, together with the path of
    field names and indices used to reach it. Both signed and unsigned
    attributes of every SignerInfo are visited, as are the unprotected
    attributes of enveloped, authenticated and authenticated-enveloped data.

    :param content_info:
        A cms.ContentInfo object

    :return:
        A generator yielding (attribute, path) tuples, where path is a list of
        unicode strings and integers
    """

    path = ['content']
    content = content_info['content']

    # ContentInfo stores the encapsulated content in an Any field; the parsed
    # value is the actual CMS data structure (SignedData, EnvelopedData, ...).
    if hasattr(content, 'parsed'):
        content = content.parsed

    # Only fields that can lead to a CMS attribute set are traversed; this
    # keeps the walk out of certificates, embedded CRLs and other payload that
    # can never contain an archival attribute.
    relevant_fields = frozenset((
        'signer_infos',
        'signed_attrs',
        'unsigned_attrs',
        'unprotected_attrs',
        'auth_attrs',
        'unauth_attrs',
    ))

    def _walk(node, node_path):
        # The attribute sets themselves: yield each attribute with its path.
        if isinstance(node, CMSAttributes):
            for index, attribute in enumerate(node):
                yield attribute, node_path + [index]
            return

        # A set of SignerInfo objects: descend into each member, whose own
        # signed/unsigned attribute sets are picked up by the generic branch.
        if isinstance(node, SignerInfos):
            for index, signer_info in enumerate(node):
                for result in _walk(signer_info, node_path + [index]):
                    yield result
            return

        # CMS structures (SignedData, SignerInfo, EnvelopedData, ...): recurse
        # through the present fields that are able to carry attribute sets.
        if hasattr(node, '_fields'):
            for field_info in node._fields:
                field_name = field_info[0]
                if field_name not in relevant_fields:
                    continue
                try:
                    field = node[field_name]
                except (KeyError, ValueError):
                    # Optional field that is not present
                    continue
                if field is None:
                    continue
                for result in _walk(field, node_path + [field_name]):
                    yield result

    for result in _walk(content, path):
        yield result


def _summarize_crl(crl):
    """
    Extracts reviewer-facing structural information from a parsed CRL without
    performing any revocation checking.

    :param crl:
        A crl.CertificateList object

    :return:
        An OrderedDict of structured information
    """

    tbs = crl['tbs_cert_list']
    revoked = tbs['revoked_certificates']
    return OrderedDict([
        ('issuer', tbs['issuer'].native),
        ('this_update', tbs['this_update'].native),
        ('next_update', tbs['next_update'].native),
        ('revoked_certificate_count', 0 if revoked is None else len(revoked)),
    ])


def _summarize_ocsp(ocsp_response):
    """
    Extracts reviewer-facing structural information from a parsed OCSP
    response without judging the status of any certificate.

    :param ocsp_response:
        An ocsp.OCSPResponse object

    :return:
        An OrderedDict of structured information
    """

    summary = OrderedDict([
        ('response_status', ocsp_response['response_status'].native),
        ('response_type', None),
        ('responder_id', None),
        ('produced_at', None),
        ('single_response_count', 0),
        ('cert_statuses', []),
    ])

    response_bytes = ocsp_response['response_bytes']
    if response_bytes is None or isinstance(response_bytes, Void):
        return summary

    summary['response_type'] = response_bytes['response_type'].native
    basic = response_bytes['response'].parsed
    response_data = basic['tbs_response_data']
    responder_id = response_data['responder_id']
    summary['responder_id'] = OrderedDict([
        ('name', responder_id.name),
        ('value', responder_id.chosen.native),
    ])
    summary['produced_at'] = response_data['produced_at'].native

    statuses = []
    for single_response in response_data['responses']:
        cert_status = single_response['cert_status']
        statuses.append(cert_status.name)
    summary['single_response_count'] = len(statuses)
    summary['cert_statuses'] = statuses
    return summary


def _summarize_other(other_rev_info):
    """
    Extracts the structural information available from an
    OtherRevocationInfoFormat value: its format OID and the raw wrapped value.
    Unknown formats are deliberately not interpreted any further.

    :param other_rev_info:
        A pdf.OtherRevInfo object

    :return:
        An OrderedDict with the format identifier and the wrapped value
    """

    return OrderedDict([
        ('type', other_rev_info['type'].native),
        ('value', other_rev_info['value'].native),
    ])


def _format_exception(e):
    """
    Renders an exception as a short, single-line explanation for an index entry.

    :param e:
        An Exception instance

    :return:
        A unicode string
    """

    if e.args:
        return '%s: %s' % (type(e).__name__, e.args[0])
    return type(e).__name__


def _make_evidence_entry(category, state, attribute_name, location, evidence,
                         info=None, error=None):
    """
    Creates one evidence index entry as an OrderedDict with a fixed key order.

    :param category:
        The proof category unicode string, or None when no category could be
        determined
    :param state:
        One of the values in REVOCATION_EVIDENCE_STATES
    :param attribute_name:
        The unicode name of the containing attribute type
    :param location:
        A list of field names and indices from the ContentInfo content to the
        evidence
    :param evidence:
        The raw byte string of the embedded evidence
    :param info:
        Structured information about the evidence, or None
    :param error:
        A short explanation when the evidence could not be interpreted
    """

    return OrderedDict([
        ('category', category),
        ('state', state),
        ('attribute_type', attribute_name),
        ('location', list(location)),
        # The exact bytes of the proof as embedded in the original CMS
        # attribute. dump() without force preserves the original (possibly
        # BER) encoding instead of regenerating it.
        ('evidence', evidence),
        ('info', info),
        ('error', error),
    ])


def _index_archival_value(attribute, attribute_path, attribute_name, value_index):
    """
    Indexes one RevocationInfoArchival value carried by an archival attribute.

    Three levels of interpretability are handled:

     - every recognized category field that parses yields one entry per proof,
       with structured info for proofs matching the category spec
     - a proof whose bytes do not match the category spec is retained verbatim
       with an ``unparseable`` state
     - a value that cannot be interpreted as a RevocationInfoArchival at all is
       retained verbatim as a single ``unknown_format`` entry

    :param attribute:
        The cms.CMSAttribute object the value belongs to
    :param attribute_path:
        The path of field names and indices leading to the attribute
    :param attribute_name:
        The unicode name of the attribute type
    :param value_index:
        The index of the RevocationInfoArchival value inside the attribute's
        value set

    :return:
        A list of index entry OrderedDicts, one per embedded proof
    """

    entries = []
    values = attribute['values']
    raw_value = values[value_index]
    archival_path = attribute_path + ['values', value_index]

    try:
        archival = raw_value
        # Touch each category through the RevocationInfoArchival spec; if the
        # value was parsed into a generic container this re-parses the raw
        # bytes through the proper structure instead.
        if not isinstance(archival, RevocationInfoArchival):
            archival = RevocationInfoArchival.load(raw_value.dump())
        # Force category resolution up front so structural failures surface
        # here rather than halfway through the loop.
        category_fields = []
        for category in REVOCATION_EVIDENCE_CATEGORIES:
            category_fields.append((category, archival[category]))
    except (ValueError, TypeError, KeyError, AttributeError) as e:
        # The value cannot be interpreted as a RevocationInfoArchival at all.
        # Keep the raw bytes and a traceable location; no claim is made about
        # what the contents represent.
        entries.append(_make_evidence_entry(
            category=None,
            state='unknown_format',
            attribute_name=attribute_name,
            location=archival_path,
            evidence=raw_value.dump(),
            error=_format_exception(e)
        ))
        return entries

    summarizers = {
        'crl': (CertificateList, _summarize_crl),
        'ocsp': (OCSPResponse, _summarize_ocsp),
        'other_rev_info': (OtherRevInfo, _summarize_other),
    }

    for category, category_field in category_fields:
        if category_field is None or isinstance(category_field, Void):
            continue

        expected_spec, summarizer = summarizers[category]
        for proof_index, proof in enumerate(category_field):
            proof_path = archival_path + [category, proof_index]
            raw_evidence = proof.dump()
            try:
                if not isinstance(proof, expected_spec):
                    # Re-parse the raw bytes through the category's own spec so
                    # that an unexpected choice still gets an interpretation
                    # attempt rather than being silently mislabeled.
                    proof = expected_spec.load(raw_evidence)
                info = summarizer(proof)
                entries.append(_make_evidence_entry(
                    category=category,
                    state='parsed',
                    attribute_name=attribute_name,
                    location=proof_path,
                    evidence=raw_evidence,
                    info=info
                ))
            except (ValueError, TypeError, KeyError, AttributeError) as e:
                entries.append(_make_evidence_entry(
                    category=category,
                    state='unparseable',
                    attribute_name=attribute_name,
                    location=proof_path,
                    evidence=raw_evidence,
                    error=_format_exception(e)
                ))

    # If none of the three category fields yielded an entry, distinguish an
    # empty (but valid) RevocationInfoArchival from content the parser could
    # not assign to any field. The cached contents of the value still hold the
    # original bytes; when the recognized category fields do not account for
    # all of them, the remainder is unexplained evidence and must be retained
    # verbatim rather than silently dropped.
    if not entries:
        recognized_content = b''.join(
            category_field.dump()
            for category, category_field in category_fields
            if category_field is not None and not isinstance(category_field, Void)
        )
        original_contents = archival.contents or b''
        if original_contents and not recognized_content:
            entries.append(_make_evidence_entry(
                category=None,
                state='unknown_format',
                attribute_name=attribute_name,
                location=archival_path,
                evidence=raw_value.dump(),
                error='RevocationInfoArchival contains content that does not '
                      'match the crl, ocsp or otherRevInfo fields'
            ))
        # Otherwise the archival is empty: valid structure, no proofs to index.

    return entries


def revocation_archive_index(content_info):
    """
    Builds an index of the revocation evidence embedded in the CMS attributes
    of a ContentInfo. Only the revocation archival attributes
    (``adobe_revocation_info_archival`` / ``revocation_info_archival``) are
    inspected; all other attributes are ignored.

    The index records each embedded proof by category (``"crl"``, ``"ocsp"``
    or ``"other_rev_info"``), preserving both the raw evidence bytes and the
    location at which it was found. Every entry's ``location`` is a path of
    field names and indices rooted at the ContentInfo's parsed content, so the
    original CMS attribute encoding can be located again by walking the same
    path. Evidence that can be interpreted gets structured information in
    ``info``; evidence that cannot be interpreted is still retained verbatim
    and marked with an ``unparseable`` state and an explanatory ``error``.

    Building the index does not mutate the input: the message is never
    re-encoded or rewritten, and nothing in the index asserts whether the
    evidence proves a certificate valid or revoked. That judgment is left to
    the caller.

    :param content_info:
        A cms.ContentInfo object, or the DER/BER encoded byte string of one

    :return:
        An OrderedDict with two keys:

         - ``"attributes"``: a list, in document order, of one OrderedDict per
           archival attribute, each containing ``"attribute_type"``,
           ``"location"`` and the attribute's raw ``"encoding"``
         - ``"evidence"``: a list, in document order, of one OrderedDict per
           embedded proof with the keys ``"category"``, ``"state"``,
           ``"attribute_type"``, ``"location"``, ``"evidence"``, ``"info"``
           and ``"error"``
    """

    if isinstance(content_info, byte_cls):
        content_info = ContentInfo.load(content_info)
    elif not isinstance(content_info, ContentInfo):
        raise TypeError(
            'content_info must be a cms.ContentInfo object or byte string, '
            'not %s' % type(content_info).__name__
        )

    indexed_attributes = []
    evidence_entries = []

    for attribute, attribute_path in _walk_cms_attributes(content_info):
        try:
            attribute_type = attribute['type'].native
        except (ValueError, AttributeError):
            # A malformed attribute type can neither be matched nor located
            # safely, so it is skipped rather than aborting the whole index.
            continue

        if attribute_type not in REVOCATION_ARCHIVAL_ATTRIBUTE_OIDS.values():
            continue

        attribute_name = attribute_type
        indexed_attributes.append(OrderedDict([
            ('attribute_type', attribute_name),
            ('location', list(attribute_path)),
            ('encoding', attribute.dump()),
        ]))

        try:
            values = attribute['values']
        except (ValueError, KeyError):
            # The value set itself cannot be parsed; the attribute is still on
            # record above with its raw encoding, but it yields no evidence.
            continue

        for value_index in range(len(values)):
            try:
                entries = _index_archival_value(
                    attribute,
                    attribute_path,
                    attribute_name,
                    value_index
                )
            except (ValueError, TypeError, KeyError, AttributeError) as e:
                # Defensive fallback: even if the per-value indexing itself
                # fails, retain the raw value with a traceable location rather
                # than dropping evidence silently.
                entries = [_make_evidence_entry(
                    category=None,
                    state='unknown_format',
                    attribute_name=attribute_name,
                    location=attribute_path + ['values', value_index],
                    evidence=values[value_index].dump(),
                    error=_format_exception(e)
                )]
            evidence_entries.extend(entries)

    return OrderedDict([
        ('attributes', indexed_attributes),
        ('evidence', evidence_entries),
    ])
