#!/usr/bin/env python3
# coding: utf-8
"""
Controlled experiment: same semantic Attribute set, different wire encodings,
and which bytes the existing fixture signature actually binds to.

Uses tests/fixtures/cms-signed.der + its embedded signer certificate
(no private key needed; the signature is a fixed evidentiary artifact).
"""
import os, sys, hashlib
ROOT = '/srv/fb2/mei8085/0769-asn1crypto-4-8ec42e2d'
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from asn1crypto import cms
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import cms_forensics as cf

FX = os.path.join(ROOT, 'tests/fixtures/')
raw = open(FX + 'cms-signed.der', 'rb').read()
info = cms.ContentInfo.load(raw)
signer = info['content']['signer_infos'][0]
sa = signer['signed_attrs']
wire_a0 = sa._header + sa._contents          # exact on-wire [0] IMPLICIT field TLV
children = cf.split_child_tlvs(sa._contents)  # the three Attribute TLVs in wire order
sig = signer['signature'].native
cert = cf._load_cert_bytes(cf._embedded_cert_blobs(info['content'])[0])
pub = cert.public_key()


def rsa_sha256_verify(data):
    try:
        pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def sem_map(tlv_31):
    """Parse a 0x31 SET TLV of CMSAttributes and return {oid: native value}."""
    obj = cms.CMSAttributes.load(tlv_31)
    m = {}
    for a in obj:
        m[a['type'].native] = a['values'][0].native
    return m


print('== baseline ==')
print('wire A0 TLV :', wire_a0.hex())
print('child order :', [c[:2].hex() for c in children], 'lengths', [len(c) for c in children])
P31 = b'\x31' + wire_a0[1:]
P30 = b'\x30' + wire_a0[1:]
print('P(31) sha256', hashlib.sha256(P31).hexdigest(), 'verify:', rsa_sha256_verify(P31))
print('P(30) sha256', hashlib.sha256(P30).hexdigest(), 'verify:', rsa_sha256_verify(P30))
sem_orig = sem_map(P31)

print('\n== variant 1: non-canonical SET order (swap attribute 0 and 2) ==')
shuffled_body = children[2] + children[1] + children[0]
assert len(shuffled_body) == len(sa._contents)
wire_order = b'\xa0' + wire_a0[1:2] + shuffled_body   # same short length octet 0x69
P_order = b'\x31' + wire_order[1:]
print('shuffled wire:', wire_order[:10].hex(), '...')
print('semantic map equal to original:', sem_map(P_order) == sem_orig)
# asn1crypto parses the shuffled SET and re-encodes canonically (sorted)
shuffled_obj = cms.CMSAttributes.load(P_order)
print('asn1crypto re-encode of parsed shuffled set == canonical P31?', shuffled_obj.dump() == P31)
print('original signature verifies over shuffled-order preimage:', rsa_sha256_verify(P_order), '(expected False)')

print('\n== variant 2: non-minimal long-form length (a0 69 -> a0 82 00 69) ==')
wire_len = b'\xa0\x82\x00\x69' + sa._contents
P_len = b'\x31' + wire_len[1:]
print('non-minimal preimage prefix:', P_len[:8].hex(), 'len', len(P_len))
len_obj = cms.CMSAttributes.load(b'\x31' + wire_len[1:])
print('parser accepts; untouched .dump() preserves non-minimal header:', len_obj.dump() == b'\x31' + wire_len[1:])
print('force re-encode canonicalizes to minimal:', len_obj.dump(force=True) == P31)
print('original signature verifies over non-minimal-length preimage:', rsa_sha256_verify(P_len), '(expected False)')

print('\n== variant 3: fresh re-encode from parsed typed objects ==')
rebuilt = cms.CMSAttributes(list(sa)).dump()
print('fresh CMSAttributes dump tag=0x%02x len=%d; equals P31: %s; verifies: %s' % (
    rebuilt[0], len(rebuilt), rebuilt == P31, rsa_sha256_verify(rebuilt)))
print('parsed sa.dump() (no mutation) equals original A0 wire slice:', sa.dump() == wire_a0)
print('whole ContentInfo.dump() equals original file:', info.dump() == raw)

print('\n== variant 4: mutation changes the set (append an extra attribute) ==')
fresh = cms.ContentInfo.load(raw)
fsigner = fresh['content']['signer_infos'][0]
fsa = fsigner['signed_attrs']
before = fsa.dump()
fsa.append(fsa[0])  # duplicate an existing parsed Attribute -> set mutation
after = fsa.dump()
print('mutated dump differs from preserved original:', after != before)
mut_preimage = b'\x31' + after[1:] if after[0] == 0xA0 else after
# after re-encode the field object carries implicit [0] tagging -> dump starts A0
print('mutated field dump first byte 0x%02x; original signature over mutated set verifies:' % after[0],
      rsa_sha256_verify(mut_preimage), '(expected False)')

print('\n== content digest vs attribute (two different commitments) ==')
econtent = bytes(info['content']['encap_content_info']['content'])
md = [a for a in sa if a['type'].native == 'message_digest'][0]['values'][0].native
ct = [a for a in sa if a['type'].native == 'content_type'][0]['values'][0].native
print('eContent (%d bytes): %r' % (len(econtent), econtent))
print('sha256(eContent) == message_digest attribute:', hashlib.sha256(econtent).digest() == md)
print('signed content_type attribute:', ct, '| encap eContentType:',
      info['content']['encap_content_info']['content_type'].native)
print('\nALL EXPERIMENTS COMPLETE')
