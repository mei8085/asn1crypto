#!/usr/bin/env python3
# coding: utf-8
"""Cross-fixture matrix: which exact byte preimage does each CMS signature cover?"""
import os, sys, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cms_forensics as cf
from asn1crypto import cms
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, dsa

FX = '/srv/fb2/mei8085/0769-asn1crypto-4-8ec42e2d/tests/fixtures/'
FILES = [
    'cms-signed.der',
    'pkcs7-signed.der',
    'cms-signed-digested.der',
    'pkcs7-signed-digested.der',
    'cms-signed-indefinite-length.der',
    'mozilla-generated-by-openssl.pkcs7.der',
    'smime-signature-generated-by-thunderbird.p7s',
]

HASH_CLS = {'sha1': hashes.SHA1, 'sha224': hashes.SHA224, 'sha256': hashes.SHA256,
            'sha384': hashes.SHA384, 'sha512': hashes.SHA512}


def verify_any(pub, sig, data, digest_name, sig_alg):
    hcls = HASH_CLS.get((digest_name or 'sha256').lower(), hashes.SHA256)
    alg = (sig_alg or '').lower()
    attempts = []
    if 'ecdsa' in alg:
        attempts.append(('ECDSA-' + digest_name, lambda: pub.verify(sig, data, ec.ECDSA(hcls()))))
    elif 'dsa' in alg:
        attempts.append(('DSA-' + digest_name, lambda: pub.verify(sig, data, dsa.DSA(hcls()))))
    else:
        attempts.append(('RSA-PKCS1v15-' + digest_name,
                         lambda: pub.verify(sig, data, padding.PKCS1v15(), hcls())))
        if 'pss' in alg:
            attempts.append(('RSA-PSS', lambda: pub.verify(
                sig, data, padding.PSS(mgf=padding.MGF1(hcls()), salt_length=padding.PSS.MAX_LENGTH), hcls())))
    for label, fn in attempts:
        try:
            fn()
            return label
        except InvalidSignature:
            continue
        except Exception as e:
            return 'ERR %s: %s' % (type(e).__name__, e)
    return None


for fname in FILES:
    path = FX + fname
    if not os.path.exists(path):
        print('=== %s MISSING' % fname); continue
    raw = open(path, 'rb').read()
    print('\n=== %s (%d bytes, sha256 %s)' % (fname, len(raw), hashlib.sha256(raw).hexdigest()[:16]))
    try:
        info = cms.ContentInfo.load(raw)
    except Exception as e:
        print('  load failed:', type(e).__name__, e); continue
    ct = info['content_type'].native
    print('  content_type =', ct)
    if ct != 'signed_data':
        continue
    sd = info['content']
    try:
        cert_blobs = cf._embedded_cert_blobs(sd)
    except Exception as e:
        cert_blobs = []
        print('  cert extraction error:', e)
    pubs = []
    for b in cert_blobs:
        try:
            c = cf._load_cert_bytes(b)
            pubs.append((c.subject.rfc4514_string()[:60], c.public_key()))
        except Exception as e:
            print('  cert load err', e)
    print('  embedded certs:', len(pubs))
    for si, signer in enumerate(sd['signer_infos']):
        print('  -- signer %d: digest=%s sigalg=%s siglen=%d' % (
            si, signer['digest_algorithm']['algorithm'].native,
            signer['signature_algorithm']['algorithm'].native,
            len(signer['signature'].native)))
        sa = signer['signed_attrs']
        if sa is None or sa is cf.core.VOID:
            print('     no signed_attrs'); continue
        wire = sa._header + sa._contents + (sa._trailer or b'')
        body = sa._contents
        cands = {
            'wire-as-on-disk (A0/other tag)': wire,
            'tag-sub->30 (RFC5652 seq)': b'\x30' + wire[1:],
            'tag-sub->31 (SET unchanged)': b'\x31' + wire[1:],
            'contents-only': body,
        }
        try:
            rebuilt = cms.CMSAttributes(list(sa)).dump()
            cands['fresh-CMSAttributes.dump()'] = rebuilt
            if rebuilt[0] == 0x31:
                cands['fresh 31->30'] = b'\x30' + rebuilt[1:]
        except Exception as e:
            print('     rebuild err:', type(e).__name__, e)
        # canonical raw split order info
        children = cf.split_child_tlvs(body)
        print('     sa wire first=0x%02x hdr=%s canonical_sorted=%s der_canonical=%s attrs=%s' % (
            wire[0], sa._header.hex(), children == sorted(children),
            cf.is_der_canonical(wire), [a['type'].native for a in sa]))
        sig = signer['signature'].native
        dig = signer['digest_algorithm']['algorithm'].native
        salg = signer['signature_algorithm']['algorithm'].native
        found_any = False
        for cname, data in cands.items():
            for subj, pub in pubs:
                ok = verify_any(pub, sig, data, dig, salg)
                if ok:
                    print('     *** MATCH preimage [%s] via cert %s (%s)' % (cname, subj, ok))
                    found_any = True
        if not found_any:
            print('     no candidate verified against %d embedded cert(s)' % len(pubs))
