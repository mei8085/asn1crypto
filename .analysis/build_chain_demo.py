# coding: utf-8
"""
End-to-end reference demonstration for the archive-renewal analysis report.

Builds, with the repo's own asn1crypto codec plus `cryptography` for real
RSA signatures:

  * an original archive data group (4 objects, incl. the original artifact)
  * RFC 4998 canonical EvidenceRecord with TWO chains:
      - chain 0: initial ArchiveTimeStamp (SHA-1 Merkle root) + timestamp
        renewal ATS (SHA-1 imprint over the previous TimeStampToken DER)
      - chain 1: hash-tree renewal with SHA-256, binding the data hashes and
        the DER of all previous chains (RFC 4998 section 5.2)
  * a second, independent EvidenceRecord from a second TSA with SHA-512
  * a CMS signed archive with an RFC 3161 signature-time-stamp attribute,
    showing that the newer token covers only SignerInfo.signature

Then verifies every link using the RFC 4998/5544 rules and runs negative
controls. Prints a transcript; exits non-zero if any check fails.

NOTE: this script is analysis scaffolding, not part of the library.
"""
from __future__ import print_function
import datetime
import hashlib
import sys

REPO = "/srv/fb2/mei8085/0785-asn1crypto-12-bf5fadcf"
sys.path.insert(0, REPO)

from asn1crypto import core, tsp, cms, x509, util  # noqa: E402
from cryptography import x509 as cx  # noqa: E402
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa, padding  # noqa: E402

UTC = util.timezone.utc
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(("[PASS] " if cond else "[FAIL] ") + name + ((" -- " + detail) if detail else ""))
    if not cond:
        raise AssertionError(name + " " + detail)


def opt(obj, name):
    """Return a field value, or None for an absent optional (asn1crypto VOID)."""
    v = obj[name]
    return None if isinstance(v, core.Void) else v


# ---------------------------------------------------------------------------
# Crypto helpers
# ---------------------------------------------------------------------------
def h(alg, data):
    return hashlib.new(alg, data).digest()


def sort_concat_hash(alg, parts):
    """RFC 4998 combine: binary ascending sort of equal-length hash values,
    concatenate, hash with H."""
    ordered = sorted(parts)
    return h(alg, b"".join(ordered))


def gen_tsa(name_cn):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime(2023, 1, 1, tzinfo=datetime.timezone.utc)
    name = cx.Name([
        cx.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        cx.NameAttribute(NameOID.ORGANIZATION_NAME, "Analysis Demo LTA"),
        cx.NameAttribute(NameOID.COMMON_NAME, name_cn),
    ])
    cert = (cx.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(cx.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365 * 20))
            .add_extension(cx.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.DER)


def algid(alg):
    return {"algorithm": alg}


SIG_HASH = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha512": hashes.SHA512}
SIG_ALG_NAME = {"sha1": "sha1_rsa", "sha256": "sha256_rsa", "sha512": "sha512_rsa"}


def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def set_wrap(contents):
    """Re-wrap the contents of a CMSAttributes SET as a DER SET TLV."""
    return b"\x31" + der_len(len(contents)) + contents


def make_timestamp_token(tsa_key, tsa_cert_der, imprint_alg, imprint, when, serial,
                         sign_alg="sha256", include_cert=True):
    """Build a real RFC 3161 TimeStampToken (CMS ContentInfo signedData over
    TSTInfo) with a genuine RSA signature."""
    when_ac = when.astimezone(UTC) if when.tzinfo else when.replace(tzinfo=UTC)
    tst = tsp.TSTInfo({
        "version": "v1",
        "policy": "1.3.6.1.4.1.99999.785.1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algid(imprint_alg),
            "hashed_message": imprint,
        }),
        "serial_number": serial,
        "gen_time": when_ac,
    })
    tst_der = tst.dump()

    md_alg = sign_alg
    message_digest = h(md_alg, tst_der)

    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type",
                          "values": [cms.ContentType("tst_info")]}),
        cms.CMSAttribute({"type": "message_digest",
                          "values": [core.OctetString(message_digest)]}),
        cms.CMSAttribute({"type": "signing_time",
                          "values": [core.GeneralizedTime(when_ac)]}),
    ])
    attrs_set_der = signed_attrs.dump()  # standalone SetOf -> SET tag (signed input)
    signature = tsa_key.sign(attrs_set_der, padding.PKCS1v15(), SIG_HASH[sign_alg]())

    cert_ac = x509.Certificate.load(tsa_cert_der)
    sid = cms.SignerIdentifier({
        "issuer_and_serial_number": cms.IssuerAndSerialNumber({
            "issuer": cert_ac["tbs_certificate"]["subject"],
            "serial_number": cert_ac["tbs_certificate"]["serial_number"],
        })
    })
    si = cms.SignerInfo({
        "version": "v1",
        "sid": sid,
        "digest_algorithm": algid(md_alg),
        "signed_attrs": signed_attrs,
        "signature_algorithm": cms.SignedDigestAlgorithm({"algorithm": SIG_ALG_NAME[sign_alg]}),
        "signature": core.OctetString(signature),
    })
    sd_kwargs = {
        "version": "v3",
        "digest_algorithms": cms.DigestAlgorithms([algid(md_alg)]),
        "encap_content_info": cms.EncapsulatedContentInfo({
            "content_type": "tst_info",
            "content": tst,
        }),
        "signer_infos": cms.SignerInfos([si]),
    }
    if include_cert:
        sd_kwargs["certificates"] = cms.CertificateSet([cert_ac])
    sd = cms.SignedData(sd_kwargs)
    token = cms.ContentInfo({"content_type": "signed_data", "content": sd})
    return token, tst_der


def verify_token_signature(token_der, tsa_pubkey, expected_imprint_alg, expected_imprint,
                           label="token"):
    """Parse a token from DER and fully check TSTInfo imprint + CMS signature."""
    tok = cms.ContentInfo.load(token_der)
    sd = tok["content"]
    si = sd["signer_infos"][0]
    eci = sd["encap_content_info"]
    # Raw eContent OCTET STRING value bytes (the bytes the CMS messageDigest
    # attribute covers). The OID pair pre-parses content to TSTInfo, so use
    # the octet accessor rather than .native (which would yield the dict).
    econtent = eci["content"].__bytes__()
    tst_info = eci["content"].parsed

    imp_alg = tst_info["message_imprint"]["hash_algorithm"]["algorithm"].native
    imp = tst_info["message_imprint"]["hashed_message"].native
    check(label + ": imprint algorithm", imp_alg == expected_imprint_alg,
          "%s vs %s" % (imp_alg, expected_imprint_alg))
    check(label + ": imprint value", imp == expected_imprint)

    # messageDigest signed attribute covers the eContent OCTET STRING bytes
    digest_alg = si["digest_algorithm"]["algorithm"].native
    md_attr = None
    for a in si["signed_attrs"]:
        if a["type"].native == "message_digest":
            md_attr = a["values"][0].native
    check(label + ": messageDigest attr", md_attr == h(digest_alg, econtent))

    # signature over signedAttrs re-wrapped as SET
    attrs = si["signed_attrs"]
    signed_input = set_wrap(attrs.contents)
    sig_alg = si["signature_algorithm"]["algorithm"].native
    hash_name = sig_alg.split("_")[0]  # sha256_rsa -> sha256
    try:
        tsa_pubkey.verify(si["signature"].native, signed_input,
                          padding.PKCS1v15(), SIG_HASH[hash_name]())
        sig_ok = True
    except Exception as e:
        sig_ok = False
        print("   signature verify error:", e)
    check(label + ": RSA signature over signedAttrs", sig_ok, sig_alg)

    gen_time = tst_info["gen_time"].native
    return tok, tst_info, gen_time


# ---------------------------------------------------------------------------
# Merkle tree (balanced binary instantiation of RFC 4998 section 4.2)
# ---------------------------------------------------------------------------
def build_tree(alg, leaves):
    levels = [list(leaves)]
    cur = list(leaves)
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(sort_concat_hash(alg, [cur[i], cur[i + 1]]))
            else:
                nxt.append(cur[i])
        levels.append(nxt)
        cur = nxt
    return cur[0], levels


def reduced_path_phts(levels, idx):
    """Per-level PartialHashtree lists along one object's path (RFC 4998
    Fig.2/3). The first list is the full leaf-level sibling group (including
    the target leaf); each later list contains only the *siblings* of the
    parent node that the verifier computes from the previous list (the
    father nodes themselves are never stored)."""
    phts = []
    path_idx = idx
    for lvl in range(len(levels) - 1):
        nodes = levels[lvl]
        start = path_idx - (path_idx % 2)
        group = list(enumerate(nodes[start:start + 2], start=start))
        if lvl == 0:
            phts.append(sorted(n for _, n in group))
        else:
            phts.append(sorted(n for j, n in group if j != path_idx))
        path_idx = start // 2
    return phts


def fold_reduced(alg, phts):
    """RFC 4998 4.3 step 3 fold: hash the sorted first list to get the first
    parent; then fold each computed node together with the next level's
    sibling list until the root is reached."""
    node = sort_concat_hash(alg, phts[0])
    for pht in phts[1:]:
        node = sort_concat_hash(alg, [node] + list(pht))
    return node


# ---------------------------------------------------------------------------
# Canonical RFC 4998 mirror grammar (this snapshot's tsp.EvidenceRecord is
# flat; the wire-correct two-level grammar is mirrored here)
# ---------------------------------------------------------------------------
class CanonicalChain(core.SequenceOf):
    _child_spec = tsp.ArchiveTimeStamp


class CanonicalATSS(core.SequenceOf):
    _child_spec = CanonicalChain


class CanonicalEvidenceRecord(core.Sequence):
    _fields = [
        ("version", tsp.Version),
        ("digest_algorithms", tsp.DigestAlgorithms),
        ("crypto_infos", x509.Attributes, {"implicit": 0, "optional": True}),
        ("encryption_info", tsp.EncryptionInfo, {"implicit": 1, "optional": True}),
        ("archive_time_stamp_sequence", CanonicalATSS),
    ]


def ats_with_tree(alg, phts, token):
    kw = {"time_stamp": token}
    if alg is not None:
        kw["digest_algorithm"] = algid(alg)
    if phts is not None:
        kw["reduced_hashtree"] = phts
    return tsp.ArchiveTimeStamp(kw)


# ---------------------------------------------------------------------------
# 1. The original archive data group (fidelity anchor)
# ---------------------------------------------------------------------------
artifact = b"ORIGINAL-ARCHIVE-ARTIFACT-v1\x00\x01\x02\x03-pdf-bytes"
doc_sig = b"detached-signature-over-artifact-RSA-2048"
manifest = b'{"archive":"demo","files":["orig.bin","orig.sig","manifest.json"]}'
metadata = b"metadata: classification=internal; retention=30y"
data_objects = [artifact, doc_sig, manifest, metadata]
OBJ_IDX = 0  # prove the original artifact (first leaf)

print("### Archive data group: %d objects, artifact %d bytes"
      % (len(data_objects), len(artifact)))

# ---------------------------------------------------------------------------
# 2. TSA-A and chain 0: initial SHA-1 hash tree + SHA-1 timestamp renewal
# ---------------------------------------------------------------------------
tsaA_key, tsaA_cert = gen_tsa("Demo TSA-A (legacy SHA-1 era)")
tsaA_pub = tsaA_key.public_key()

H0 = "sha1"
leaves0 = [h(H0, d) for d in data_objects]
root0, levels0 = build_tree(H0, leaves0)
phts0 = reduced_path_phts(levels0, OBJ_IDX)
check("chain0 tree root recomputes from reduced path", fold_reduced(H0, phts0) == root0)

t0_when = datetime.datetime(2024, 1, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)
T0, t0_econtent = make_timestamp_token(
    tsaA_key, tsaA_cert, H0, root0, t0_when, serial=1001, sign_alg="sha1")
T0_der = T0.dump()
check("T0 DER stable length", len(T0_der) == len(cms.ContentInfo.load(T0_der).dump()))

ats0 = ats_with_tree(None, phts0, T0)  # digestAlgorithm absent -> use TSTInfo alg (sha1)

# Timestamp renewal: new token imprints the DER of the previous TimeStampToken
link1 = h(H0, T0_der)
t1_when = datetime.datetime(2024, 7, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)
T1, _ = make_timestamp_token(
    tsaA_key, tsaA_cert, H0, link1, t1_when, serial=1002, sign_alg="sha256")
T1_der = T1.dump()
ats1 = ats_with_tree(None, None, T1)  # plain covering timestamp, no hashtree

chain0 = CanonicalChain([ats0, ats1])
chain0_der = chain0.dump()
print("chain0 DER bytes:", len(chain0_der), "| T0 link digest:", link1.hex()[:16], "...")

# ---------------------------------------------------------------------------
# 3. Hash-tree renewal to SHA-256: new chain binds data + old chain bytes
# ---------------------------------------------------------------------------
H1 = "sha256"
leaves1_data = [h(H1, d) for d in data_objects]
ha = h(H1, chain0_der)  # RFC 5.2 step 3: hash of DER of all prior chains
leaves1_renewed = [sort_concat_hash(H1, [ld, ha]) for ld in leaves1_data]
root1, levels1 = build_tree(H1, leaves1_renewed)
phts1 = reduced_path_phts(levels1, OBJ_IDX)
check("chain1 tree root recomputes from reduced path", fold_reduced(H1, phts1) == root1)
check("chain1 first pht carries renewed leaf h'_0",
      leaves1_renewed[OBJ_IDX] in sorted(phts1[0]))

t2_when = datetime.datetime(2025, 2, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)
T2, _ = make_timestamp_token(
    tsaA_key, tsaA_cert, H1, root1, t2_when, serial=1003, sign_alg="sha256")
T2_der = T2.dump()
ats2 = ats_with_tree(H1, phts1, T2)  # explicit digestAlgorithm = tree alg

chain1 = CanonicalChain([ats2])
ers = CanonicalEvidenceRecord({
    "version": "v1",
    "digest_algorithms": tsp.DigestAlgorithms([algid("sha1"), algid("sha256")]),
    "archive_time_stamp_sequence": CanonicalATSS([chain0, chain1]),
})
ers_der = ers.dump()
with open("/srv/fb2/mei8085/0785-asn1crypto-12-bf5fadcf/.analysis/demo-ers.der", "wb") as f:
    f.write(ers_der)
print("canonical ERS DER bytes:", len(ers_der))

# ---------------------------------------------------------------------------
# 4. Independent evidence chain B: second TSA, SHA-512, same artifact group
# ---------------------------------------------------------------------------
tsaB_key, tsaB_cert = gen_tsa("Demo TSA-B (independent LTA)")
tsaB_pub = tsaB_key.public_key()
HB = "sha512"
leavesB = [h(HB, d) for d in data_objects]
rootB, levelsB = build_tree(HB, leavesB)
phtsB = reduced_path_phts(levelsB, OBJ_IDX)
TB_when = datetime.datetime(2025, 3, 1, 9, 0, 0, tzinfo=datetime.timezone.utc)
TB, _ = make_timestamp_token(
    tsaB_key, tsaB_cert, HB, rootB, TB_when, serial=2001, sign_alg="sha512")
atsB = ats_with_tree(HB, phtsB, TB)
chainB = CanonicalChain([atsB])
ersB = CanonicalEvidenceRecord({
    "version": "v1",
    "digest_algorithms": tsp.DigestAlgorithms([algid(HB)]),
    "archive_time_stamp_sequence": CanonicalATSS([chainB]),
})
ersB_der = ersB.dump()
with open("/srv/fb2/mei8085/0785-asn1crypto-12-bf5fadcf/.analysis/demo-ers-b.der", "wb") as f:
    f.write(ersB_der)
print("independent ERS-B DER bytes:", len(ersB_der))

# ---------------------------------------------------------------------------
# 5. CMS signed archive + RFC3161 signature-time-stamp attribute (narrow
#    coverage: only SignerInfo.signature, NOT the artifact)
# ---------------------------------------------------------------------------
author_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
author_cert = (cx.CertificateBuilder()
               .subject_name(cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, "Archive Author")]))
               .issuer_name(cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, "Archive Author")]))
               .public_key(author_key.public_key())
               .serial_number(cx.random_serial_number())
               .not_valid_before(datetime.datetime(2023, 1, 1, tzinfo=datetime.timezone.utc))
               .not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc))
               .sign(author_key, hashes.SHA256()))
author_cert_der = author_cert.public_bytes(serialization.Encoding.DER)

art_digest = h("sha256", artifact)
author_attrs = cms.CMSAttributes([
    cms.CMSAttribute({"type": "content_type", "values": [cms.ContentType("data")]}),
    cms.CMSAttribute({"type": "message_digest", "values": [core.OctetString(art_digest)]}),
    cms.CMSAttribute({"type": "signing_time",
                      "values": [core.GeneralizedTime(datetime.datetime(
                          2024, 1, 10, tzinfo=datetime.timezone.utc))]}),
])
author_attrs_der = author_attrs.dump()
author_sig = author_key.sign(author_attrs_der, padding.PKCS1v15(), hashes.SHA256())
author_cert_ac = x509.Certificate.load(author_cert_der)
author_si = cms.SignerInfo({
    "version": "v1",
    "sid": cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber({
        "issuer": author_cert_ac["tbs_certificate"]["subject"],
        "serial_number": author_cert_ac["tbs_certificate"]["serial_number"]})}),
    "digest_algorithm": algid("sha256"),
    "signed_attrs": author_attrs,
    "signature_algorithm": cms.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}),
    "signature": core.OctetString(author_sig),
})
# A fresh 2025 timestamp token over the SIGNATURE bytes only (RFC 3161 App. A)
sig_only_digest = h("sha256", author_sig)
T3_when = datetime.datetime(2025, 6, 1, 10, 0, 0, tzinfo=datetime.timezone.utc)
T3, _ = make_timestamp_token(
    tsaA_key, tsaA_cert, "sha256", sig_only_digest, T3_when, serial=1004,
    sign_alg="sha256")
stamp_attr = cms.CMSAttribute({
    "type": "signature_time_stamp_token",
    "values": [T3],
})
author_si["unsigned_attrs"] = cms.CMSAttributes([stamp_attr])
author_sd = cms.SignedData({
    "version": "v3",
    "digest_algorithms": cms.DigestAlgorithms([algid("sha256")]),
    "encap_content_info": cms.EncapsulatedContentInfo({
        "content_type": "data", "content": artifact}),
    "certificates": cms.CertificateSet([author_cert_ac]),
    "signer_infos": cms.SignerInfos([author_si]),
})
cms_blob = cms.ContentInfo({"content_type": "signed_data", "content": author_sd}).dump()
with open("/srv/fb2/mei8085/0785-asn1crypto-12-bf5fadcf/.analysis/demo-cms-stamped.der", "wb") as f:
    f.write(cms_blob)
print("CMS stamped archive DER bytes:", len(cms_blob))

# ---------------------------------------------------------------------------
# 6. Verifier: walk the canonical ERS exactly per RFC 4998 sections 4.3/5.3
# ---------------------------------------------------------------------------
print("\n--- Verifying canonical ERS (demo-ers.der) ---")
rec = CanonicalEvidenceRecord.load(ers_der)
chains = rec["archive_time_stamp_sequence"]
check("ERS has 2 chains (renewal boundary preserved)", len(chains) == 2)

# Chain 0 verification
c0 = chains[0]
ats0p, ats1p = c0[0], c0[1]
_da0 = opt(ats0p, "digest_algorithm")
alg0 = _da0["algorithm"].native if _da0 is not None else None
tok0_der = ats0p["time_stamp"].dump()
tok0, tst0, t0_time = verify_token_signature(
    tok0_der, tsaA_pub, "sha1", root0, "chain0/ATS0 T0")
check("chain0 ATS0 uses chain alg sha1 (absent digestAlgorithm => imprint)",
      tst0["message_imprint"]["hash_algorithm"]["algorithm"].native == "sha1")
# reduced tree fold for the artifact
rht0 = opt(ats0p, "reduced_hashtree")
phts0_re = [[o.native for o in pht] for pht in rht0]
root0_re = fold_reduced("sha1", phts0_re)
check("chain0 ATS0 reduced hashtree folds to T0 imprint", root0_re == root0)
check("chain0 first PartialHashtree contains recomputed artifact leaf H0(d0)",
      leaves0[OBJ_IDX] in sorted(phts0_re[0]))

# ATS1 timestamp-renewal link over previous token DER
tok1_der = ats1p["time_stamp"].dump()
expected_link1 = h("sha1", tok0_der)
_tok1, tst1, t1_time = verify_token_signature(
    tok1_der, tsaA_pub, "sha1", expected_link1, "chain0/ATS1 T1")
# recompute the link purely from the parsed record (verifier-side perspective)
link1_re = h("sha1", ats0p["time_stamp"].dump())
check("ATS1 imprint reproduces link from parsed previous token",
      tst1["message_imprint"]["hashed_message"].native == link1_re == expected_link1)
check("chain0 time ordering T0 <= T1", t0_time <= t1_time,
      "%s <= %s" % (t0_time.isoformat(), t1_time.isoformat()))
# byte-stability: re-dumped parsed previous token equals the bytes the link used
check("parsed T0 re-dump is byte-stable (link span reproducible)", tok0_der == T0_der)

# Chain 1 hash-tree renewal verification
c1 = chains[1]
ats2p = c1[0]
_da2 = opt(ats2p, "digest_algorithm")
alg2 = _da2["algorithm"].native if _da2 is not None else None
check("chain1 declares migrated alg sha256", alg2 == "sha256")
tok2_der = ats2p["time_stamp"].dump()
_tok2, tst2, t2_time = verify_token_signature(tok2_der, tsaA_pub, "sha256", root1,
                                               "chain1/ATS2 T2")
rht2 = opt(ats2p, "reduced_hashtree")
phts1_re = [[o.native for o in pht] for pht in rht2]
root1_re = fold_reduced("sha256", phts1_re)
check("chain1 reduced hashtree folds to T2 imprint", root1_re == root1)
# cross-chain binding recomputed from the PARSED record's chain DERs
prior_chain_der = b"".join(ch.dump() for ch in chains[:1])
ha_re = h("sha256", prior_chain_der)
check("cross-chain binding ha = SHA256(DER(prior chain))", ha_re == ha)
# and the renewed leaf for the artifact reconstructs
l0_re = sort_concat_hash("sha256", [h("sha256", artifact), ha_re])
check("artifact renewed leaf h'_0 reconstructs", l0_re == leaves1_renewed[OBJ_IDX])
check("cross-chain time ordering T1(last chain0) <= T2(first chain1)",
      t1_time <= t2_time, "%s <= %s" % (t1_time.isoformat(), t2_time.isoformat()))

# digestAlgorithms union
union = [a["algorithm"].native for a in rec["digest_algorithms"]]
check("EvidenceRecord.digestAlgorithms is union {sha1, sha256}",
      set(union) == {"sha1", "sha256"}, str(union))

# ---------------------------------------------------------------------------
# 7. Independent ERS-B verification
# ---------------------------------------------------------------------------
print("\n--- Verifying independent ERS-B (second TSA) ---")
recB = CanonicalEvidenceRecord.load(ersB_der)
atsBp = recB["archive_time_stamp_sequence"][0][0]
tokB_der = atsBp["time_stamp"].dump()
verify_token_signature(tokB_der, tsaB_pub, "sha512", rootB, "ERS-B TB")
phtsB_re = [[o.native for o in pht] for pht in atsBp["reduced_hashtree"]]
check("ERS-B reduced hashtree folds to its SHA-512 root",
      fold_reduced("sha512", phtsB_re) == rootB)
check("ERS-B is an independent chain (different TSA key)",
      tsaA_pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo) !=
      tsaB_pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo))

# ---------------------------------------------------------------------------
# 8. CMS signature-time-stamp attribute coverage check
# ---------------------------------------------------------------------------
print("\n--- Verifying CMS signature + attached RFC3161 attribute ---")
outer = cms.ContentInfo.load(cms_blob)
sdp = outer["content"]
sip = sdp["signer_infos"][0]
# author signature over signedAttrs SET re-wrap
author_sig_ok = False
try:
    author_key.public_key().verify(
        sip["signature"].native, set_wrap(sip["signed_attrs"].contents),
        padding.PKCS1v15(), hashes.SHA256())
    author_sig_ok = True
except Exception as e:
    print("author sig verify error:", e)
check("CMS author signature valid over signedAttrs", author_sig_ok)
# content digest attr covers artifact octets
cd = [a for a in sip["signed_attrs"] if a["type"].native == "message_digest"][0]
check("CMS messageDigest equals SHA256(artifact)",
      cd["values"][0].native == h("sha256", artifact))
# extract the signature time-stamp token from unsigned attrs
st = [a for a in sip["unsigned_attrs"]
      if a["type"].native == "signature_time_stamp_token"][0]
st_tok = st["values"][0]
st_tok_der = st_tok.dump()
tst3 = st_tok["content"]["encap_content_info"]["content"].parsed
st_imp = tst3["message_imprint"]["hashed_message"].native
check("signature-time-stamp imprint = SHA256(SignerInfo.signature)",
      st_imp == h("sha256", sip["signature"].native))
check("signature-time-stamp imprint is NOT SHA256(artifact)",
      st_imp != h("sha256", artifact))
verify_token_signature(st_tok_der, tsaA_pub, "sha256",
                       h("sha256", sip["signature"].native), "CMS attr T3")

# ---------------------------------------------------------------------------
# 9. Negative controls
# ---------------------------------------------------------------------------
print("\n--- Negative controls ---")
# tamper the artifact byte that the first leaf binds
tampered_data = [b"X" + artifact[1:]] + data_objects[1:]
bad_leaves = [h("sha1", d) for d in tampered_data]
bad_root, bad_levels = build_tree("sha1", bad_leaves)
bad_phts = reduced_path_phts(bad_levels, OBJ_IDX)
check("tampered artifact breaks chain0 leaf/root binding",
      fold_reduced("sha1", bad_phts) != root0)

# a rogue 'fresh' token with an unrelated imprint cannot be appended as a link
rogue_imp = h("sha256", b"totally-unrelated-fresh-evidence")
check("unrelated fresh token does not satisfy renewal link",
      rogue_imp != expected_link1)

# this snapshot's own flat ERS parser cannot navigate the canonical record;
# this is an observed codec limitation, reported (not a demo check to enforce)
print("\n--- Codec limitation observation with shipped tsp.EvidenceRecord ---")
try:
    flat_view = tsp.EvidenceRecord.load(ers_der)
    seq = flat_view["archive_time_stamp_sequence"]
    _ = seq[0]["time_stamp"]["content_type"].native
    print("OBSERVATION: shipped parser navigates canonical two-level ERS OK")
except Exception as e:
    print("OBSERVED LIMITATION: tsp.EvidenceRecord cannot navigate canonical "
          "two-level ERS -> %s: %s" % (type(e).__name__, str(e)[:160]))

print("\n" + "=" * 70)
passed = sum(1 for _, ok, _ in RESULTS if ok)
print("CHECKS: %d/%d passed" % (passed, len(RESULTS)))
if passed != len(RESULTS):
    sys.exit(1)
print("ALL DEMONSTRATION CHECKS PASSED")
