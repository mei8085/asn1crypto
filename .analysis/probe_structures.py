# coding: utf-8
"""
Probe: how does this asn1crypto snapshot model/parse the archive-evidence
structures defined by RFC 4998 (ERS) and RFC 5544 (TimeStampedData)?

All experiments are read-only with respect to the repo; outputs are printed.
Run: python3 .analysis/probe_structures.py  (from repo root or anywhere)
"""
from __future__ import print_function
import os
import sys
import traceback

REPO = "/srv/fb2/mei8085/0785-asn1crypto-12-bf5fadcf"
sys.path.insert(0, REPO)

from asn1crypto import core, tsp, cms, x509  # noqa: E402

FIX = os.path.join(REPO, "tests", "fixtures")

def hr(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)

def der_walk(data, indent=0, maxdepth=6):
    """Minimal DER TLV walker for visual nesting inspection."""
    out = []
    def walk(buf, depth):
        off = 0
        while off < len(buf) and depth <= maxdepth:
            tag = buf[off]
            off += 1
            if tag & 0x1F == 0x1F:
                while buf[off] & 0x80:
                    off += 1
                off += 1
            length = buf[off]
            off += 1
            if length & 0x80:
                n = length & 0x7F
                length = int.from_bytes(buf[off:off + n], "big")
                off += n
            val = buf[off:off + length]
            cls = ["universal", "application", "context", "private"][tag >> 6]
            constructed = bool(tag & 0x20)
            tagnum = tag & 0x1F
            names = {16: "SEQUENCE", 17: "SET", 4: "OCTET STRING", 6: "OID",
                     2: "INTEGER", 12: "UTF8String", 22: "IA5String",
                     24: "GeneralizedTime", 23: "UTCTime"}
            tname = names.get(tagnum, "tag%d" % tagnum)
            extra = ""
            if not constructed and tagnum == 6 and val:
                # crude OID decode
                try:
                    first = val[0]
                    arcs = [first // 40, first % 40]
                    v = 0
                    for b in val[1:]:
                        v = (v << 7) | (b & 0x7F)
                        if not b & 0x80:
                            arcs.append(v); v = 0
                    extra = " OID=" + ".".join(str(a) for a in arcs)
                except Exception:
                    pass
            out.append("  " * depth + "tag=0x%02X %s/%s len=%d%s" % (
                tag, cls, tname, length, extra))
            if constructed and depth < maxdepth:
                walk(val, depth + 1)
            off += length
    walk(data, indent)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Load the real RFC 3161 TimeStampToken from the shipped fixture
# ---------------------------------------------------------------------------
hr("0. Load real fixture tsp_response -> TimeStampToken (cms.ContentInfo)")
with open(os.path.join(FIX, "tsp_response"), "rb") as f:
    resp = tsp.TimeStampResp.load(f.read())
tok = resp["time_stamp_token"]
tok_der = tok.dump()
print("token content_type native:", tok["content_type"].native)
print("token DER length:", len(tok_der))
print("token head bytes:", tok_der[:16].hex())
signed = tok["content"]
print("token['content'] class:", type(signed).__name__,
      "| encap type:", signed["encap_content_info"]["content_type"].native)
tst = signed["encap_content_info"]["content"].parsed
print("TSTInfo gen_time:", tst["gen_time"].native,
      "| imprint alg:", tst["message_imprint"]["hash_algorithm"]["algorithm"].native,
      "| imprint len:", len(tst["message_imprint"]["hashed_message"].native))


# ---------------------------------------------------------------------------
# Probe 1: RFC 5544 TimeStampAndCRL formally carries TimeStampToken=ContentInfo
# Build a WIRE-CORRECT TimeStampAndCRL with a canonical mirror spec that uses
# cms.ContentInfo for the timeStamp field, then parse those exact bytes with
# asn1crypto's declared tsp.TimeStampAndCRL (field typed EncapsulatedContentInfo)
# ---------------------------------------------------------------------------
hr("1. RFC5544 TimeStampAndCRL: canonical wire (timeStamp=ContentInfo) "
   "parsed by asn1crypto's tsp.TimeStampAndCRL (time_stamp=EncapsulatedContentInfo)")

class CanonicalTSACRL(core.Sequence):
    _fields = [
        ("time_stamp", cms.ContentInfo),
        ("crl", crl_mod.CertificateList if False else core.Any, {"optional": True}),
    ]

# avoid import cycle weirdness: import CertificateList directly
from asn1crypto.crl import CertificateList  # noqa: E402
CanonicalTSACRL._fields[1] = ("crl", CertificateList, {"optional": True})

canon_tsacrl = CanonicalTSACRL({"time_stamp": tok})
canon_tsacrl_der = canon_tsacrl.dump()
print("canonical TimeStampAndCRL DER len:", len(canon_tsacrl_der))
print(der_walk(canon_tsacrl_der, maxdepth=3)[:1600])

print("\n-- parse canonical bytes with tsp.TimeStampAndCRL --")
try:
    parsed_tsacrl = tsp.TimeStampAndCRL.load(canon_tsacrl_der)
    ts_field = parsed_tsacrl["time_stamp"]
    print("PARSE OK; time_stamp runtime class:", type(ts_field).__name__)
    print("time_stamp content_type native:", ts_field["content_type"].native)
    try:
        cval = ts_field["content"]
        print("content field runtime class:", type(cval).__name__)
        try:
            p = cval.parsed
            print("content.parsed class:", type(p).__name__)
        except Exception as e:
            print("content.parsed RAISED:", type(e).__name__, str(e)[:300])
    except Exception as e:
        print("access time_stamp['content'] RAISED:", type(e).__name__, str(e)[:300])
except Exception as e:
    print("tsp.TimeStampAndCRL.load RAISED:", type(e).__name__, str(e)[:500])
    traceback.print_exc(limit=3)

print("\n-- canonical mirror re-parse (sanity: wire is self-consistent) --")
try:
    back = CanonicalTSACRL.load(canon_tsacrl_der)
    print("canonical reparse OK; token content class:",
          type(back["time_stamp"]["content"]).__name__)
except Exception as e:
    print("canonical reparse RAISED:", e)


# ---------------------------------------------------------------------------
# Probe 1b: construct through asn1crypto's own TimeStampedData API and inspect
# the produced wire + round trip
# ---------------------------------------------------------------------------
hr("1b. Build tsp.TimeStampedData via asn1crypto API (tst_evidence, 2 elems)")
try:
    ts0 = tsp.TimeStampAndCRL({"time_stamp": tok})
    ts1 = tsp.TimeStampAndCRL({"time_stamp": tok})
    tsd = tsp.TimeStampedData({
        "version": "v1",
        "content": b"ORIGINAL-ARCHIVE-ARTIFACT-BYTES",
        "temporal_evidence": tsp.Evidence({"tst_evidence": tsp.TimeStampTokenEvidence([ts0, ts1])}),
    })
    tsd_der = tsd.dump()
    print("TimeStampedData DER len:", len(tsd_der))
    outer = cms.ContentInfo({"content_type": "timestamped_data", "content": tsd})
    outer_der = outer.dump()
    print("outer ContentInfo DER len:", len(outer_der))
    print(der_walk(outer_der, maxdepth=4)[:2200])

    print("\n-- reload outer ContentInfo --")
    outer2 = cms.ContentInfo.load(outer_der)
    print("outer content_type:", outer2["content_type"].native)
    inner = outer2["content"]
    print("outer['content'] class:", type(inner).__name__)
    if isinstance(inner, tsp.TimeStampedData):
        ev = inner["temporal_evidence"]
        print("evidence choice:", ev.chosen if hasattr(ev, "chosen") else "?")
        tee = ev["tst_evidence"] if "tst_evidence" in ev else ev.chosen
        print("TimeStampTokenEvidence len:", len(tee))
        for i, el in enumerate(tee):
            t = el["time_stamp"]
            print(" elem", i, "time_stamp class:", type(t).__name__,
                  "| ct:", t["content_type"].native if hasattr(t, "content_type") else "?")
            try:
                _ = t["content"].parsed
                print("   content.parsed OK:", type(_).__name__)
            except Exception as e:
                print("   content.parsed RAISED:", type(e).__name__, str(e)[:200])
except Exception as e:
    print("BUILD/ROUNDTRIP RAISED:", type(e).__name__, str(e)[:600])
    traceback.print_exc(limit=4)


# ---------------------------------------------------------------------------
# Probe 2: RFC 4998 canonical two-level ArchiveTimeStampSequence
#   ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain
#   ArchiveTimeStampChain    ::= SEQUENCE OF ArchiveTimeStamp
# Chain A (timestamp renewal, same alg): atsA0 (root over data), atsA1 (covers old token)
# Chain B (hash-tree renewal, new alg): atsB0 (covers data + old chain bytes)
# ---------------------------------------------------------------------------
hr("2. RFC4998 canonical TWO-LEVEL EvidenceRecord vs tsp.EvidenceRecord (flat)")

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

ats_a0 = tsp.ArchiveTimeStamp({"time_stamp": tok})
ats_a1 = tsp.ArchiveTimeStamp({"time_stamp": tok})
ats_b0 = tsp.ArchiveTimeStamp({"digest_algorithm": {"algorithm": "sha512"},
                               "time_stamp": tok})
canon_ers = CanonicalEvidenceRecord({
    "version": "v1",
    "digest_algorithms": [{"algorithm": "sha1"}, {"algorithm": "sha256"},
                         {"algorithm": "sha512"}],
    "archive_time_stamp_sequence": [[ats_a0, ats_a1], [ats_b0]],
})
canon_ers_der = canon_ers.dump()
print("canonical two-level ERS DER len:", len(canon_ers_der))
print(der_walk(canon_ers_der, maxdepth=2)[:1200])

print("\n-- parse canonical two-level blob with tsp.EvidenceRecord.load --")
try:
    ers = tsp.EvidenceRecord.load(canon_ers_der)
    seq = ers["archive_time_stamp_sequence"]
    print("PARSE OK; sequence class:", type(seq).__name__, "len:", len(seq))
    for i, ats in enumerate(seq):
        print("  seq[%d] class %s" % (i, type(ats).__name__))
        try:
            print("    time_stamp ct:", ats["time_stamp"]["content_type"].native)
        except Exception as e:
            print("    access RAISED:", type(e).__name__, str(e)[:200])
except Exception as e:
    print("tsp.EvidenceRecord.load RAISED:", type(e).__name__, str(e)[:600])
    traceback.print_exc(limit=4)

print("\n-- canonical mirror reload sanity --")
try:
    c2 = CanonicalEvidenceRecord.load(canon_ers_der)
    print("canonical reload OK; chains:",
          [len(c) for c in c2["archive_time_stamp_sequence"]])
except Exception as e:
    print("canonical reload RAISED:", e)


# ---------------------------------------------------------------------------
# Probe 2b: asn1crypto-native FLAT record round trip, then parse with the
# canonical two-level mirror (what a strict RFC4998 verifier would do)
# ---------------------------------------------------------------------------
hr("2b. asn1crypto FLAT ArchiveTimeStampSequence round-trip + strict parse")
flat_ers = tsp.EvidenceRecord({
    "version": "v1",
    "digest_algorithms": [{"algorithm": "sha256"}],
    "archive_time_stamp_sequence": [ats_a0, ats_a1, ats_b0],
})
flat_der = flat_ers.dump()
print("flat ERS DER len:", len(flat_der))
print(der_walk(flat_der, maxdepth=2)[:1200])
try:
    fr = tsp.EvidenceRecord.load(flat_der)
    print("flat roundtrip OK; ATS count:", len(fr["archive_time_stamp_sequence"]))
except Exception as e:
    print("flat roundtrip RAISED:", e)

print("\n-- strict two-level parser on asn1crypto flat bytes --")
try:
    strict = CanonicalEvidenceRecord.load(flat_der)
    chains = strict["archive_time_stamp_sequence"]
    print("STRICT PARSE OK; chain count:", len(chains),
          "chain lengths:", [len(c) for c in chains])
except Exception as e:
    print("CanonicalEvidenceRecord.load(flat) RAISED:", type(e).__name__,
          str(e)[:500])
    traceback.print_exc(limit=3)

print("\nDONE")
