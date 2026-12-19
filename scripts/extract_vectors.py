#!/usr/bin/env python3
"""
Extract a small, curated, independent subset of NIST ACVP and C2SP Wycheproof
test vectors into simple key=value .vec files and write vectors/PROVENANCE.json.

Every extracted test case preserves its exact upstream repository, commit SHA,
file path, SHA-256 digest, test group ID (tgId / group index), and test case ID
(tcId).

Usage:
    python3 scripts/extract_vectors.py --upstream-dir /path/to/upstream_vectors
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ACVP_REPO = "https://github.com/usnistgov/ACVP-Server"
ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"

WYCH_REPO = "https://github.com/C2SP/wycheproof"
WYCH_COMMIT = "d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9"

PQCLEAN_REPO = "https://github.com/PQClean/PQClean"
PQCLEAN_COMMIT = "0586a824fc0d49df0b6b6e9179d8d15d06d0974f"

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = REPO_ROOT / "vectors"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_vec(path: Path, header_lines: list[str], records: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# {h}" for h in header_lines]
    lines.append("")
    for rec in records:
        for k, v in rec.items():
            lines.append(f"{k}={v}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def extract_fips202(up: Path, prov_entries: list[dict[str, object]]) -> None:
    # SHA3-256 & SHA3-512 (byte-aligned AFT cases: empty, short, medium, multi-block)
    for alg, rel, out_name in [
        ("SHA3-256", "acvp/SHA3-256-2.0/internalProjection.json", "sha3_256.vec"),
        ("SHA3-512", "acvp/SHA3-512-2.0/internalProjection.json", "sha3_512.vec"),
    ]:
        p = up / rel
        data = json.loads(p.read_text(encoding="utf-8"))
        aft = next(g for g in data["testGroups"] if g["testType"] == "AFT")
        byte_tests = [t for t in aft["tests"] if t["len"] % 8 == 0]
        # Pick 4 distinct lengths: 0 bits, 8-64 bits, 256-512 bits, >=1152 bits
        picks = []
        for pred in [
            lambda t: t["len"] == 0,
            lambda t: 8 <= t["len"] <= 64,
            lambda t: 256 <= t["len"] <= 512,
            lambda t: t["len"] >= 1152,
        ]:
            cand = next((t for t in byte_tests if pred(t) and t not in picks), None)
            if cand is not None:
                picks.append(cand)
        assert len(picks) == 4, f"{alg}: expected 4 picks, got {len(picks)}"
        recs = []
        for t in picks:
            msg_hex = t["msg"] if t["len"] > 0 else ""
            recs.append({
                "alg": alg,
                "source": "NIST-ACVP",
                "tg_id": str(aft["tgId"]),
                "tc_id": str(t["tcId"]),
                "msg": msg_hex.lower(),
                "md": t["md"].lower(),
            })
        out_path = VECTORS_DIR / "fips202" / out_name
        write_vec(out_path, [f"{alg} Known Answer Tests (NIST ACVP)"], recs)
        prov_entries.append({
            "output": f"vectors/fips202/{out_name}",
            "upstream_repo": ACVP_REPO,
            "upstream_commit": ACVP_COMMIT,
            "upstream_path": f"gen-val/json-files/{rel.split('acvp/', 1)[1]}",
            "upstream_sha256": sha256_file(p),
            "selected": [{"tgId": aft["tgId"], "tcId": t["tcId"]} for t in picks],
        })

    # SHAKE128 & SHAKE256 (2 AFT + 2 VOT with distinct byte-aligned output lengths)
    for alg, rel, out_name in [
        ("SHAKE128", "acvp/SHAKE-128-1.0/internalProjection.json", "shake128.vec"),
        ("SHAKE256", "acvp/SHAKE-256-1.0/internalProjection.json", "shake256.vec"),
    ]:
        p = up / rel
        data = json.loads(p.read_text(encoding="utf-8"))
        aft = next(g for g in data["testGroups"] if g["testType"] == "AFT")
        vot = next(g for g in data["testGroups"] if g["testType"] == "VOT")

        aft_byte = [t for t in aft["tests"] if t["len"] % 8 == 0 and t["outLen"] % 8 == 0]
        vot_byte = [t for t in vot["tests"] if t["len"] % 8 == 0 and t["outLen"] % 8 == 0]

        picks_meta: list[tuple[int, dict[str, object]]] = []
        p0 = next(t for t in aft_byte if t["len"] == 0)
        p1 = next(t for t in aft_byte if t["len"] >= 256)
        picks_meta.append((aft["tgId"], p0))
        picks_meta.append((aft["tgId"], p1))

        # Pick 2 VOT cases with distinct outLen >= 256 and >= 1024 bits
        v0 = next(t for t in vot_byte if 256 <= t["outLen"] <= 512)
        v1 = next(t for t in vot_byte if t["outLen"] >= 1024 and t["outLen"] != v0["outLen"])
        picks_meta.append((vot["tgId"], v0))
        picks_meta.append((vot["tgId"], v1))

        recs = []
        for tg_id, t in picks_meta:
            msg_hex = str(t["msg"]) if int(t["len"]) > 0 else ""
            recs.append({
                "alg": alg,
                "source": "NIST-ACVP",
                "tg_id": str(tg_id),
                "tc_id": str(t["tcId"]),
                "out_bytes": str(int(t["outLen"]) // 8),
                "msg": msg_hex.lower(),
                "md": str(t["md"]).lower(),
            })
        out_path = VECTORS_DIR / "fips202" / out_name
        write_vec(out_path, [f"{alg} Known Answer Tests (NIST ACVP AFT + VOT)"], recs)
        prov_entries.append({
            "output": f"vectors/fips202/{out_name}",
            "upstream_repo": ACVP_REPO,
            "upstream_commit": ACVP_COMMIT,
            "upstream_path": f"gen-val/json-files/{rel.split('acvp/', 1)[1]}",
            "upstream_sha256": sha256_file(p),
            "selected": [{"tgId": tg_id, "tcId": t["tcId"]} for tg_id, t in picks_meta],
        })


def extract_fips203(up: Path, prov_entries: list[dict[str, object]]) -> None:
    # 1. ML-KEM KeyGen
    p_kg = up / "acvp/ML-KEM-keyGen-FIPS203/internalProjection.json"
    d_kg = json.loads(p_kg.read_text(encoding="utf-8"))
    kg_recs = []
    kg_sel = []
    for g in d_kg["testGroups"]:
        for t in g["tests"][:2]:
            kg_recs.append({
                "alg": g["parameterSet"],
                "source": "NIST-ACVP",
                "tg_id": str(g["tgId"]),
                "tc_id": str(t["tcId"]),
                "d": t["d"].lower(),
                "z": t["z"].lower(),
                "ek": t["ek"].lower(),
                "dk": t["dk"].lower(),
            })
            kg_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": g["parameterSet"]})
    write_vec(VECTORS_DIR / "fips203/mlkem_keygen.vec", ["ML-KEM KeyGen KATs (NIST ACVP FIPS 203)"], kg_recs)
    prov_entries.append({
        "output": "vectors/fips203/mlkem_keygen.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json",
        "upstream_sha256": sha256_file(p_kg),
        "selected": kg_sel,
    })

    # 2. ML-KEM Encaps, Decaps, KeyChecks from ACVP encapDecap
    p_ed = up / "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json"
    d_ed = json.loads(p_ed.read_text(encoding="utf-8"))

    enc_recs, enc_sel = [], []
    dec_recs, dec_sel = [], []
    chk_recs, chk_sel_acvp = [], []

    for g in d_ed["testGroups"]:
        fn = g["function"]
        pset = g["parameterSet"]
        if fn == "encapsulation":
            for t in g["tests"][:2]:
                enc_recs.append({
                    "alg": pset,
                    "source": "NIST-ACVP",
                    "tg_id": str(g["tgId"]),
                    "tc_id": str(t["tcId"]),
                    "ek": t["ek"].lower(),
                    "m": t["m"].lower(),
                    "c": t["c"].lower(),
                    "k": t["k"].lower(),
                })
                enc_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset})
        elif fn == "decapsulation":
            # Pick 1 valid and 1 implicit-rejection case (different reason)
            valid_tc = next((t for t in g["tests"] if "valid" in str(t.get("reason", "")).lower()), g["tests"][0])
            rej_tc = next((t for t in g["tests"] if t is not valid_tc and "valid" not in str(t.get("reason", "")).lower()), g["tests"][1])
            for kind_label, t in [("valid", valid_tc), ("implicit_reject", rej_tc)]:
                dec_recs.append({
                    "alg": pset,
                    "source": "NIST-ACVP",
                    "tg_id": str(g["tgId"]),
                    "tc_id": str(t["tcId"]),
                    "kind": kind_label,
                    "reason": str(t.get("reason", "")).replace("\n", " "),
                    "dk": t["dk"].lower(),
                    "c": t["c"].lower(),
                    "k": t["k"].lower(),
                })
                dec_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset, "kind": kind_label})
        elif fn in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
            t_pass = next(t for t in g["tests"] if t["testPassed"] is True)
            t_fail = next(t for t in g["tests"] if t["testPassed"] is False)
            for t in (t_pass, t_fail):
                key_field = "ek" if fn == "encapsulationKeyCheck" else "dk"
                chk_recs.append({
                    "alg": pset,
                    "source": "NIST-ACVP",
                    "check": fn,
                    "tg_id": str(g["tgId"]),
                    "tc_id": str(t["tcId"]),
                    "expected": "valid" if t["testPassed"] else "invalid",
                    "reason": str(t.get("reason", "")).replace("\n", " "),
                    "key": t[key_field].lower(),
                })
                chk_sel_acvp.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset, "function": fn, "testPassed": t["testPassed"]})

    write_vec(VECTORS_DIR / "fips203/mlkem_encaps.vec", ["ML-KEM Encaps KATs (NIST ACVP FIPS 203)"], enc_recs)
    write_vec(VECTORS_DIR / "fips203/mlkem_decaps.vec", ["ML-KEM Decaps & Implicit Rejection KATs (NIST ACVP FIPS 203)"], dec_recs)

    prov_entries.append({
        "output": "vectors/fips203/mlkem_encaps.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "upstream_sha256": sha256_file(p_ed),
        "selected": enc_sel,
    })
    prov_entries.append({
        "output": "vectors/fips203/mlkem_decaps.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "upstream_sha256": sha256_file(p_ed),
        "selected": dec_sel,
    })

    # 3. Append C2SP Wycheproof ModulusOverflow encaps negative cases to mlkem_keycheck.vec
    wych_prov_items = []
    for pset, fname in [
        ("ML-KEM-512", "mlkem_512_encaps_test.json"),
        ("ML-KEM-768", "mlkem_768_encaps_test.json"),
        ("ML-KEM-1024", "mlkem_1024_encaps_test.json"),
    ]:
        pw = up / "wycheproof" / fname
        dw = json.loads(pw.read_text(encoding="utf-8"))
        # Find first invalid ModulusOverflow test case
        found = None
        for gi, g in enumerate(dw["testGroups"]):
            for t in g["tests"]:
                if t["result"] == "invalid" and "ModulusOverflow" in t.get("flags", []):
                    found = (gi, t)
                    break
            if found:
                break
        assert found is not None, f"No ModulusOverflow case in {fname}"
        gi, t = found
        chk_recs.append({
            "alg": pset,
            "source": "C2SP-Wycheproof",
            "check": "encapsulationKeyCheck",
            "tg_id": str(gi),
            "tc_id": str(t["tcId"]),
            "expected": "invalid",
            "reason": "Wycheproof ModulusOverflow (non-canonical ek coefficient >= 3329)",
            "key": t["ek"].lower(),
        })
        wych_prov_items.append({
            "output": "vectors/fips203/mlkem_keycheck.vec",
            "upstream_repo": WYCH_REPO,
            "upstream_commit": WYCH_COMMIT,
            "upstream_path": f"testvectors_v1/{fname}",
            "upstream_sha256": sha256_file(pw),
            "selected": [{"groupIndex": gi, "tcId": t["tcId"], "flags": t.get("flags", [])}],
        })

    write_vec(
        VECTORS_DIR / "fips203/mlkem_keycheck.vec",
        ["ML-KEM FIPS 203 Section 7.2/7.3 Input Validation Vectors (NIST ACVP + C2SP Wycheproof)"],
        chk_recs,
    )
    prov_entries.append({
        "output": "vectors/fips203/mlkem_keycheck.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "upstream_sha256": sha256_file(p_ed),
        "selected": chk_sel_acvp,
    })
    prov_entries.extend(wych_prov_items)


def extract_fips204(up: Path, prov_entries: list[dict[str, object]]) -> None:
    # 1. ML-DSA KeyGen
    p_kg = up / "acvp/ML-DSA-keyGen-FIPS204/internalProjection.json"
    d_kg = json.loads(p_kg.read_text(encoding="utf-8"))
    kg_recs, kg_sel = [], []
    for g in d_kg["testGroups"]:
        for t in g["tests"][:2]:
            kg_recs.append({
                "alg": g["parameterSet"],
                "source": "NIST-ACVP",
                "tg_id": str(g["tgId"]),
                "tc_id": str(t["tcId"]),
                "seed": t["seed"].lower(),
                "pk": t["pk"].lower(),
                "sk": t["sk"].lower(),
            })
            kg_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": g["parameterSet"]})
    write_vec(VECTORS_DIR / "fips204/mldsa_keygen.vec", ["ML-DSA KeyGen KATs (NIST ACVP FIPS 204)"], kg_recs)
    prov_entries.append({
        "output": "vectors/fips204/mldsa_keygen.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json",
        "upstream_sha256": sha256_file(p_kg),
        "selected": kg_sel,
    })

    # 2. ML-DSA SigGen (external pure deterministic + hedged, AND internal pure deterministic)
    p_sg = up / "acvp/ML-DSA-sigGen-FIPS204/internalProjection.json"
    d_sg = json.loads(p_sg.read_text(encoding="utf-8"))
    sg_ext_recs, sg_ext_sel = [], []
    sg_int_recs, sg_int_sel = [], []

    for g in d_sg["testGroups"]:
        pset = g["parameterSet"]
        iface = g.get("signatureInterface")
        prehash = g.get("preHash")
        ext_mu = g.get("externalMu", False)
        det = g.get("deterministic", False)

        if iface == "external" and prehash == "pure" and not ext_mu:
            t = g["tests"][0]
            rnd_hex = "00" * 32 if det else t["rnd"].lower()
            sg_ext_recs.append({
                "alg": pset,
                "source": "NIST-ACVP",
                "mode": "deterministic" if det else "hedged",
                "tg_id": str(g["tgId"]),
                "tc_id": str(t["tcId"]),
                "sk": t["sk"].lower(),
                "pk": t["pk"].lower(),
                "ctx": t.get("context", "").lower(),
                "rnd": rnd_hex,
                "msg": t["message"].lower(),
                "sig": t["signature"].lower(),
            })
            sg_ext_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset, "deterministic": det})
        elif iface == "internal" and prehash == "none" and not ext_mu and det:
            t = g["tests"][0]
            sg_int_recs.append({
                "alg": pset,
                "source": "NIST-ACVP",
                "mode": "internal_deterministic",
                "tg_id": str(g["tgId"]),
                "tc_id": str(t["tcId"]),
                "sk": t["sk"].lower(),
                "pk": t["pk"].lower(),
                "rnd": "00" * 32,
                "msg": t["message"].lower(),
                "sig": t["signature"].lower(),
            })
            sg_int_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset, "interface": "internal"})

    write_vec(VECTORS_DIR / "fips204/mldsa_siggen_ext.vec", ["ML-DSA External Pure SigGen KATs — Deterministic & Hedged (NIST ACVP FIPS 204)"], sg_ext_recs)
    write_vec(VECTORS_DIR / "fips204/mldsa_siggen_int.vec", ["ML-DSA Internal SigGen KATs — FIPS 204 Algorithm 7 (NIST ACVP)"], sg_int_recs)
    prov_entries.append({
        "output": "vectors/fips204/mldsa_siggen_ext.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json",
        "upstream_sha256": sha256_file(p_sg),
        "selected": sg_ext_sel,
    })
    prov_entries.append({
        "output": "vectors/fips204/mldsa_siggen_int.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json",
        "upstream_sha256": sha256_file(p_sg),
        "selected": sg_int_sel,
    })

    # 3. ML-DSA SigVer (external pure from ACVP + Wycheproof, AND internal from ACVP)
    p_sv = up / "acvp/ML-DSA-sigVer-FIPS204/internalProjection.json"
    d_sv = json.loads(p_sv.read_text(encoding="utf-8"))
    sv_ext_recs, sv_ext_sel_acvp = [], []
    sv_int_recs, sv_int_sel = [], []

    for g in d_sv["testGroups"]:
        pset = g["parameterSet"]
        iface = g.get("signatureInterface")
        prehash = g.get("preHash")
        ext_mu = g.get("externalMu", False)

        if iface == "external" and prehash == "pure" and not ext_mu:
            t_val = next(t for t in g["tests"] if t["testPassed"] is True)
            t_invs = [t for t in g["tests"] if t["testPassed"] is False][:2]
            for t in [t_val] + t_invs:
                sv_ext_recs.append({
                    "alg": pset,
                    "source": "NIST-ACVP",
                    "tg_id": str(g["tgId"]),
                    "tc_id": str(t["tcId"]),
                    "expected": "valid" if t["testPassed"] else "invalid",
                    "reason": str(t.get("reason", "")).replace("\n", " "),
                    "pk": t["pk"].lower(),
                    "ctx": t.get("context", "").lower(),
                    "msg": t["message"].lower(),
                    "sig": t["signature"].lower(),
                })
                sv_ext_sel_acvp.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset, "testPassed": t["testPassed"]})
        elif iface == "internal" and prehash == "none" and not ext_mu:
            t_val = next(t for t in g["tests"] if t["testPassed"] is True)
            t_inv = next(t for t in g["tests"] if t["testPassed"] is False)
            for t in (t_val, t_inv):
                sv_int_recs.append({
                    "alg": pset,
                    "source": "NIST-ACVP",
                    "tg_id": str(g["tgId"]),
                    "tc_id": str(t["tcId"]),
                    "expected": "valid" if t["testPassed"] else "invalid",
                    "reason": str(t.get("reason", "")).replace("\n", " "),
                    "pk": t["pk"].lower(),
                    "msg": t["message"].lower(),
                    "sig": t["signature"].lower(),
                })
                sv_int_sel.append({"tgId": g["tgId"], "tcId": t["tcId"], "parameterSet": pset, "testPassed": t["testPassed"]})

    # Append curated Wycheproof ML-DSA verify cases (non-empty ctx valid, ctx>255 invalid, bad sig/hint invalid, wrong sig length invalid)
    wych_verify_prov = []
    for pset, fname in [
        ("ML-DSA-44", "mldsa_44_verify_test.json"),
        ("ML-DSA-65", "mldsa_65_verify_test.json"),
        ("ML-DSA-87", "mldsa_87_verify_test.json"),
    ]:
        pw = up / "wycheproof" / fname
        dw = json.loads(pw.read_text(encoding="utf-8"))
        g0 = dw["testGroups"][0]
        pk_hex = g0["publicKey"].lower()
        picks = []
        # 1 valid with non-empty ctx
        v_ctx = next((t for t in g0["tests"] if t["result"] == "valid" and t.get("ctx")), None)
        if v_ctx:
            picks.append(v_ctx)
        # 1 invalid context (>255 bytes)
        inv_ctx = next((t for t in g0["tests"] if t["result"] == "invalid" and "InvalidContext" in t.get("flags", [])), None)
        if inv_ctx:
            picks.append(inv_ctx)
        # 2 distinct invalid signature / hint / boundary cases (non-InvalidContext)
        seen_flags = set()
        for t in g0["tests"]:
            if t["result"] == "invalid" and t not in picks and "InvalidContext" not in t.get("flags", []):
                fkey = tuple(sorted(t.get("flags", [])))
                if fkey not in seen_flags:
                    seen_flags.add(fkey)
                    picks.append(t)
                    if len(picks) >= 4:
                        break
        assert len(picks) == 4, f"{fname}: got {len(picks)} picks"
        for t in picks:
            sv_ext_recs.append({
                "alg": pset,
                "source": "C2SP-Wycheproof",
                "tg_id": "0",
                "tc_id": str(t["tcId"]),
                "expected": t["result"],
                "reason": (t.get("comment") or ",".join(t.get("flags", []))).replace("\n", " "),
                "pk": pk_hex,
                "ctx": t.get("ctx", "").lower(),
                "msg": t["msg"].lower(),
                "sig": t["sig"].lower(),
            })
        wych_verify_prov.append({
            "output": "vectors/fips204/mldsa_verify_ext.vec",
            "upstream_repo": WYCH_REPO,
            "upstream_commit": WYCH_COMMIT,
            "upstream_path": f"testvectors_v1/{fname}",
            "upstream_sha256": sha256_file(pw),
            "selected": [{"groupIndex": 0, "tcId": t["tcId"], "result": t["result"], "flags": t.get("flags", [])} for t in picks],
        })

    write_vec(VECTORS_DIR / "fips204/mldsa_verify_ext.vec", ["ML-DSA External Pure Verify KATs & Negative Tests (NIST ACVP + C2SP Wycheproof)"], sv_ext_recs)
    write_vec(VECTORS_DIR / "fips204/mldsa_verify_int.vec", ["ML-DSA Internal Verify Vectors — FIPS 204 Algorithm 8 (NIST ACVP)"], sv_int_recs)
    prov_entries.append({
        "output": "vectors/fips204/mldsa_verify_ext.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json",
        "upstream_sha256": sha256_file(p_sv),
        "selected": sv_ext_sel_acvp,
    })
    prov_entries.extend(wych_verify_prov)
    prov_entries.append({
        "output": "vectors/fips204/mldsa_verify_int.vec",
        "upstream_repo": ACVP_REPO,
        "upstream_commit": ACVP_COMMIT,
        "upstream_path": "gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json",
        "upstream_sha256": sha256_file(p_sv),
        "selected": sv_int_sel,
    })


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream-dir", required=True, type=Path)
    args = ap.parse_args()

    prov_entries: list[dict[str, object]] = []
    extract_fips202(args.upstream_dir, prov_entries)
    extract_fips203(args.upstream_dir, prov_entries)
    extract_fips204(args.upstream_dir, prov_entries)

    provenance = {
        "schema_version": 1,
        "description": "Provenance manifest for pq-testkit test vectors and pinned PQClean reference backend.",
        "pqclean": {
            "upstream_repo": PQCLEAN_REPO,
            "upstream_commit": PQCLEAN_COMMIT,
            "license": "Public Domain (CC0 1.0) — unmodified upstream sources",
            "included_schemes": [
                "common/{compat.h,fips202.c,fips202.h,randombytes.h}",
                "crypto_kem/ml-kem-512/clean",
                "crypto_kem/ml-kem-768/clean",
                "crypto_kem/ml-kem-1024/clean",
                "crypto_sign/ml-dsa-44/clean",
                "crypto_sign/ml-dsa-65/clean",
                "crypto_sign/ml-dsa-87/clean",
            ],
        },
        "vectors": prov_entries,
    }
    prov_path = VECTORS_DIR / "PROVENANCE.json"
    prov_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {prov_path} ({len(prov_entries)} provenance entries)")
    for vec in sorted(VECTORS_DIR.rglob("*.vec")):
        count = sum(1 for line in vec.read_text(encoding="utf-8").splitlines() if line.startswith("tc_id="))
        print(f"  {vec.relative_to(REPO_ROOT)!s:<42s} cases={count:>2d}  size={vec.stat().st_size:>7d} B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
