#!/bin/sh
# End-to-end positive and negative CLI smoke tests for pqtk.
set -eu

BIN="${1:-./pqtk}"
TMPDIR_SMOKE="$(mktemp -d "${TMPDIR:-/tmp}/pqtk-smoke.XXXXXX")"
trap 'rm -rf "$TMPDIR_SMOKE"' EXIT

pass_count=0

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    pass_count=$((pass_count + 1))
    echo "  [PASS] $*"
}

check_mode_600() {
    f="$1"
    if stat -f %Lp "$f" >/dev/null 2>&1; then
        mode="$(stat -f %Lp "$f")"
    else
        mode="$(stat -c %a "$f")"
    fi
    [ "$mode" = "600" ] || fail "expected 0600 permissions on $f, got $mode"
}

echo "=== CLI Smoke Tests ($BIN) ==="

# 1. --help and usage exit code
"$BIN" --help >/dev/null || fail "--help exited non-zero"
pass "cli.help (exit 0)"

set +e
"$BIN" unknown-cmd >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "unknown command expected exit 2, got $rc"
pass "cli.unknown_cmd (exit 2)"

# 2. ML-KEM-512 / 768 / 1024 positive + negative tests
for alg in ml-kem-512 ml-kem-768 ml-kem-1024; do
    dir="$TMPDIR_SMOKE/$alg"
    mkdir -p "$dir"

    "$BIN" kem keygen --alg "$alg" --pk "$dir/alice.pub" --sk "$dir/alice.key" >/dev/null
    check_mode_600 "$dir/alice.key"

    "$BIN" kem encaps --alg "$alg" --pk "$dir/alice.pub" --ct "$dir/ct.bin" --ss "$dir/bob.secret" >/dev/null
    check_mode_600 "$dir/bob.secret"

    "$BIN" kem decaps --alg "$alg" --sk "$dir/alice.key" --ct "$dir/ct.bin" --ss "$dir/alice.secret" >/dev/null
    check_mode_600 "$dir/alice.secret"

    cmp -s "$dir/bob.secret" "$dir/alice.secret" || fail "$alg shared secrets do not match"
    pass "cli.$alg.roundtrip + 0600 secret permissions"

    # Tampered ciphertext -> implicit rejection yields different shared secret
    python3 -c '
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[0] ^= 0x01
pathlib.Path(sys.argv[2]).write_bytes(b)
' "$dir/ct.bin" "$dir/ct_bad.bin"

    "$BIN" kem decaps --alg "$alg" --sk "$dir/alice.key" --ct "$dir/ct_bad.bin" --ss "$dir/alice_bad.secret" >/dev/null
    if cmp -s "$dir/bob.secret" "$dir/alice_bad.secret"; then
        fail "$alg tampered ciphertext matched Bob secret"
    fi
    pass "cli.$alg.tampered_ct_implicit_reject"

    # FIPS 203 §7.2: invalid ek (coefficient 4095 >= 3329) MUST be rejected by CLI
    python3 -c '
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[0] = 0xff; b[1] = 0xff; b[2] = 0xff
pathlib.Path(sys.argv[2]).write_bytes(b)
' "$dir/alice.pub" "$dir/bad_ek.pub"

    set +e
    "$BIN" kem encaps --alg "$alg" --pk "$dir/bad_ek.pub" --ct "$dir/ct2.bin" --ss "$dir/ss2.secret" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg invalid ek (FIPS 203 §7.2) expected exit 1, got $rc"
    pass "cli.$alg.reject_invalid_ek_fips203_7_2"

    # FIPS 203 §7.3: invalid dk (corrupted H(ek) hash) MUST be rejected by CLI
    python3 -c '
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-40] ^= 0x80
pathlib.Path(sys.argv[2]).write_bytes(b)
' "$dir/alice.key" "$dir/bad_dk.key"

    set +e
    "$BIN" kem decaps --alg "$alg" --sk "$dir/bad_dk.key" --ct "$dir/ct.bin" --ss "$dir/ss3.secret" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg invalid dk (FIPS 203 §7.3) expected exit 1, got $rc"
    pass "cli.$alg.reject_invalid_dk_fips203_7_3"

    # Wrong key length -> rejected with exit 1
    printf 'short' > "$dir/trunc.pub"
    set +e
    "$BIN" kem encaps --alg "$alg" --pk "$dir/trunc.pub" --ct "$dir/ct3.bin" --ss "$dir/ss4.secret" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg truncated pk expected exit 1, got $rc"
    pass "cli.$alg.reject_truncated_pk"
done

# 3. ML-DSA-44 / 65 / 87 positive + negative tests
for alg in ml-dsa-44 ml-dsa-65 ml-dsa-87; do
    dir="$TMPDIR_SMOKE/$alg"
    mkdir -p "$dir"
    printf 'Post-quantum verification message for %s.\n' "$alg" > "$dir/msg.txt"
    printf 'Tampered verification message for %s.\n' "$alg" > "$dir/msg_bad.txt"

    "$BIN" sig keygen --alg "$alg" --pk "$dir/signer.pub" --sk "$dir/signer.key" >/dev/null
    check_mode_600 "$dir/signer.key"

    "$BIN" sig sign --alg "$alg" --sk "$dir/signer.key" --in "$dir/msg.txt" --out "$dir/msg.sig" >/dev/null
    "$BIN" sig verify --alg "$alg" --pk "$dir/signer.pub" --in "$dir/msg.txt" --sig "$dir/msg.sig" >/dev/null
    pass "cli.$alg.sign_verify + 0600 sk"

    # Context binding (--ctx)
    "$BIN" sig sign --alg "$alg" --sk "$dir/signer.key" --in "$dir/msg.txt" --out "$dir/ctx.sig" --ctx "pqtk-demo" >/dev/null
    "$BIN" sig verify --alg "$alg" --pk "$dir/signer.pub" --in "$dir/msg.txt" --sig "$dir/ctx.sig" --ctx "pqtk-demo" >/dev/null

    set +e
    "$BIN" sig verify --alg "$alg" --pk "$dir/signer.pub" --in "$dir/msg.txt" --sig "$dir/ctx.sig" --ctx "wrong-ctx" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg wrong --ctx expected exit 1, got $rc"
    pass "cli.$alg.ctx_binding_and_rejection"

    # Modified message -> rejected
    set +e
    "$BIN" sig verify --alg "$alg" --pk "$dir/signer.pub" --in "$dir/msg_bad.txt" --sig "$dir/msg.sig" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg modified message expected exit 1, got $rc"

    # Modified signature -> rejected
    python3 -c '
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[10] ^= 0x01
pathlib.Path(sys.argv[2]).write_bytes(b)
' "$dir/msg.sig" "$dir/msg_bad.sig"

    set +e
    "$BIN" sig verify --alg "$alg" --pk "$dir/signer.pub" --in "$dir/msg.txt" --sig "$dir/msg_bad.sig" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg modified signature expected exit 1, got $rc"

    # Truncated signature -> rejected
    printf 'short' > "$dir/trunc.sig"
    set +e
    "$BIN" sig verify --alg "$alg" --pk "$dir/signer.pub" --in "$dir/msg.txt" --sig "$dir/trunc.sig" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || fail "$alg truncated signature expected exit 1, got $rc"
    pass "cli.$alg.negative_msg_sig_trunc_rejected"
done

echo "=== CLI SMOKE TESTS PASSED ($pass_count checks) ==="
