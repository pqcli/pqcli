#!/usr/bin/env bash
# Re-check of the 13 single self-signed certificates of the interoperability run
# interop_once_20260602_145044 with `openssl verify -check_ss_sig`.
#
# Usage, from the root of the repository:
#   tar xzf paper-data/interop/interop_once_20260602_145044.tar.gz
#   bash paper-data/recheck/recheck_self_signatures.sh interop_once_20260602_145044
#
# The paths below are those of our server: the installed provider module in
# /usr/lib/x86_64-linux-gnu/ossl-modules with liboqs from /opt/oqs/lib, as in the re-check
# reported in the paper. Reads the artefacts of the run and changes nothing in it;
# changed copies go to a temporary directory that is removed at the end.
#
# Columns: orig+flag     = original certificate, with -check_ss_sig
#          changed       = copy with one flipped signature bit, without the option
#          changed+flag  = the same copy, with -check_ss_sig
# Expected row: OK  OK  REJECT

unset OPENSSL_MODULES
export LD_LIBRARY_PATH=/opt/oqs/lib
M=/usr/lib/x86_64-linux-gnu/ossl-modules
R=${1:-interop_once_20260602_145044}
T=$(mktemp -d "${TMPDIR:-/tmp}/ss_check.XXXXXX")
trap 'rm -rf "$T"' EXIT
O="/usr/bin/openssl verify -provider default -provider oqsprovider"

v() {
  if $O "$@" >"$T/out" 2>&1; then echo OK
  elif grep -q 'unable to load provider' "$T/out"; then echo LOADERR
  else echo REJECT; fi
}

echo "=== Environment"
sha256sum "$M/oqsprovider.so"
ldd "$M/oqsprovider.so" | grep -i oqs
/usr/bin/openssl version
/usr/bin/openssl list -providers -verbose -provider default -provider oqsprovider |
  grep -E '^  [a-z]|^    (name|version|build info):'

echo "=== Self-signatures"
printf '%-32s %-10s %-12s %-13s %s\n' Certificate orig+flag changed changed+flag Reason
for n in RSA_3072 EC_secp256r1 Ed25519 ML-DSA_44 ML-DSA_65 ML-DSA_87 \
         SLH-DSA_128s SLH-DSA_128f SLH-DSA_shake-128s SLH-DSA_shake-128f \
         hybrid_RSA_3072_ML-DSA_65 hybrid_Ed25519_ML-DSA_65 hybrid_EC_secp384r1_ML-DSA_65; do
  c="$R/artifacts/p2o_${n}_certificate.pem"; m="$T/$n.pem"
  python3 -I -c 'import base64,sys
s=open(sys.argv[1]).read().split("-----")
d=bytearray(base64.b64decode("".join(s[2].split())))
d[-1]^=1
b=base64.b64encode(bytes(d)).decode()
l="\n".join(b[i:i+64] for i in range(0,len(b),64))
open(sys.argv[2],"w").write("-----BEGIN CERTIFICATE-----\n"+l+"\n-----END CERTIFICATE-----\n")' "$c" "$m"
  a=$(v -check_ss_sig -CAfile "$c" "$c"); e=$(grep -m1 -E 'error [0-9]+ at' "$T/out")
  b=$(v -CAfile "$m" "$m")
  d=$(v -check_ss_sig -CAfile "$m" "$m"); f=$(grep -m1 -E 'error [0-9]+ at' "$T/out" | sed 's/.*lookup: //')
  printf '%-32s %-10s %-12s %-13s %s\n' "$n" "$a" "$b" "$d" "$f"
  [ "$a" = OK ] || echo "    Original: $e"
done
