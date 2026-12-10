#!/usr/bin/env bash
# Regenerates tests/host/tls_revocation_fixtures.h: real certificates, OCSP
# requests/responses and a CRL made with the OpenSSL CLI, for
# tests/host/test_tls_revocation.cpp.
#
# Usage (Linux / WSL, OpenSSL 3.x):
#   bash tests/host/gen_tls_revocation_fixtures.sh > tests/host/tls_revocation_fixtures.h
#
# Every fixture is generated fresh (new keys) on each run; the header records
# the generation time as kFixtureEpoch and the tests derive every clock value
# from it, so a regenerated header needs no test edits.
#
# PKI built here (all certificate notBefore = 2025-01-01, notAfter = 2045):
#   ec_ca        P-256 CA            issues ec_leaf (good), ec_revoked_leaf,
#                                    crl_leaf (CRLDP only), ms_leaf
#                                    (must-staple), unknown_leaf, the responders
#   rsa_ca       RSA-2048 CA         issues rsa_leaf; signs PKCS#1 + PSS responses
#   other_ca     P-256 CA            issues foreign_resp (OCSPSigning, wrong issuer)
#   deleg_resp   P-384, EKU OCSPSigning, issued by ec_ca  (delegated responder)
#   noeku_resp   P-256, NO OCSPSigning EKU, issued by ec_ca
# Responses use `openssl ocsp -index` (the CA database), `-ndays 7`.
set -euo pipefail

command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W"

EPOCH=$(date -u +%s)

cat > ext.cnf <<'EOF'
[ ca_ext ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign, digitalSignature
subjectKeyIdentifier = hash

[ leaf_ext ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:revoke.test
authorityInfoAccess = OCSP;URI:http://ocsp.revoke.test/
crlDistributionPoints = URI:http://crl.revoke.test/ca.crl

[ leaf_crl_only_ext ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:revoke.test
crlDistributionPoints = URI:http://crl.revoke.test/ca.crl

[ ms_leaf_ext ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:revoke.test
authorityInfoAccess = OCSP;URI:http://ocsp.revoke.test/
tlsfeature = status_request

[ ocsp_ext ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
noCheck = ignored

[ noeku_ext ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
EOF

mkca() { # name keyopts...
    local n=$1
    shift
    mkdir -p "$n.db"
    : > "$n.db/index.txt"
    echo 1000 > "$n.db/serial"
    cat > "$n.cnf" <<EOF
[ ca ]
default_ca = d
[ d ]
dir = $W/$n.db
database = \$dir/index.txt
serial = \$dir/serial
new_certs_dir = \$dir
default_md = sha256
policy = p
unique_subject = no
copy_extensions = none
default_crl_days = 7
crlnumber = \$dir/crlnumber
[ p ]
commonName = supplied
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = $n
EOF
    echo 01 > "$n.db/crlnumber"
    openssl genpkey "$@" -out "$n.key" 2>/dev/null
    openssl req -new -key "$n.key" -config "$n.cnf" -out "$n.csr"
    openssl ca -batch -selfsign -config "$n.cnf" -keyfile "$n.key" -in "$n.csr" -out "$n.pem" \
        -extfile ext.cnf -extensions ca_ext -startdate 20250101000000Z -enddate 20450101000000Z 2>/dev/null
}

issue() { # ca name ext keyopts...
    local ca=$1 n=$2 ext=$3
    shift 3
    openssl genpkey "$@" -out "$n.key" 2>/dev/null
    openssl req -new -key "$n.key" -subj "/CN=$n" -out "$n.csr"
    openssl ca -batch -config "$ca.cnf" -cert "$ca.pem" -keyfile "$ca.key" -in "$n.csr" -out "$n.pem" \
        -extfile ext.cnf -extensions "$ext" -startdate 20250101000000Z -enddate 20450101000000Z 2>/dev/null
}

EC256=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256)
EC384=(-algorithm EC -pkeyopt ec_paramgen_curve:P-384)
RSA2K=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048)

mkca ec_ca "${EC256[@]}"
mkca rsa_ca "${RSA2K[@]}"
mkca other_ca "${EC256[@]}"
issue ec_ca ec_leaf leaf_ext "${EC256[@]}"
issue ec_ca ec_revoked_leaf leaf_ext "${EC256[@]}"
issue ec_ca crl_leaf leaf_crl_only_ext "${EC256[@]}"
issue ec_ca ms_leaf ms_leaf_ext "${EC256[@]}"
issue ec_ca deleg_resp ocsp_ext "${EC384[@]}"
issue ec_ca noeku_resp noeku_ext "${EC256[@]}"
issue rsa_ca rsa_leaf leaf_ext "${EC256[@]}"
issue other_ca foreign_resp ocsp_ext "${EC256[@]}"
# unknown_leaf is issued by ec_ca, then dropped from ec_ca's database so the
# `openssl ocsp -index` responder answers "unknown" for it.
issue ec_ca unknown_leaf leaf_ext "${EC256[@]}"
sed -i '/CN=unknown_leaf/d' ec_ca.db/index.txt

openssl ca -config ec_ca.cnf -cert ec_ca.pem -keyfile ec_ca.key -revoke ec_revoked_leaf.pem \
    -crl_reason keyCompromise 2>/dev/null
openssl ca -config ec_ca.cnf -cert ec_ca.pem -keyfile ec_ca.key -gencrl -crldays 7 -out ec_ca.crl.pem 2>/dev/null

der() { openssl x509 -in "$1.pem" -outform DER -out "$1.der"; }
for c in ec_ca rsa_ca other_ca ec_leaf ec_revoked_leaf crl_leaf ms_leaf deleg_resp noeku_resp rsa_leaf foreign_resp \
    unknown_leaf; do
    der "$c"
done
openssl crl -in ec_ca.crl.pem -outform DER -out ec_ca.crl.der

# Requests. -no_nonce unless a nonce is wanted.
req() { # out issuer cert [extra...]
    local out=$1 iss=$2 cert=$3
    shift 3
    # Digest options (-sha256) only apply to the -cert that follows them.
    openssl ocsp -issuer "$iss.pem" "$@" -cert "$cert.pem" -reqout "$out.der" 2>/dev/null
}
req req_ec_leaf_sha1 ec_ca ec_leaf -no_nonce
req req_ec_leaf_sha256 ec_ca ec_leaf -no_nonce -sha256
req req_ec_revoked ec_ca ec_revoked_leaf -no_nonce
req req_ms_leaf ec_ca ms_leaf -no_nonce
req req_rsa_leaf rsa_ca rsa_leaf -no_nonce
req req_nonce ec_ca ec_leaf -nonce
req req_unknown ec_ca unknown_leaf -no_nonce

resp() { # out reqin index_ca signer_cert signer_key [extra...]
    local out=$1 rq=$2 ica=$3 rs=$4 rk=$5
    shift 5
    openssl ocsp -index "$ica.db/index.txt" -CA "$ica.pem" -rsigner "$rs.pem" -rkey "$rk.key" -reqin "$rq.der" \
        -respout "$out.der" -ndays 7 "$@" 2>/dev/null >/dev/null
}
resp resp_good_ca req_ec_leaf_sha1 ec_ca ec_ca ec_ca
resp resp_good_sha256 req_ec_leaf_sha256 ec_ca ec_ca ec_ca
resp resp_revoked req_ec_revoked ec_ca ec_ca ec_ca
resp resp_unknown req_unknown ec_ca ec_ca ec_ca
resp resp_ms_good req_ms_leaf ec_ca ec_ca ec_ca
resp resp_delegated req_ec_leaf_sha1 ec_ca deleg_resp deleg_resp -rmd sha384
resp resp_noeku req_ec_leaf_sha1 ec_ca noeku_resp noeku_resp
resp resp_foreign req_ec_leaf_sha1 ec_ca foreign_resp foreign_resp
resp resp_rsa_pkcs1 req_rsa_leaf rsa_ca rsa_ca rsa_ca -rmd sha256
resp resp_rsa_pss req_rsa_leaf rsa_ca rsa_ca rsa_ca -rmd sha256 -rsigopt rsa_padding_mode:pss \
    -rsigopt rsa_pss_saltlen:32
resp resp_nonce req_nonce ec_ca ec_ca ec_ca
resp resp_by_key req_ec_leaf_sha1 ec_ca ec_ca ec_ca -resp_key_id

emit() { # c_name file
    python3 -I - "$1" "$2" <<'PY'
import sys
name, path = sys.argv[1], sys.argv[2]
data = open(path, "rb").read()
print(f"inline constexpr unsigned char {name}[] = {{")
for i in range(0, len(data), 16):
    print("    " + ", ".join(f"0x{b:02x}" for b in data[i:i + 16]) + ",")
print("};")
PY
}

# The request nonce (RFC 8954 extnValue OCTET STRING contents) for resp_nonce.
NONCE_HEX=$(python3 -I - req_nonce.der <<'PY'
import sys
d = open(sys.argv[1], "rb").read()
oid = bytes.fromhex("06092b0601050507300102")
i = d.index(oid) + len(oid)
assert d[i] == 0x04  # extnValue OCTET STRING
ln = d[i + 1]
assert ln < 0x80
inner = d[i + 2:i + 2 + ln]
# OpenSSL wraps the nonce in a second OCTET STRING.
if len(inner) >= 2 and inner[0] == 0x04 and inner[1] == len(inner) - 2:
    inner = inner[2:]
print(inner.hex())
PY
)

echo "#pragma once"
echo
echo "// GENERATED by tests/host/gen_tls_revocation_fixtures.sh -- do not edit."
echo "// $(openssl version)"
echo
echo "namespace tls_revocation_fixtures"
echo "{"
echo
echo "// clang-format off"
echo "inline constexpr unsigned long long kFixtureEpoch = ${EPOCH}ULL; // generation time (Unix s)"
echo
for f in ec_ca rsa_ca other_ca ec_leaf ec_revoked_leaf crl_leaf ms_leaf deleg_resp noeku_resp rsa_leaf foreign_resp \
    unknown_leaf; do
    emit "k_${f}" "$f.der"
    echo
done
emit k_ec_ca_crl ec_ca.crl.der
echo
for f in req_ec_leaf_sha1 req_nonce; do
    emit "k_${f}" "$f.der"
    echo
done
for f in resp_good_ca resp_good_sha256 resp_revoked resp_unknown resp_ms_good resp_delegated resp_noeku resp_foreign \
    resp_rsa_pkcs1 resp_rsa_pss resp_nonce resp_by_key; do
    emit "k_${f}" "$f.der"
    echo
done
python3 -I - "$NONCE_HEX" <<'PY'
import sys
b = bytes.fromhex(sys.argv[1])
print("inline constexpr unsigned char k_req_nonce_value[] = {")
print("    " + ", ".join(f"0x{x:02x}" for x in b) + ",")
print("};")
PY
echo "// clang-format on"
echo
echo "} // namespace tls_revocation_fixtures"
