#!/usr/bin/env bash
set -euo pipefail
client=$(realpath "${1:?usage: test_certificates.sh CLIENT}")
work=$(mktemp -d)
servers=()
trap 'kill ${servers[@]+"${servers[@]}"} 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"
echo hello > page
failures=0
port=${FIRST_PORT:-4700}

key() {
  case $2 in
    rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" 2>/dev/null ;;
    weak) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$1.key" 2>/dev/null ;;
    *) openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$2" -out "$1.key" 2>/dev/null ;;
  esac
}

make() {
  local name=$1 issuer=$2 kind=$3 extensions=$4
  shift 4
  key "$name" "$kind"
  printf '%b' "$extensions" > "$name.ext"
  openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  if [ "$issuer" = self ]; then
    openssl x509 -req -in "$name.csr" -key "$name.key" -extfile "$name.ext" -out "$name.pem" "$@" 2>/dev/null
  else
    openssl x509 -req -in "$name.csr" -CA "$issuer.pem" -CAkey "$issuer.key" -extfile "$name.ext" -out "$name.pem" "$@" 2>/dev/null
  fi
}

make_dated() {
  local name=$1 issuer=$2 extensions=$3
  key "$name" P-256
  printf '%b' "$extensions" > "$name.ext"
  openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  : > index.txt
  openssl rand -hex 8 > serial.txt
  printf '[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\nserial=serial.txt\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n' > ca.conf
  openssl ca -batch -notext -config ca.conf -cert "$issuer.pem" -keyfile "$issuer.key" \
    -in "$name.csr" -extfile "$name.ext" -startdate "$4" -enddate "$5" -out "$name.pem" 2> "$name.log" ||
    { cat "$name.log" >&2; exit 1; }
}

try() {
  local title=$1 wanted=$2 leaf=$3 chain=$4 output extra=()
  port=$((port + 1))
  if [ -n "$chain" ]; then
    cat $chain > "$port.chain"
    extra=(-cert_chain "$port.chain")
  fi
  openssl s_server -accept "127.0.0.1:$port" -tls1_3 -WWW -quiet -key "$leaf.key" -cert "$leaf.pem" \
    ${extra[@]+"${extra[@]}"} -cipher DEFAULT@SECLEVEL=0 > "$port.log" 2>&1 &
  servers+=($!)
  disown
  until (exec 3<> "/dev/tcp/127.0.0.1/$port") 2>/dev/null; do
    kill -0 $! 2>/dev/null || { echo "BROKEN   $title: $(head -1 "$port.log")"; failures=$((failures + 1)); return; }
  done
  output=$(SSL_CERT_FILE=root.pem "$client" "https://localhost:$port/page" 2>&1 || true)
  if [[ $output == *"$wanted"* ]]; then
    echo "ok       $title"
  else
    echo "FAILED   $title: $output"
    failures=$((failures + 1))
  fi
}

ca='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n'
site='basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n'
make root self rsa "$ca" -days 30
make other self P-256 "$ca" -days 30
make middle root P-384 "$ca" -days 30
make middle_rsa root rsa "$ca" -days 30
make short root P-256 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' -days 30
make below_short short P-256 "$ca" -days 30
make_dated old_middle root "$ca" 20200101000000Z 20210101000000Z
make constrained root P-256 "${ca}nameConstraints=critical,permitted;DNS:example.com\n" -days 30
make p256 middle P-256 "$site" -days 5
make p384 middle_rsa P-384 "$site" -days 5
make rsa middle_rsa rsa "$site" -days 5 -sha512
make direct root P-256 "$site" -days 5
make_dated expired middle "$site" 20200101000000Z 20210101000000Z
make_dated future middle "$site" 20400101000000Z 20410101000000Z
make elsewhere middle P-256 "${site/localhost/example.com}" -days 5
make nameless middle P-256 "${site%subject*}" -days 5
make client_only middle P-256 "${site/serverAuth/clientAuth}" -days 5
make odd middle P-256 "${site}1.2.3.4=critical,ASN1:NULL\n" -days 5
make weak middle weak "$site" -days 5
make sha1 middle P-256 "$site" -days 5 -sha1
make stranger other P-256 "$site" -days 5
make alone self P-256 "$site" -days 5
make from_site p256 P-256 "$site" -days 5
make too_deep below_short P-256 "$site" -days 5
make from_old old_middle P-256 "$site" -days 5
make from_constrained constrained P-256 "$site" -days 5

try "P-256 site" ,200 p256 middle.pem
try "P-384 site" ,200 p384 middle_rsa.pem
try "RSA site, SHA-512" ,200 rsa middle_rsa.pem
try "signed by the root" ,200 direct ""
try "unrelated extra certificates" ,200 p256 "other.pem middle_rsa.pem middle.pem"
untrusted="not from a trusted authority"
try "expired" "has expired" expired middle.pem
try "not valid yet" "not valid yet" future middle.pem
try "another site's name" "for another site" elsewhere middle.pem
try "no names" "for another site" nameless middle.pem
try "for clients only" "not for servers" client_only middle.pem
try "unknown critical extension" "unsupported critical" odd middle.pem
try "1024-bit RSA key" "unsupported key" weak middle.pem
try "SHA-1 signature" "$untrusted" sha1 middle.pem
try "untrusted root" "$untrusted" stranger other.pem
try "self-signed" "$untrusted" alone ""
try "missing intermediate" "$untrusted" p256 ""
try "issued by a site" "$untrusted" from_site "p256.pem middle.pem"
try "chain past its length limit" "$untrusted" too_deep "below_short.pem short.pem"
try "expired intermediate" "$untrusted" from_old old_middle.pem
try "name-constrained intermediate" "$untrusted" from_constrained constrained.pem
echo "$failures failures"
[ "$failures" = 0 ]
