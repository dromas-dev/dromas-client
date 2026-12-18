#!/usr/bin/env bash
# Regenerates the dromas v1 test vectors with stock tools only: bash, od, base64, base32, fold, sha256sum, openssl 3.5 or later
# (genpkey, pkey, pkeyutl, dgst -sha384, base64), and age >= 1.3 for the ciphertext.
# Everything is deterministic, except message/a-to-b.age, which age encrypts only when its file is missing: every
# signature is ML-DSA-87's deterministic variant (-pkeyopt deterministic:1, which FIPS 204 §3.4 keeps for tests; a
# client signs hedged, and a verifier cannot tell the two apart).
# Every key is a PUBLISHED test key: each ML-DSA-87 key is the seed of a NIST ACVP ML-DSA-keyGen-FIPS204 test case,
# in mldsa/input/ (README.md names each), held to the public key ACVP gives for it. B's prekey is the PUBLISHED test
# identity of the C2SP age testkit (CCTV age/internal/testkit: TestHybridIdentity), in input/b-1.pq.key, so the
# message decrypts with any age that reads post-quantum keys; the other age recipients' secret keys were discarded.
# Every vector is judged at the time in ./now, with the revocations of certificates a reader holds: A's, through
# THROUGH, its certificates numbered above it, and none of B's. A signs under its certificate; B signs by the
# identity, and has a certificate whose signatures a reader takes too.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
case $(openssl version) in
  OpenSSL\ 3.[5-9]* | OpenSSL\ 3.[1-9][0-9]* | OpenSSL\ [4-9].* | OpenSSL\ [1-9][0-9].*) ;;
  *) echo "the vectors need OpenSSL 3.5 or later for ML-DSA, and openssl is $(openssl version)" >&2; exit 1 ;;
esac
NOW=2026-10-10T00:00:00Z
NOT_AFTER=2026-10-18T00:00:00Z # NOW + 8 days exactly: what a client asks for. A server takes one that ends up to an hour later
MSG_ID=6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b
# A's revocation of its certificates runs through its clock at NOW (1791590400) less one. Its certificates are
# numbered above it: SA is its clock at NOW, the serial SerialAt gives, and B's takes the same.
THROUGH=1791590399
SA=1791590400
# A certificate's validity, valid after then valid before: from an hour before it is made (PROTOCOL.md §7) for the
# server's maximum, which a client asks for, the reference server's default being 45 days and the hour.
V_OK="2026-10-09T23:00:00Z 2026-11-24T00:00:00Z"        # made at NOW: from an hour back to 45 days after NOW
V_BEGINS_NOW="2026-10-10T00:00:00Z 2026-11-24T00:00:00Z" # begins at NOW: begun
V_SHORT="2026-10-09T23:00:00Z 2026-10-15T00:00:00Z"     # ends 5 days after NOW: an 8-day prekey statement outlives it
V_ENDED="2026-08-25T23:00:00Z 2026-10-10T00:00:00Z"     # ends at NOW, 45 days and the hour after it began
V_NOT_BEGUN="2026-10-10T00:00:01Z 2026-11-24T00:00:00Z"
V_LONG="2026-10-09T23:00:00Z 2026-11-24T00:00:01Z"      # a second longer than 45 days and the hour, the most any verifier takes

# Hex helpers. Binary goes through hex strings and files, never through shell variables.
asc() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }
bin() { printf "$(printf '%s' "$1" | sed 's/../\\x&/g')"; } # hex → bytes on stdout
hex() { od -An -v -tx1 | tr -d ' \n'; }                     # stdin → hex
b64() { base64 | tr -d '\n'; }
address() { printf d_; openssl dgst -sha384 -binary | base32 | tr -d '\n=' | tr A-Z a-z; echo; } # stdin → "d_" and its SHA-384 in lowercase base32 without padding (RFC 4648 §6), as an address file holds it
# An age recipient as age writes one: Bech32 (BIP 173) of bytes under a human-readable part, in lowercase, with no
# limit on its length (age has none).
bech32() { # <human-readable part> <bytes, hex>
  local h=$1 x=$2 cs=qpzry9x8gf2tvdw0s3jn54khce6mua7l v=() d=() acc=0 bits=0 chk=1 top i k out="" g=(0x3b6a57b2 0x26508e6d 0x1ea119fa 0x3d4233dd 0x2a1462b3)
  for ((i = 0; i < ${#h}; i++)); do v+=($(($(printf %d "'${h:i:1}") >> 5))); done; v+=(0)
  for ((i = 0; i < ${#h}; i++)); do v+=($(($(printf %d "'${h:i:1}") & 31))); done
  for ((i = 0; i < ${#x}; i += 2)); do acc=$(((acc << 8) | 16#${x:i:2})); bits=$((bits + 8))
    while ((bits >= 5)); do bits=$((bits - 5)); d+=($(((acc >> bits) & 31))); done; acc=$((acc & ((1 << bits) - 1))); done
  ((bits == 0)) || d+=($(((acc << (5 - bits)) & 31)))
  for k in "${v[@]}" "${d[@]}" 0 0 0 0 0 0; do top=$((chk >> 25)); chk=$((((chk & 0x1ffffff) << 5) ^ k)); for i in 0 1 2 3 4; do ((top >> i & 1)) && chk=$((chk ^ g[i])); done; done
  chk=$((chk ^ 1)); for k in "${d[@]}"; do out+=${cs:k:1}; done; for i in 0 1 2 3 4 5; do out+=${cs:$(((chk >> (25 - 5 * i)) & 31)):1}; done
  printf '%s1%s' "$h" "$out"
}

KEYS=$(mktemp -d) # private keys live only here, and only while this runs
cleanup() { rm -rf "$KEYS"; }
trap cleanup EXIT

# A key file from a seed, in an OpenSSL output form (seed-only is the one a client reads), held to ACVP's public key.
mlkey() { # <input file> <algorithm> <out> [form]
  openssl genpkey -algorithm "$2" -pkeyopt hexseed:"$(sed -n 1p "$1")" -provparam ml-dsa.output_formats="${4:-seed-only}" -out "$3"
  openssl pkey -in "$3" -pubout -outform DER | tail -c +23 | hex | cmp -s - <(sed -n 2p "$1" | tr -d '\n') ||
    { echo "$3: the seed of $1 does not give the public key ACVP gives" >&2; exit 1; }
}
spki() { openssl pkey -in "$1" -pubout -outform DER; } # a key file's SubjectPublicKeyInfo, DER
# A signature by a key in $KEYS over stdin, deterministic, through files: openssl pkeyutl -rawin reads no stdin, and
# OpenSSL 3.5's refuses an empty file, which nothing here signs.
sign() { # <key> < message > signature
  local m s; m=$(mktemp "$KEYS/m.XXXXXX"); s=$(mktemp "$KEYS/s.XXXXXX")
  cat > "$m"; openssl pkeyutl -sign -rawin -inkey "$KEYS/$1.pem" -in "$m" -out "$s" -pkeyopt deterministic:1; cat "$s"; rm -f "$m" "$s"
}
flip() { local x; x=$(hex); bin "${x:0:200}$(printf %02x $((16#${x:200:2} ^ 1)))${x:202}"; } # stdin with byte 100's low bit flipped
statement() { printf 'dromas-prekey-v1\n%s\n%s\n%s\n%s\n%s\n' "$@"; } # <address> <its signer's rank> <serial> <recipient> <not_after>
# A certificate's statement (PROTOCOL.md §7), and a certificate: the statement as <stem>.cert and its signature by
# <key> as <stem>.cert.sig.
certst() { printf 'dromas-cert-v1\n%s\n%s\n%s\n%s\n%s\n' "$1" "$2" "$3" "$4" "$(spki "$KEYS/$5.pem" | b64)"; } # <address> <serial> <after> <before> <working key>
cert() { local stem=$1 by=$2; shift 2; certst "$@" > "$stem.cert"; sign "$by" < "$stem.cert" > "$stem.cert.sig"; } # <stem> <identity key> <certst arguments…>

printf '%s\n' "$NOW" > now
rm -rf a b c d e cert sig identity revoke revoked prekey plain pass envelope json answer
mkdir -p a b message prekey envelope cert plain revoke revoked pass json answer
for m in a b a-work b-work a-work-2; do mlkey "mldsa/input/$m.ml-dsa-87" ML-DSA-87 "$KEYS/$m.pem"; done
mlkey mldsa/input/other.ml-dsa-65 ML-DSA-65 "$KEYS/other-65.pem"
for m in a b; do
  { printf 'dromas-identity-v1\n'; spki "$KEYS/$m.pem"; } > "$m/identity.doc"
  address < "$m/identity.doc" > "$m/address"
done
A=$(cat a/address); B=$(cat b/address)

# Each mailbox's working key, certified by its identity. A reader takes a signature under each: A's above A's
# revocation of its certificates, and B's, whose certificates nothing revokes.
cert a/work a "$A" "$SA" $V_OK a-work
cert b/work b "$B" "$SA" $V_OK b-work

# A's identity's revocation of its certificates through THROUGH, which a reader of A holds.
printf 'dromas-revoke-certs-v1\n%s\n%s\n' "$A" "$THROUGH" > a/revoked-certs.txt
sign a < a/revoked-certs.txt > a/revoked-certs.sig

# The two mailboxes, their prekeys and A's revocation. A's statements are signed by its working key under its
# certificate, B's by the identity itself.
[ "$(age-keygen -y input/b-1.pq.key)" = "$(cat input/b-1.pq)" ] || { echo "input/b-1.pq is not the recipient of input/b-1.pq.key" >&2; exit 1; }
statement "$A" "$SA" 1 "$(cat input/a-1.pq)" "$NOT_AFTER" > a/prekey-1.txt
statement "$A" "$SA" 2 "$(cat input/a-2.pq)" "$NOT_AFTER" > a/prekey-2.txt
statement "$B" 0 1 "$(cat input/b-1.pq)" "$NOT_AFTER" > b/prekey-1.txt
for f in a/prekey-1 a/prekey-2; do sign a-work < "$f.txt" > "$f.txt.sig"; done
sign b < b/prekey-1.txt > b/prekey-1.txt.sig
printf 'dromas-revoke-v1\n%s\n' "$A" > a/revoke.txt
sign a < a/revoke.txt > a/revoke.sig

# A pass of each mailbox for a server it calls dromas.example, good for an hour from NOW, and the header it travels
# in: A's under its certificate, B's by the identity, each naming its signer's rank.
printf 'dromas-pass-v1\n%s\n%s\ndromas.example\n2026-10-10T01:00:00Z\n' "$A" "$SA" > a/pass.txt
printf 'dromas-pass-v1\n%s\n0\ndromas.example\n2026-10-10T01:00:00Z\n' "$B" > b/pass.txt
sign a-work < a/pass.txt > a/pass.sig
sign b < b/pass.txt > b/pass.sig
printf 'dromas-pass address="%s", rank="%s", not_after="2026-10-10T01:00:00Z", signature="%s"\n' "$A" "$SA" "$(b64 < a/pass.sig)" > a/pass.authorization
printf 'dromas-pass address="%s", rank="0", not_after="2026-10-10T01:00:00Z", signature="%s"\n' "$B" "$(b64 < b/pass.sig)" > b/pass.authorization

# Revocations every implementation must refuse as a revocation of mailbox A: by A's working key, by another mailbox's
# identity, A's identity's signature over another statement of A's, A's own with a bit flipped, and A's signature over
# the revocation of another mailbox.
sign a-work < a/revoke.txt > revoke/bad-by-a-working-key.sig
sign b < a/revoke.txt > revoke/bad-by-another-identity.sig
sign a < a/revoked-certs.txt > revoke/bad-over-another-statement.sig
flip < a/revoke.sig > revoke/bad-flipped.sig
printf 'dromas-revoke-v1\n%s\n' "$B" | sign a > revoke/bad-of-another-mailbox.sig

# Revocations of mailbox A's certificates (PROTOCOL.md §10.2): the tag, the address and the serial every certificate up
# to and including which is revoked, each on a line, signed by A's identity itself. Then what is not one. Each bad-* is
# signed by A's identity, so only what its name says is wrong with it, but for the first four.
through() { printf 'dromas-revoke-certs-v1\n%s\n%s\n' "$2" "$3" > "revoked/$1.txt"; }   # <name> <address> <serial>
thsig() { sign a < "revoked/$1.txt" > "revoked/$1.sig"; }
through ok-through-4 "$A" 4; thsig ok-through-4
through ok-through-the-highest "$A" 9007199254740991; thsig ok-through-the-highest      # 2^53 - 1, the highest serial
cp revoked/ok-through-4.txt revoked/bad-by-a-working-key.txt; sign a-work < revoked/bad-by-a-working-key.txt > revoked/bad-by-a-working-key.sig
cp revoked/ok-through-4.txt revoked/bad-over-another-statement.txt; cp a/revoke.sig revoked/bad-over-another-statement.sig      # A's revocation of the address
through bad-another-address "$B" 4; thsig bad-another-address
cp revoked/ok-through-4.txt revoked/bad-flipped.txt; flip < revoked/ok-through-4.sig > revoked/bad-flipped.sig
printf 'dromas-revoke-certs-v1\n%s\n' "$A" > revoked/bad-no-serial.txt; thsig bad-no-serial
through bad-serial-zero "$A" 0; thsig bad-serial-zero
through bad-serial-leading-zero "$A" 04; thsig bad-serial-leading-zero
through bad-serial-19-digits "$A" 1000000000000000000; thsig bad-serial-19-digits
through bad-serial-above-2-53 "$A" 9007199254740992; thsig bad-serial-above-2-53
through bad-a-range "$A" 1-4; thsig bad-a-range
through bad-a-sign "$A" +4; thsig bad-a-sign
through bad-trailing-space "$A" "4 "; thsig bad-trailing-space
printf 'dromas-revoke-certs-v1\n%s\n4\n6\n' "$A" > revoked/bad-a-second-serial.txt; thsig bad-a-second-serial
printf 'dromas-revoke-certs-v1\n%s\n4\n\n' "$A" > revoked/bad-blank-line.txt; thsig bad-blank-line
printf 'dromas-revoked-certs-v1\n%s\n1\n1-4\n' "$A" > revoked/bad-a-list.txt; thsig bad-a-list      # a list of serials and ranges
printf 'dromas-revoke-certs-v1\r\n%s\r\n4\r\n' "$A" > revoked/bad-crlf.txt; thsig bad-crlf
printf 'dromas-revoke-certs-v1\n%s\n4' "$A" > revoked/bad-no-final-newline.txt; thsig bad-no-final-newline
printf 'dromas-revoke-certs-v2\n%s\n4\n' "$A" > revoked/bad-another-tag.txt; thsig bad-another-tag
through bad-address-in-uppercase "$(tr a-z A-Z <<< "$A")" 4; thsig bad-address-in-uppercase
printf 'dromas-revoke-certs-v1\n%s\n4\0\n' "$A" > revoked/bad-nul.txt; thsig bad-nul      # a NUL, which a shell variable drops: a reader that tests the variable alone takes it

# A's pass in the forms a server reads (PROTOCOL.md §8, as RFC 9110 §11 lets a recipient): each file is an
# Authorization value with no line feed after it. ok-* is read as the same four values as a/pass.authorization;
# bad-* is no pass. A sender writes only ok-as-a-sender-writes-it.
PT=2026-10-10T01:00:00Z PS=$(b64 < a/pass.sig)
pv() { local name=$1; shift; printf "$@" > "pass/$name.authorization"; } # <name> <printf format…>: \\ in the format is one backslash
pv ok-as-a-sender-writes-it 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-the-scheme-in-capitals 'DROMAS-PASS address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-the-scheme-in-mixed-case 'Dromas-Pass address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-the-names-in-capitals 'dromas-pass ADDRESS="%s", Rank="%s", Not_After="%s", SIGNATURE="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-another-order 'dromas-pass signature="%s", rank="%s", address="%s", not_after="%s"' "$PS" "$SA" "$A" "$PT"
pv ok-no-space-after-a-comma 'dromas-pass address="%s",rank="%s",not_after="%s",signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-spaces-around-commas-and-equals 'dromas-pass address = "%s" , rank="%s" , not_after= "%s" ,signature ="%s"' "$A" "$SA" "$PT" "$PS" # as long as a pass can be: a space for each digit A's rank is shorter than 16
pv ok-tabs-around-commas-and-equals 'dromas-pass address\t=\t"%s"\t,\trank="%s",\tnot_after="%s",\tsignature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-spaces-after-the-scheme 'dromas-pass   address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-the-address-as-a-token 'dromas-pass address=%s, rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-the-rank-as-a-token 'dromas-pass address="%s", rank=%s, not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv ok-empty-list-elements 'dromas-pass ,address="%s",, rank="%s",, not_after="%s" , ,signature="%s",' "$A" "$SA" "$PT" "$PS"
pv ok-a-tab-before-an-empty-element 'dromas-pass \t,address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS" # 1*SP, then OWS "," (RFC 9110 §11.4, §5.6.1.2)
pv bad-a-tab-after-the-scheme 'dromas-pass\taddress="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-the-scheme-with-a-long-s 'dromas-pa\xc5\xbf\xc5\xbf address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS" # a token is ASCII: U+017F folds to s only by Unicode's rules (RFC 9110 §5.6.2)
pv bad-another-scheme 'dromas-pass-v1 address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-no-parameters 'dromas-pass'
pv bad-a-token68 'dromas-pass %s' "$PS"
pv bad-a-parameter-twice 'dromas-pass address="%s", address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$A" "$SA" "$PT" "$PS"
pv bad-a-parameter-twice-in-another-case 'dromas-pass address="%s", ADDRESS="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$A" "$SA" "$PT" "$PS"
pv bad-a-parameter-it-has-not 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s", server="dromas.example"' "$A" "$SA" "$PT" "$PS"
pv bad-a-parameter-missing 'dromas-pass address="%s", rank="%s", not_after="%s"' "$A" "$SA" "$PT"
pv bad-no-rank 'dromas-pass address="%s", not_after="%s", signature="%s"' "$A" "$PT" "$PS"
pv bad-the-rank-with-a-leading-zero 'dromas-pass address="%s", rank="0%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-the-rank-negative 'dromas-pass address="%s", rank="-%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-the-rank-above-2-53 'dromas-pass address="%s", rank="9007199254740992", not_after="%s", signature="%s"' "$A" "$PT" "$PS"
pv bad-a-backslash-in-a-quoted-value 'dromas-pass address="\\%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS" # a quoted-pair, which RFC 9110 reads as the character after it
pv bad-a-quoted-value-not-closed 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s' "$A" "$SA" "$PT" "$PS"
pv bad-not-after-as-a-token 'dromas-pass address="%s", rank="%s", not_after=%s, signature="%s"' "$A" "$SA" "$PT" "$PS" # ":" is not a token's
pv bad-a-space-in-the-signature 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s %s"' "$A" "$SA" "$PT" "${PS:0:8}" "${PS:8}"
pv bad-the-address-in-capitals 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"' "$(tr a-z A-Z <<< "$A")" "$SA" "$PT" "$PS"
pv bad-a-semicolon-between-parameters 'dromas-pass address="%s"; rank="%s"; not_after="%s"; signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-a-line-feed-at-the-end 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"\n' "$A" "$SA" "$PT" "$PS"
pv bad-a-quoted-name 'dromas-pass "address"="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-no-equals-sign 'dromas-pass address "%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-a-value-neither-a-token-nor-quoted 'dromas-pass address=@%s, rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-a-control-character-in-a-quoted-value 'dromas-pass address="\001%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" "$PT" "$PS"
pv bad-an-address-a-character-short 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"' "${A:0:78}" "$SA" "$PT" "$PS"
pv bad-not-after-not-a-time 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"' "$A" "$SA" 2026-13-10T00:10:00Z "$PS" # month 13, quoted, so it is read to its form
pv bad-the-signature-with-padding-bits-set 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%sLR=="' "$A" "$SA" "$PT" "${PS:0:${#PS}-4}" # the pattern's, and no writer's: "LQ==" is that byte (RFC 4648 §3.5)
# The longest a value may be (§8: the form a client writes with a rank of 16 digits and a signature of 4,627 bytes,
# ML-DSA-87's), made so with empty list elements, one for each digit A's rank is shorter than 16, and a byte longer.
printf -v PC '%*s' $(( 16 - ${#SA} )) ''
pv ok-as-long-as-a-pass-can-be 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"%s' "$A" "$SA" "$PT" "$PS" "${PC// /,}"
pv bad-a-byte-longer-than-a-pass-can-be 'dromas-pass address="%s", rank="%s", not_after="%s", signature="%s"%s,' "$A" "$SA" "$PT" "$PS" "${PC// /,}"

# Certificates every implementation must refuse for mailbox A at ./now, each with a signature made by its working key
# over the statement beside it (.txt), which names that certificate's serial as its signer's rank: the signature
# itself is good and its rank is its signer's, and the certificate is not. Each is cert/<name>.cert, its statement,
# and cert/<name>.cert.sig, the signature on it.
badcert() { # <name> <signing key> <working key> <statement text>
  local name=$1 by=$2 key=$3 serial; printf '%s' "$4" > "cert/$name.cert"
  sign "$by" < "cert/$name.cert" > "cert/$name.cert.sig"
  serial=$(sed -n 3p "cert/$name.cert" | tr -d '\r')
  statement "$A" "$serial" 1 "$(cat input/a-1.pq)" "$NOT_AFTER" > "cert/$name.txt"
  sign "$key" < "cert/$name.txt" > "cert/$name.sig"
}
good() { certst "${1:-$A}" "${2:-$SA}" ${3:-$V_OK} "${4:-a-work}"; } # [address] [serial] ["after before"] [working key] → a statement every check passes
badcert ok-begins-now a a-work "$(good "$A" "$SA" "$V_BEGINS_NOW")
"
badcert bad-another-tag a a-work "$(good | sed 1s/v1/v2/)
"
badcert bad-principal-another-mailbox a a-work "$(good "$B")
"
badcert bad-serial-zero a a-work "$(good "$A" 0)
"
badcert bad-serial-above-2-53 a a-work "$(good "$A" 9007199254740992)
"
badcert bad-serial-leading-zero a a-work "$(good "$A" "0$SA")
"
badcert bad-signed-by-b b a-work "$(good)
"
badcert bad-certifies-the-identity a a "$(good "$A" "$SA" "$V_OK" a)
"      # A's identity key as the working key: the identity's own signature then reads as a certificate's
badcert bad-revoked a a-work "$(good "$A" "$THROUGH")
"      # good in every way, and at the serial A's revocation of certificates runs through
badcert bad-ended a a-work "$(good "$A" "$SA" "$V_ENDED")
"
badcert bad-not-begun a a-work "$(good "$A" "$SA" "$V_NOT_BEGUN")
"
badcert bad-runs-longer-than-the-maximum a a-work "$(good "$A" "$SA" "$V_LONG")
"      # a second longer than 45 days and the hour
badcert bad-crlf a a-work "$(good | sed 's/$/\r/')
"
badcert bad-no-final-newline a a-work "$(good)"
badcert bad-a-seventh-line a a-work "$(good)

"
badcert bad-valid-after-not-a-time a a-work "$(good "$A" "$SA" "2026-10-09T23:00:00+00:00 2026-11-24T00:00:00Z")
"
badcert bad-working-key-not-in-one-encoding a a-work "$(good | sed '6s/$/=/')
"
# A working key of another type, ML-DSA-65: no client verifies its signature, so the statement beside it is signed by it.
badcert bad-working-key-of-another-type a other-65 "$(good "$A" "$SA" "$V_OK" other-65)
"
# A good certificate, its signature with a bit flipped.
badcert bad-signature-flipped a a-work "$(good)
"
flip < cert/bad-signature-flipped.cert.sig > "$KEYS/f" && cat "$KEYS/f" > cert/bad-signature-flipped.cert.sig

# Prekey statements of mailbox A. bad-*: signature or format must be refused. expired-*: valid, but
# expired at ./now, so a sender must not encrypt to it. longest: valid, and the longest a server
# takes, an hour past the 8 days a client asks for. too-long: a second past that, so valid and not
# expired, but a server must refuse to publish it. Each is signed by A's working key under A's certificate,
# prekey/<name>.cert beside it, unless its name says otherwise; signed-by-the-identity is A's identity's own, rank 0,
# with no certificate, which A's revocation of certificates does not cover: valid, and below every statement of A's
# under a certificate.
PQ=$(cat input/a-1.pq)
under() { cp a/work.cert "prekey/$1.cert"; cp a/work.cert.sig "prekey/$1.cert.sig"; } # <name>: the certificate beside it, A's
bad() { local name=$1; shift; printf "$@" > "prekey/$name.txt"; sign a-work < "prekey/$name.txt" > "prekey/$name.txt.sig"; under "$name"; }
cp a/prekey-1.txt prekey/bad-signature-over-another-statement.txt; cp a/pass.sig prekey/bad-signature-over-another-statement.txt.sig; under bad-signature-over-another-statement
cp a/prekey-1.txt prekey/bad-signed-by-b.txt; sign b-work < a/prekey-1.txt > prekey/bad-signed-by-b.txt.sig; cp b/work.cert prekey/bad-signed-by-b.cert; cp b/work.cert.sig prekey/bad-signed-by-b.cert.sig
statement "$A" 0 1 "$PQ" "$NOT_AFTER" > prekey/signed-by-the-identity.txt; sign a < prekey/signed-by-the-identity.txt > prekey/signed-by-the-identity.txt.sig
cp a/prekey-1.txt prekey/bad-signed-by-a-working-key-with-no-certificate.txt; sign a-work < a/prekey-1.txt > prekey/bad-signed-by-a-working-key-with-no-certificate.txt.sig
# A statement may outlive the certificate it is signed under, whose end a sender reads apart: this one's certificate,
# a later one of A's second working key, ends in 5 days.
cert prekey/outlives-its-certificate a "$A" $((SA + 1)) $V_SHORT a-work-2
statement "$A" $((SA + 1)) 1 "$PQ" "$NOT_AFTER" > prekey/outlives-its-certificate.txt; sign a-work-2 < prekey/outlives-its-certificate.txt > prekey/outlives-its-certificate.txt.sig
# B's own statement, signed under its own certificate: valid for B, whose certificates nothing revokes.
statement "$B" "$SA" 1 "$(cat input/b-1.pq)" "$NOT_AFTER" > prekey/b-signed-under-its-certificate.txt; sign b-work < prekey/b-signed-under-its-certificate.txt > prekey/b-signed-under-its-certificate.txt.sig
cp b/work.cert prekey/b-signed-under-its-certificate.cert; cp b/work.cert.sig prekey/b-signed-under-its-certificate.cert.sig
bad bad-names-another-mailbox 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$B" "$SA" "$PQ" "$NOT_AFTER"
bad bad-serial-zero 'dromas-prekey-v1\n%s\n%s\n0\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-serial-leading-zero 'dromas-prekey-v1\n%s\n%s\n01\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-serial-19-digits 'dromas-prekey-v1\n%s\n%s\n1000000000000000000\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-serial-above-2-53 'dromas-prekey-v1\n%s\n%s\n9007199254740992\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER" # an answer names a serial as a JSON number, and 2^53 - 1 is the most one holds exactly
bad bad-serial-negative 'dromas-prekey-v1\n%s\n%s\n-1\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-never 'dromas-prekey-v1\n%s\n%s\n1\n%s\nnever\n' "$A" "$SA" "$PQ"
bad bad-time-lowercase-z 'dromas-prekey-v1\n%s\n%s\n1\n%s\n2026-10-17T00:00:00z\n' "$A" "$SA" "$PQ"
bad bad-time-fraction 'dromas-prekey-v1\n%s\n%s\n1\n%s\n2026-10-17T00:00:00.5Z\n' "$A" "$SA" "$PQ"
bad bad-time-offset 'dromas-prekey-v1\n%s\n%s\n1\n%s\n2026-10-17T00:00:00+00:00\n' "$A" "$SA" "$PQ"
bad bad-tag 'dromas-prekey-v2\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-address-uppercase 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$(printf '%s' "$A" | tr a-z A-Z)" "$SA" "$PQ" "$NOT_AFTER"
bad bad-five-lines 'dromas-prekey-v1\n%s\n%s\n1\n%s\n' "$A" "$SA" "$PQ"
bad bad-seven-lines 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
# The rank line (PROTOCOL.md §5.2, §6). A statement's rank names its signer, and any other makes it invalid: too high,
# too low, a certificate's by the identity, 0 under a certificate. No rank at all is the line missing. A rank of another
# form is one its signer holds but for its form, so the form is all that refuses each: a leading zero under the
# certificate of that number, and 0 written twice by the identity.
bad bad-rank-too-high 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" $((SA + 1)) "$PQ" "$NOT_AFTER"
bad bad-rank-too-low 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" $((SA - 1)) "$PQ" "$NOT_AFTER"
bad bad-rank-0-under-a-certificate 'dromas-prekey-v1\n%s\n0\n1\n%s\n%s\n' "$A" "$PQ" "$NOT_AFTER"
bad bad-rank-missing 'dromas-prekey-v1\n%s\n1\n%s\n%s\n' "$A" "$PQ" "$NOT_AFTER"
bad bad-rank-leading-zero 'dromas-prekey-v1\n%s\n0%s\n1\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
statement "$A" "$SA" 1 "$PQ" "$NOT_AFTER" > prekey/bad-rank-a-certificate-s-by-the-identity.txt; sign a < prekey/bad-rank-a-certificate-s-by-the-identity.txt > prekey/bad-rank-a-certificate-s-by-the-identity.txt.sig
statement "$A" 00 1 "$PQ" "$NOT_AFTER" > prekey/bad-rank-0-written-twice.txt; sign a < prekey/bad-rank-0-written-twice.txt > prekey/bad-rank-0-written-twice.txt.sig
# a/prekey-1.txt, signed under A's certificate, shown under a later certificate of the same working key: its
# signature is good under what it carries, and the rank it names is all that refuses it. Without that line an older
# statement stands above a sender's floor.
cert prekey/bad-rank-under-another-certificate a "$A" $((SA + 2)) $V_OK a-work
cp a/prekey-1.txt prekey/bad-rank-under-another-certificate.txt; cp a/prekey-1.txt.sig prekey/bad-rank-under-another-certificate.txt.sig
bad bad-crlf 'dromas-prekey-v1\r\n%s\r\n%s\r\n1\r\n%s\r\n%s\r\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-no-final-newline 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s' "$A" "$SA" "$PQ" "$NOT_AFTER"
# A NUL in each line, which a reader that takes a line through a shell variable drops; and a serial with a digit that is not
# ASCII (U+0661), which [0-9] takes in some locales.
bad bad-nul-in-the-tag 'dromas-prekey-v1\x00\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-nul-in-the-address 'dromas-prekey-v1\n%s\x00%s\n%s\n1\n%s\n%s\n' "${A:0:32}" "${A:32}" "$SA" "$PQ" "$NOT_AFTER"
bad bad-nul-in-the-rank 'dromas-prekey-v1\n%s\n1791\x00590400\n1\n%s\n%s\n' "$A" "$PQ" "$NOT_AFTER"
bad bad-nul-in-the-serial 'dromas-prekey-v1\n%s\n%s\n1\x002\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-nul-in-the-recipient 'dromas-prekey-v1\n%s\n%s\n1\n%s\x00%s\n%s\n' "$A" "$SA" "${PQ:0:16}" "${PQ:16}" "$NOT_AFTER"
bad bad-nul-in-not-after 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\x00%s\n' "$A" "$SA" "$PQ" "${NOT_AFTER:0:10}" "${NOT_AFTER:10}"
bad bad-serial-a-digit-not-ascii 'dromas-prekey-v1\n%s\n%s\n1\xd9\xa1\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOT_AFTER"
bad bad-recipient-uppercase-pq 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$(printf '%s' "$PQ" | tr a-z A-Z)" "$NOT_AFTER"
bad bad-recipient-not-age 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$(b64 < a/identity.doc | head -c 60)" "$NOT_AFTER"
bad bad-recipient-small-order-pq 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$(cat input/small-order.pq)" "$NOT_AFTER"
bad expired 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$PQ" "$NOW"
bad longest 'dromas-prekey-v1\n%s\n%s\n1\n%s\n2026-10-18T01:00:00Z\n' "$A" "$SA" "$PQ"
bad too-long 'dromas-prekey-v1\n%s\n%s\n1\n%s\n2026-10-18T01:00:01Z\n' "$A" "$SA" "$PQ"
# A well-formed age recipient of a type nobody defines, so no client has it: RFC 7748 §6.1's published X25519 test key
# (Alice's public key) under the human-readable part age1nosuchtype. Good in every other way, so a sender refuses it as
# unsupported_prekey_type, never as a statement that does not verify.
[ "$(bech32 age b77249f1180299c3eb1399abb0cced137e6923bf34ce8b2d8d50c374feafa915)" = "$(cat input/other.x25519)" ] || { echo "bech32 does not write input/other.x25519's key as age wrote it" >&2; exit 1; }
bad unsupported-type 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$(bech32 age1nosuchtype 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a)" "$NOT_AFTER"
# And the same for an age recipient of a type that is no prekey's, X25519's, as age wrote it (its secret key discarded).
bad unsupported-type-x25519 'dromas-prekey-v1\n%s\n%s\n1\n%s\n%s\n' "$A" "$SA" "$(cat input/other.x25519)" "$NOT_AFTER"

# Envelopes, judged as a message whose signature by A verified, received by mailbox B, at ./now.
case_env() { local name=$1; shift; printf "$@" > "envelope/$name.json"; }
H='"v":1,"from":"%s","to":"%s"'
case_env accept-minimal "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env accept-every-field "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"subject\":\"hi\",\"in_reply_to\":\"$MSG_ID\",\"supersedes\":\"$MSG_ID\",\"identity\":\"$(b64 < a/identity.doc)\"}" "$A" "$B"
case_env accept-json-body "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":{\"task\":\"ping\",\"n\":1}}" "$A" "$B"
case_env accept-null-body "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":null}" "$A" "$B"
case_env accept-unknown-field "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"later\":true}" "$A" "$B"
# U+2028 and U+2029 raw, as a sender's JSON may leave them (Go's writer escapes them, and need not): a reader takes them as any
# other character, in a string body, and in a body's member name and value and the subject.
case_env accept-line-separators-raw-in-a-string-body "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"a\xe2\x80\xa8b\xe2\x80\xa9c\"}" "$A" "$B"
case_env accept-line-separators-raw-in-a-member "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":{\"a\xe2\x80\xa8b\":\"c\xe2\x80\xa9d\"},\"subject\":\"e\xe2\x80\xa8f\"}" "$A" "$B"
case_env accept-7-days-old "{$H,\"sent_at\":\"2026-10-03T00:00:00Z\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-7-days-and-1s-old "{$H,\"sent_at\":\"2026-10-02T23:59:59Z\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env accept-1-hour-ahead "{$H,\"sent_at\":\"2026-10-10T01:00:00Z\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-1-hour-and-1s-ahead "{$H,\"sent_at\":\"2026-10-10T01:00:01Z\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-from-not-signer "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$B" "$B"
case_env refuse-to-another-mailbox "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$A"
case_env refuse-from-uppercase "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$(printf '%s' "$A" | tr a-z A-Z)" "$B"
case_env refuse-version-2 "{\"v\":2,\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-no-version "{\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-no-body "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\"}" "$A" "$B"
case_env refuse-no-msg-id "{$H,\"sent_at\":\"$NOW\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-msg-id-uppercase "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$(printf '%s' "$MSG_ID" | tr a-f A-F)\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-msg-id-grouped-wrongly "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"${MSG_ID:0:8}${MSG_ID:9:1}-${MSG_ID:10}\",\"body\":\"hello\"}" "$A" "$B" # 36 characters and four hyphens, the first a place late
case_env refuse-sent-at-malformed "{$H,\"sent_at\":\"2026-10-10 00:00:00\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-not-json "not json"
case_env refuse-msg-id-newline "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\\\\n\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-subject-number "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"subject\":5}" "$A" "$B"
case_env refuse-sent-at-second-60 "{$H,\"sent_at\":\"2026-10-09T23:59:60Z\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
# group (PROTOCOL.md §9.1): every member's address, from and to among them, as a sender writes it, sorted, each once; a reader
# sorts and takes each once, and reads a group that lacks from or to, an empty or one-entry one among them, as none.
C=$({ printf 'dromas-identity-v1\n'; spki "$KEYS/other-65.pem"; } | address) # a third address: a group's member is any address
G=$(printf '%s\n' "$A" "$B" "$C" | LC_ALL=C sort | sed 's/.*/"&"/' | paste -sd, -)
case_env accept-group "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[$G]}" "$A" "$B"
case_env accept-group-unsorted-with-a-duplicate "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[\"$C\",\"$B\",\"$A\",\"$B\"]}" "$A" "$B"
case_env accept-group-without-the-sender "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[\"$B\",\"$C\"]}" "$A" "$B"
case_env accept-group-empty "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[]}" "$A" "$B"
case_env accept-group-of-one "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[\"$A\"]}" "$A" "$B"
case_env accept-group-null "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":null}" "$A" "$B"
case_env refuse-group-not-an-array "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":\"$A\"}" "$A" "$B"
case_env refuse-group-member-not-an-address "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[\"$A\",\"$B\",5]}" "$A" "$B"
case_env refuse-group-member-null "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"group\":[\"$A\",\"$B\",null]}" "$A" "$B" # null stands for a member left out, never for an address inside one
# Parser differentials: every reader must take the same values from one envelope.
case_env accept-case-variant-key "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"benign\",\"BODY\":\"evil\"}" "$A" "$B"
case_env refuse-version-string "{\"v\":\"1\",\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-to-uppercase "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$(printf '%s' "$B" | tr a-z A-Z)"
case_env refuse-from-null "{\"v\":1,\"from\":null,\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$B" # null is a member left out: it names no sender
case_env refuse-no-to "{\"v\":1,\"from\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" # no to names no recipient, as a null from names no sender
case_env refuse-to-null "{\"v\":1,\"from\":\"%s\",\"to\":null,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" # null is a member left out: it names no recipient
# v is an integer member, written in digits alone (PROTOCOL.md §3.3). jq gives back 1e0 as 1, so the script takes that one: how jq reads a number, a difference that guards none of the five (AGENTS.md § The shell client).
case_env refuse-version-written-with-a-fraction "{\"v\":1.0,\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-version-written-with-an-exponent "{\"v\":1e0,\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-version-a-decimal-just-above-1 "{\"v\":1.00000000000000001,\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-nul-after-the-version "{\"v\":1\\0,\"from\":\"%s\",\"to\":\"%s\",\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}\n" "$A" "$B" # jq ends a number at a NUL and drops it
case_env refuse-sent-at-ending-in-a-line-feed "{$H,\"sent_at\":\"$NOW\\\\n\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-sent-at-ending-in-a-nul "{$H,\"sent_at\":\"$NOW\\\\u0000\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"
case_env refuse-duplicate-key "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\",\"from\":\"%s\"}" "$B" "$B" "$A"
case_env refuse-two-objects "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}{}" "$A" "$B"
case_env refuse-not-utf8 "{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"\xff\xfe\"}" "$A" "$B"
# The envelope is a JSON text as PROTOCOL.md §3.3 reads one, the sender's body in it included (json/ has each rule alone).
E="{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":"
case_env accept-body-nested-to-32 "$E$(printf '%.0s[' $(seq 31))$(printf '%.0s]' $(seq 31))}" "$A" "$B"
case_env refuse-body-nested-to-33 "$E$(printf '%.0s[' $(seq 32))$(printf '%.0s]' $(seq 32))}" "$A" "$B"
case_env refuse-key-twice-in-the-body "$E{\"x\":1,\"x\":2}}" "$A" "$B"
case_env refuse-nan-in-the-body "${E}NaN}" "$A" "$B"
case_env refuse-leading-zero-in-the-body "$E[01]}" "$A" "$B"
case_env refuse-number-past-binary64-in-the-body "$E{\"n\":1e400}}" "$A" "$B"
case_env accept-body-jq-spells-otherwise "$E{\"n\":1e5,\"s\":\"a\\\\/b \\\\u00e9\"}}" "$A" "$B" # the same value, which the script delivers in jq's spelling: a difference that guards none of the five (AGENTS.md § The shell client)
case_env accept-body-more-precise-than-binary64 "$E{\"b\":{\"z\":1,\"a\":2},\"n\":9007199254740993,\"m\":-0}}" "$A" "$B" # delivered as it is: a number binary64 does not hold exactly, a zero's sign, members in the order given
case_env refuse-noncharacter-in-the-body "$E\"\\\\uffff\"}" "$A" "$B"
case_env refuse-above-u10ffff-in-the-body "$E\"\xf4\x90\x80\x80\"}" "$A" "$B"
case_env refuse-byte-order-mark "\xef\xbb\xbf{$H,\"sent_at\":\"$NOW\",\"msg_id\":\"$MSG_ID\",\"body\":\"hello\"}" "$A" "$B"

# A message from A to B. What is encrypted is three parts: the envelope as one line, the signature over that line, raw,
# and padding (PROTOCOL.md §9.2). The line carries A's identity document and the certificate it is signed under, and the
# signature is by A's working key.
ID_A=$(b64 < a/identity.doc); ID_B=$(b64 < b/identity.doc); CERT_A=$(b64 < a/work.cert); CERT_A_SIG=$(b64 < a/work.cert.sig)
line() { printf '{"v":1,"from":"%s","to":"%s","sent_at":"%s","msg_id":"%s","identity":"%s"%s,"body":"hello"}\n' "$1" "$2" "$NOW" "$MSG_ID" "$3" "${4:+,\"certificate\":\"$4\",\"certificate_signature\":\"$5\"}"; } # <from> <to> <identity, base64> [<certificate> <its signature>, base64]
# Padding makes the age file a whole number of blocks (PROTOCOL.md §9.3), each the smallest power of two of 1 KiB or more
# that is at least a sixteenth of the file. To a post-quantum key a file of one chunk is its plaintext and 1,659 bytes more.
padded() { local s=$1 b=1024; while (( 16 * b < s )); do b=$((b * 2)); done; echo $(( (s + b - 1) / b * b )); } # <size> → its size padded
line "$A" "$B" "$ID_A" "$CERT_A" "$CERT_A_SIG" > message/a-to-b.line
sign a-work < message/a-to-b.line > message/a-to-b.sig
n=$(( $(wc -c < message/a-to-b.line) + $(wc -c < message/a-to-b.sig) ))
SEALED=$(padded $((1659 + n)))
{ cat message/a-to-b.line message/a-to-b.sig; head -c $((SEALED - 1659 - n)) /dev/zero | tr '\0' .; } > message/a-to-b.plain
[ -e message/a-to-b.age ] || age -r "$(cat input/b-1.pq)" -o message/a-to-b.age < message/a-to-b.plain
[ "$(wc -c < message/a-to-b.age)" -eq "$SEALED" ] || { echo "message/a-to-b.age is not the $SEALED bytes its padding was made for" >&2; exit 1; }
age -d -i input/b-1.pq.key message/a-to-b.age | cmp -s - message/a-to-b.plain || { echo "message/a-to-b.age does not decrypt to its .plain with input/b-1.pq.key" >&2; exit 1; }

# What mailbox B decrypts, judged at ./now: accept-* are delivered, refuse-* are not.
GOOD_LINE=message/a-to-b.line GOOD_SIG=message/a-to-b.sig
cat "$GOOD_LINE" "$GOOD_SIG" > plain/accept-no-padding.txt
cp message/a-to-b.plain plain/accept-padded.txt
{ cat "$GOOD_LINE" "$GOOD_SIG"; cat "$GOOD_LINE"; sign b < "$GOOD_LINE"; echo "nothing after the signature is read"; } > plain/accept-anything-after-the-signature.txt
L=$(mktemp "$KEYS/l.XXXXXX")
refuse() { # <name> <line file> <key>: the line, then the key's signature over it
  { cat "$2"; sign "$3" < "$2"; } > "plain/$1.txt"
}
printf '{"v":1,"from":"%s","to":"%s","sent_at":"%s","msg_id":"%s","identity":"%s","certificate":"%s","certificate_signature":"%s","body":{"task":"ping"},"subject":"hi","in_reply_to":"%s","supersedes":"%s","later":true}\n' "$A" "$B" "$NOW" "$MSG_ID" "$ID_A" "$CERT_A" "$CERT_A_SIG" "$MSG_ID" "$MSG_ID" > "$L"; refuse accept-every-field "$L" a-work
printf '{"v":1,"from":"%s","to":"%s","sent_at":"%s","msg_id":"%s","identity":"%s","certificate":"%s","certificate_signature":"%s","body":{"b":{"z":1,"a":2},"n":9007199254740993,"m":-0}}\n' "$A" "$B" "$NOW" "$MSG_ID" "$ID_A" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse accept-body-more-precise-than-binary64 "$L" a-work # delivered as it is (envelope/accept-body-more-precise-than-binary64)
# The signer.
line "$A" "$B" "$ID_A" > "$L"; refuse accept-signed-by-the-identity "$L" a      # rank 0, which A's revocation of certificates does not cover
line "$B" "$B" "$ID_B" "$(b64 < b/work.cert)" "$(b64 < b/work.cert.sig)" > "$L"; refuse accept-b-to-itself-under-its-certificate "$L" b-work      # B's, whose certificates nothing revokes
line "$A" "$B" "$ID_A" "$(b64 < cert/bad-revoked.cert)" "$(b64 < cert/bad-revoked.cert.sig)" > "$L"; refuse refuse-certificate-revoked "$L" a-work
line "$A" "$B" "$ID_A" "$(b64 < cert/bad-ended.cert)" "$(b64 < cert/bad-ended.cert.sig)" > "$L"; refuse refuse-certificate-ended "$L" a-work
line "$A" "$B" "$ID_A" "$(b64 < cert/bad-certifies-the-identity.cert)" "$(b64 < cert/bad-certifies-the-identity.cert.sig)" > "$L"; refuse refuse-certificate-of-the-identity-key "$L" a      # the identity's own signature, under a certificate of its own key above A's revocation of certificates
line "$A" "$B" "$ID_A" "$(b64 < cert/bad-working-key-of-another-type.cert)" "$(b64 < cert/bad-working-key-of-another-type.cert.sig)" > "$L"; refuse refuse-working-key-of-another-type "$L" other-65      # unsupported_key_type, before the signature, whose length is ML-DSA-65's
line "$A" "$B" "$ID_A" "$CERT_A" "" > "$L"; refuse refuse-certificate-without-its-signature "$L" a-work
line "$A" "$B" "$ID_A" "$CERT_A" "$CERT_A_SIG" | sed 's/"certificate":"[^"]*",//' > "$L"; refuse refuse-certificate-signature-without-its-certificate "$L" a      # the identity's own signature: only the rule that the two come together refuses it
line "$A" "$B" "$ID_A" > "$L"; refuse refuse-signed-by-a-working-key-with-no-certificate "$L" a-work
sed 's/"body":"hello"/"body":"hellp"/' "$GOOD_LINE" > "$L"; cat "$L" "$GOOD_SIG" > plain/refuse-line-changed-after-signing.txt
{ cat "$GOOD_LINE"; flip < "$GOOD_SIG"; } > plain/refuse-signature-flipped.txt
mkdir -p mldsa/identity
# Documents a reader refuses: two of another type (another ML-DSA parameter set), the rest malformed.
for n in 65 44; do
  [ -e "$KEYS/other-$n.pem" ] || mlkey "mldsa/input/other.ml-dsa-$n" "ML-DSA-$n" "$KEYS/other-$n.pem"
  { printf 'dromas-identity-v1\n'; spki "$KEYS/other-$n.pem"; } > "mldsa/identity/unsupported-ml-dsa-$n.doc"
done
head -c -1 a/identity.doc > mldsa/identity/truncated.doc
{ cat a/identity.doc; printf '\0'; } > mldsa/identity/trailing-byte.doc
spki "$KEYS/a.pem" > mldsa/identity/no-tag.doc
{ printf 'dromas-identity-v2\n'; spki "$KEYS/a.pem"; } > mldsa/identity/wrong-tag.doc
{ printf 'dromas-identity-v1\r\n'; spki "$KEYS/a.pem"; } > mldsa/identity/crlf.doc
{ printf 'dromas-identity-v1\n'; openssl pkey -in "$KEYS/a.pem" -pubout; } > mldsa/identity/pem.doc # PEM, openssl's default, for DER
# id-ml-dsa-87 with NULL parameters, which RFC 9881 §2 says MUST be absent: each length two longer.
{ printf 'dromas-identity-v1\n'; bin 30820a34300d06096086480165030403130500; spki "$KEYS/a.pem" | tail -c +18; } > mldsa/identity/parameters-null.doc
# The key's BIT STRING claiming one unused bit, which A's key, its last byte even, leaves a valid DER BIT STRING.
{ printf 'dromas-identity-v1\n'; spki "$KEYS/a.pem" | head -c 21; printf '\1'; spki "$KEYS/a.pem" | tail -c +23; } > mldsa/identity/unused-bits.doc
# Where other-spki ends (PROTOCOL.md §4.1). ML-DSA-65's SubjectPublicKeyInfo with an element after its key, and with
# one after its parameters: each length longer by what it holds, malformed. Its parameters a BOOLEAN in BER, whose
# contents only its algorithm defines: another type. id-ml-dsa-87 with its arc 840 in a byte too many, which is not
# DER: malformed. An OID whose last arc is 2^64, ten bytes: another type, whatever the size of its arcs.
O65=$(spki "$KEYS/other-65.pem" | hex) # 3082 and its length, then the AlgorithmIdentifier 300b0609 and the OID's 9 bytes, then the BIT STRING
L65=$((16#${O65:4:4}))
{ printf 'dromas-identity-v1\n'; bin "3082$(printf %04x $((L65 + 2)))${O65:8}0500"; } > mldsa/identity/element-after-the-key-of-another-type.doc
{ printf 'dromas-identity-v1\n'; bin "3082$(printf %04x $((L65 + 4)))300f${O65:12:22}05000500${O65:34}"; } > mldsa/identity/element-after-the-parameters-of-another-type.doc
{ printf 'dromas-identity-v1\n'; bin "3082$(printf %04x $((L65 + 3)))300e${O65:12:22}010101${O65:34}"; } > mldsa/identity/unsupported-parameters-not-der.doc
{ printf 'dromas-identity-v1\n'; bin 30820a33300c060a60808648016503040313; spki "$KEYS/a.pem" | tail -c +18; } > mldsa/identity/oid-not-der.doc
{ printf 'dromas-identity-v1\n'; bin 30820a3b30140612608648016503040382808080808080808000; spki "$KEYS/a.pem" | tail -c +18; } > mldsa/identity/unsupported-oid-arc-2-64.doc
# A sender of a key type nobody here verifies: refused so if the document is the sender's, and as sender_mismatch if it
# is not.
OTHER_DOC=mldsa/identity/unsupported-ml-dsa-65.doc
line "$(address < "$OTHER_DOC")" "$B" "$(b64 < "$OTHER_DOC")" > "$L"; refuse refuse-unsupported-key-type "$L" other-65
line "$A" "$B" "$(b64 < "$OTHER_DOC")" > "$L"; refuse refuse-from-is-not-the-identity-of-an-unknown-type "$L" other-65
# Who it is from. The first is the forgery an identity member invites: A's document beside a certificate that B's
# identity signed. The signature is good and the certificate is B's own.
line "$A" "$B" "$ID_A" "$(b64 < b/work.cert)" "$(b64 < b/work.cert.sig)" > "$L"; refuse refuse-another-mailbox-s-certificate "$L" b-work
line "$B" "$B" "$ID_A" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-from-is-not-the-identity "$L" a-work
printf '{"v":1,"from":"%s","to":"%s","sent_at":"%s","msg_id":"%s","certificate":"%s","certificate_signature":"%s","body":"hello"}\n' "$A" "$B" "$NOW" "$MSG_ID" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-no-identity "$L" a-work
line "$A" "$B" "not base64" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-identity-not-base64 "$L" a-work
line "$A" "$B" "$ID_A\\n" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-identity-ending-in-a-line-feed "$L" a-work # a JSON escape: the document's base64 and a line feed
line "$A" "$B" "$ID_A\\u0000" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-identity-ending-in-a-nul "$L" a-work
printf '{"v":1,"from":null,"to":"%s","sent_at":"%s","msg_id":"%s","identity":"%s","certificate":"%s","certificate_signature":"%s","body":"hello"}\n' "$B" "$NOW" "$MSG_ID" "$ID_A" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-from-null "$L" a-work # null is a member left out: it names no sender
line "$(address < mldsa/identity/truncated.doc)" "$B" "$(b64 < mldsa/identity/truncated.doc)" > "$L"; refuse refuse-identity-truncated "$L" a      # A's document with its last byte cut: no document
# Check 4 judges the document and from before the certificate and its signature, so each of these is refused for its
# identity, beside a certificate whose signature is empty.
line "$(address < mldsa/identity/truncated.doc)" "$B" "$(b64 < mldsa/identity/truncated.doc)" "$CERT_A" "" > "$L"; refuse refuse-identity-truncated-beside-a-certificate-without-its-signature "$L" a-work
line "$B" "$B" "$ID_A" "$CERT_A" "" > "$L"; refuse refuse-from-is-not-the-identity-beside-a-certificate-without-its-signature "$L" a-work
line "$(address < mldsa/identity/parameters-null.doc)" "$B" "$(b64 < mldsa/identity/parameters-null.doc)" > "$L"; refuse refuse-identity-with-null-parameters "$L" a
line "$A" "$A" "$ID_A" "$CERT_A" "$CERT_A_SIG" > "$L"; refuse refuse-to-another-mailbox "$L" a-work
# The layout. Each part has one place, and nothing is searched for.
head -c -1 "$GOOD_LINE" > plain/refuse-no-line-feed.txt
cp "$GOOD_LINE" plain/refuse-no-signature.txt
{ cat "$GOOD_LINE"; head -c -1 "$GOOD_SIG"; } > plain/refuse-signature-a-byte-short.txt
{ cat "$GOOD_LINE"; echo; cat "$GOOD_SIG"; } > plain/refuse-blank-line-before-the-signature.txt
cat "$GOOD_SIG" "$GOOD_LINE" > plain/refuse-signature-first.txt
printf '{\n"v":1,"from":"%s","to":"%s","sent_at":"%s","msg_id":"%s","identity":"%s","body":"hello"}\n' "$A" "$B" "$NOW" "$MSG_ID" "$ID_A" > "$L"; refuse refuse-envelope-on-two-lines "$L" a
rm -f "$L"

# JSON texts as every reader takes one (PROTOCOL.md §3.3): ok-* are taken and bad-* refused, by the server, the Go client
# and the script alike, whatever they hold. Each breaks one rule, or none.
mkdir -p json
jt() { local name=$1; shift; printf "$@" > "json/$name.json"; } # <name> <printf format…>: \\ in the format is one backslash in the text
deep() { printf '{"a":'; printf '%.0s[' $(seq "$1"); printf '%.0s]' $(seq "$1"); printf '}'; } # an object holding arrays nested <n> deep inside it
jt ok-object '{"a":1}\n'
jt ok-empty '{}'
jt ok-whitespace '{ "a" :\t[ 1 ,\r\n 2 ] }\n'
jt ok-numbers '{"a":[0,-0,1.5,-1e10,1E+2,0.5e-3,9007199254740993]}' # outside a member the protocol defines, any JSON number a binary64 holds
jt ok-number-the-largest-binary64 '{"a":[1.7976931348623157e308,-1.7976931348623157e308]}'
jt ok-number-rounds-down-to-the-largest-binary64 '{"a":1.7976931348623158e308}' # past the largest binary64, below the midpoint: read as the largest
jt ok-number-too-small-for-binary64 '{"a":[1e-400,2e-324]}' # a binary64 reader reads each as zero
jt bad-number-past-binary64 '{"a":1e400}' # RFC 7493 §2.2's own example
jt bad-number-just-past-binary64 '{"a":1.797693134862315808e308}' # jq reads it through 17 digits, as the largest binary64: how jq reads a number, a difference that guards none of the five (AGENTS.md § The shell client)
jt bad-number-just-past-binary64-in-18-digits '{"a":1.79769313486231581e308}' # the same
jt bad-number-just-past-binary64-negative '{"a":-1.797693134862315808e308}' # the same
jt ok-escapes '{"a":"\\u0000\\\\\\"\\/\\b\\f\\n\\r\\t\\u00e9"}'
jt ok-surrogate-pair '{"a":"\\ud83d\\ude00"}'
jt ok-beside-the-noncharacters '{"a":"\xef\xb7\x8f\xef\xb7\xb0\xef\xbf\xbd"}' # U+FDCF, U+FDF0 and U+FFFD
jt ok-same-name-in-two-objects '{"a":{"x":1},"b":[{"x":2}],"x":3}'
jt ok-empty-containers '{"a":{},"b":[]}'
deep 31 > json/ok-nested-32-deep.json
deep 32 > json/bad-nested-33-deep.json
jt bad-byte-order-mark '\xef\xbb\xbf{"a":1}'
jt bad-not-utf8 '{"a":"\xff"}'
jt bad-overlong-utf8 '{"a":"\xc0\xaf"}'
jt bad-surrogate-in-utf8 '{"a":"\xed\xa0\x80"}'
jt bad-above-u10ffff '{"a":"\xf4\x90\x80\x80"}' # glibc's iconv takes it
jt bad-five-byte-utf8 '{"a":"\xf8\x88\x80\x80\x80"}'
jt bad-lone-surrogate-escaped '{"a":"\\ud800"}'
jt bad-lone-low-surrogate-escaped '{"a":"\\udc00"}' # jq reads it as U+FFFD
jt bad-lone-low-surrogate-in-a-name '{"\\udfff":1}'
jt bad-noncharacter '{"a":"\xef\xbf\xbf"}'
jt bad-noncharacter-escaped '{"a":"\\ufdd0"}'
jt bad-noncharacter-plane-16 '{"a":"\\udbff\\udfff"}'
jt bad-noncharacter-in-a-name '{"\\ufffe":1}'
jt bad-control-character '{"a":"\x01"}'
jt bad-unit-separator-in-a-string '{"a":"\x1f"}' # jq 1.7.0 takes it
jt bad-nul-after-a-number '{"a":1\0}\n' # jq ends a number at a NUL and drops it
jt bad-name-twice '{"a":1,"a":2}'
jt bad-name-twice-nested '{"b":[{"x":1,"x":1}]}'
jt bad-name-twice-escaped '{"a":1,"\\u0061":2}'
jt bad-two-values '{}{}'
jt bad-trailing-bracket '{"a":1}]'
jt bad-trailing-brace '{"a":1}}'
jt bad-an-array '[]'
jt bad-a-string '"x"'
jt bad-empty ''
jt bad-nan '{"a":NaN}'
jt bad-nan-lowercase '{"a":nan}'
jt bad-infinity '{"a":-Infinity}'
jt bad-leading-zero '{"a":01}'
jt bad-plus '{"a":+1}'
jt bad-point-first '{"a":.5}'
jt bad-point-last '{"a":1.}'
jt bad-trailing-comma '{"a":1,}'
jt bad-single-quotes "{'a':1}"
jt bad-vertical-tab '{"a":\v1}'

# Whole answers of a server, as each client reads them (PROTOCOL.md §3.3): <kind>-ok-* are taken and <kind>-bad-* are no
# answer, to the Go client and the script alike. A member a client does not know is ignored; one it reads is of its
# type or null, which is as if it were left out; a byte member is base64 in its one encoding.
at() { local name=$1; shift; printf "$@" > "answer/$name.json"; }
REV=$(b64 < a/revoke.sig); RC=$(b64 < revoked/ok-through-4.txt); RCS=$(b64 < revoked/ok-through-4.sig); P1=$(b64 < a/prekey-1.txt); P1S=$(b64 < a/prekey-1.txt.sig); HASH=$(sha256sum < message/a-to-b.age | cut -c1-64)
wrap() { printf '%s' "$1" | fold -w 64 | sed 's/$/\\n/' | tr -d '\n' | sed 's/\\n$//'; } # base64 with a JSON \n escape after each 64 characters
# The answers whose signature member is base64 out of its one encoding take a signature: an ML-DSA-87 signature is
# 4,627 bytes, so its base64 ends in one "=". NOPAD is it without the padding, and LASTBITS it with the lowest of its
# last character's unused bits set.
B64=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
PADDED=$REV; NOPAD=${PADDED%%=*}; p=${PADDED#"$NOPAD"}; c=${NOPAD: -1}; i=${B64%%"$c"*}; LASTBITS=${NOPAD%?}${B64:${#i}+1:1}$p
[ -n "$p" ] && [ $(( ${#i} % (${#p} == 1 ? 4 : 16) )) -eq 0 ] || { echo "a/revoke.sig's base64 has no padding, or its last character a padding bit set" >&2; exit 1; }
at record-ok-revocation-signature '{"identity":"%s","revocation_signature":"%s"}' "$ID_A" "$REV"
at record-ok-null-members '{"identity":"%s","revocation_signature":"%s","revoked_certificates":null,"revoked_certificates_signature":null}' "$ID_A" "$REV"
at record-ok-unknown-member '{"identity":"%s","revocation_signature":"%s","later":[1,{"x":true}]}' "$ID_A" "$REV"
at record-ok-names-in-another-case '{"identity":"%s","revocation_signature":"%s","Revoked_Certificates":"%s","REVOKED_CERTIFICATES_SIGNATURE":"%s"}' "$ID_A" "$REV" "$RC" "$RCS" # members it does not know: no revocation of certificates
at record-ok-empty-object '{}'
at record-bad-empty ''
at record-bad-an-array '[]'
at record-bad-identity-a-number '{"identity":5,"revocation_signature":"%s"}' "$REV"
at record-bad-revocation-signature-unpadded '{"identity":"%s","revocation_signature":"%s"}' "$ID_A" "$NOPAD"
at record-bad-revocation-signature-unused-bits-set '{"identity":"%s","revocation_signature":"%s"}' "$ID_A" "$LASTBITS"
at record-bad-identity-wrapped '{"identity":"%s","revocation_signature":"%s"}' "$(wrap "$ID_A")" "$REV"
at record-bad-identity-twice '{"identity":"%s","identity":"%s","revocation_signature":"%s"}' "$ID_A" "$ID_B" "$REV"
at record-bad-null-after-a-value '{"identity":"%s","revocation_signature":"%s","revocation_signature":null}' "$ID_A" "$REV"
at record-bad-nan-beside-it '{"identity":"%s","revocation_signature":"%s","later":NaN}' "$ID_A" "$REV"
at record-bad-a-second-value '{"identity":"%s","revocation_signature":"%s"}{}' "$ID_A" "$REV"
at record-ok-type '{"type":"revocation_record","identity":"%s","revocation_signature":"%s"}' "$ID_A" "$REV" # a record names its own type
at record-ok-type-null '{"type":null,"identity":"%s","revocation_signature":"%s"}' "$ID_A" "$REV"
at record-bad-type-another '{"type":"revocation","identity":"%s","revocation_signature":"%s"}' "$ID_A" "$REV" # and never another
at record-bad-type-empty '{"type":"","identity":"%s","revocation_signature":"%s"}' "$ID_A" "$REV"
at record-bad-type-a-number '{"type":1,"identity":"%s","revocation_signature":"%s"}' "$ID_A" "$REV"
at mailbox-ok '{"identity":"%s","prekey":"%s","prekey_signature":"%s","certificate":"%s","certificate_signature":"%s"}' "$ID_A" "$P1" "$P1S" "$CERT_A" "$CERT_A_SIG"
at mailbox-ok-an-unknown-member '{"identity":"%s","prekey":"%s","prekey_signature":"%s","certificate":"%s","certificate_signature":"%s","sender_key_types":"ml-dsa-87"}' "$ID_A" "$P1" "$P1S" "$CERT_A" "$CERT_A_SIG"
at mailbox-ok-revoked-certificates '{"identity":"%s","prekey":"%s","prekey_signature":"%s","certificate":"%s","certificate_signature":"%s","revoked_certificates":"%s","revoked_certificates_signature":"%s"}' "$ID_A" "$P1" "$P1S" "$CERT_A" "$CERT_A_SIG" "$RC" "$RCS" # the revocation of its certificates the server holds, beside the mailbox
at mailbox-bad-certificate-a-number '{"identity":"%s","prekey":"%s","prekey_signature":"%s","certificate":5,"certificate_signature":"%s"}' "$ID_A" "$P1" "$P1S" "$CERT_A_SIG"
at mailbox-bad-signature-unpadded '{"identity":"%s","prekey":"%s","prekey_signature":"%s"}' "$ID_A" "$P1" "$NOPAD"
at mailbox-bad-prekey-a-number '{"identity":"%s","prekey":1,"prekey_signature":"%s"}' "$ID_A" "$P1S"
at mailbox-bad-revoked-certificates-a-number '{"identity":"%s","prekey":"%s","prekey_signature":"%s","revoked_certificates":4}' "$ID_A" "$P1" "$P1S"
at list-ok '{"total_count":1,"messages":[{"id":"%s","size":%s,"received_at":"%s","expires_at":"2026-10-16T22:58:00Z"}]}' "$HASH" "$(wc -c < message/a-to-b.age)" "$NOW"
at list-ok-empty '{"total_count":0,"messages":[]}'
at list-bad-total-count-negative '{"total_count":-1,"messages":[]}'
at list-bad-total-count-above-2-53 '{"total_count":9007199254740992,"messages":[]}'
at list-bad-total-count-a-fraction '{"total_count":0.5,"messages":[]}'
at list-bad-total-count-written-with-a-fraction '{"total_count":1.0,"messages":[]}' # an integer member is written as one
at list-bad-total-count-written-with-an-exponent '{"total_count":1e0,"messages":[]}' # jq gives it back as 1, so the script takes it: how jq reads a number, a difference that guards none of the five (AGENTS.md § The shell client)
at list-bad-size-a-string '{"total_count":1,"messages":[{"id":"%s","size":"2048"}]}' "$HASH"
# A size is at most 16 MiB, the largest ciphertext (PROTOCOL.md §11.10, §12.3): a list that gives a larger one is no answer, before anything is fetched
at list-ok-size-the-largest '{"total_count":1,"messages":[{"id":"%s","size":16777216,"received_at":"%s","expires_at":"2026-10-16T22:58:00Z"}]}' "$HASH" "$NOW"
at list-bad-size-past-the-largest '{"total_count":1,"messages":[{"id":"%s","size":16777217,"received_at":"%s","expires_at":"2026-10-16T22:58:00Z"}]}' "$HASH" "$NOW"
at list-bad-messages-an-object '{"total_count":0,"messages":{}}'
at list-bad-id-a-number '{"total_count":1,"messages":[{"id":5,"size":%s}]}' "$(wc -c < message/a-to-b.age)" # the id names what is fetched and acked
at list-bad-id-not-a-message-id '{"total_count":1,"messages":[{"id":"../acl","size":%s}]}' "$(wc -c < message/a-to-b.age)" # a client writes the id into a fetch's and an ack's path
at receipt-ok '{"id":"%s","received_at":"%s","expires_at":"2026-10-16T22:58:00Z"}' "$HASH" "$NOW"
at receipt-bad-id-an-array '{"id":["%s"],"received_at":"%s"}' "$HASH" "$NOW"
at problem-ok '{"type":"tag:dromas.dev,2026-10-26:errors/revocation_not_found","title":"Not revoked","status":404,"detail":"no revocation of this address is held here","code":"revocation_not_found","hint":"nothing to do"}'
at problem-bad-code-twice '{"type":"tag:dromas.dev,2026-10-26:errors/revocation_not_found","status":404,"code":"revocation_not_found","code":"mailbox_revoked"}'
at problem-bad-status-a-string '{"status":"404","code":"revocation_not_found"}'
at problem-bad-status-a-fraction-after-the-code '{"code":"revocation_not_found","status":1.5}' # a reader that kept what it read before the fault would act on the code
# The members a problem carries beside its words (PROTOCOL.md §11.3), each of its type: a client reads them, never the words
at problem-ok-members '{"type":"tag:dromas.dev,2026-10-26:errors/rate_limited","title":"Rate limited","status":429,"detail":"this mailbox has sent its 20 messages a day","code":"rate_limited","hint":"wait","limit":20,"quota_id":"sends","subject":"mailbox","count":3,"prekey_serial":2,"certificate_serial":1792000000,"revocation_serial":5,"param":"prekey_serial"}'
at problem-bad-limit-negative '{"code":"rate_limited","status":429,"limit":-1}'
at problem-bad-quota-id-a-number '{"code":"rate_limited","status":429,"quota_id":5,"subject":"mailbox"}'
at problem-bad-subject-an-array '{"code":"rate_limited","status":429,"subject":["mailbox"]}'
at problem-bad-limit-written-with-an-exponent '{"code":"content_too_large","status":413,"limit":1e3}'
at problem-bad-revocation-serial-above-2-53 '{"code":"serial_too_low","status":409,"revocation_serial":9007199254740992}'
at problem-bad-param-a-number '{"code":"invalid_request","status":400,"param":7}'
at problem-ok-record '{"type":"tag:dromas.dev,2026-10-26:errors/mailbox_revoked","title":"Mailbox revoked","status":410,"detail":"this mailbox is revoked","code":"mailbox_revoked","record":{"type":"revocation_record","identity":"%s","revocation_signature":"%s"}}' "$ID_A" "$REV" # a read of a revoked mailbox carries its record
at problem-bad-record-another-type '{"code":"mailbox_revoked","status":410,"record":{"type":"revocation","identity":"%s","revocation_signature":"%s"}}' "$ID_A" "$REV" # held to its type as a record alone is


# mldsa/: the vectors of ML-DSA-87 (FIPS 204) itself, each made by OpenSSL from the PUBLISHED seeds above.
mkdir -p mldsa/a mldsa/b mldsa/identity mldsa/key mldsa/sig
for m in a b; do
  cp "$KEYS/$m.pem" "mldsa/$m/key.pem"
  cp "$m/identity.doc" "mldsa/$m/identity.doc"
  cp "$m/address" "mldsa/$m/address"
done
# Key files a client refuses: OpenSSL's default form (the seed and the expanded key), the expanded key alone, and a
# seed-only key of another parameter set.
mlkey mldsa/input/a.ml-dsa-87 ML-DSA-87 mldsa/key/bad-seed-and-expanded.pem seed-priv
mlkey mldsa/input/a.ml-dsa-87 ML-DSA-87 mldsa/key/bad-expanded-only.pem priv-only
cp "$KEYS/other-65.pem" mldsa/key/bad-ml-dsa-65.pem
# Signatures over a fixed message, A's and B's, each checked by openssl as it is made; then A's in other forms, each of
# which a verifier refuses. No message is empty: Dromas signs none, and OpenSSL 3.5's pkeyutl -rawin refuses an
# empty file (fixed in 4.0, openssl/openssl#34182).
printf 'dromas-v1 ML-DSA-87 test message\n' > mldsa/sig/text.txt
mlsign() { # <key> <message> <signature> [pkeyutl options]
  openssl pkeyutl -sign -rawin -inkey "$1" -in "$2" -out "$3" -pkeyopt deterministic:1 "${@:4}"
}
for m in a b; do
  mlsign "mldsa/$m/key.pem" mldsa/sig/text.txt "mldsa/sig/ok-$m-text.sig"
  openssl pkeyutl -verify -rawin -inkey "mldsa/$m/key.pem" -in mldsa/sig/text.txt -sigfile "mldsa/sig/ok-$m-text.sig" > /dev/null
done
X=$(od -An -v -tx1 mldsa/sig/ok-a-text.sig | tr -d ' \n')
bin "${X:0:9252}" > mldsa/sig/bad-short.sig # the last byte cut: 4,626 bytes
bin "${X}00" > mldsa/sig/bad-long.sig       # a zero byte after it: 4,628 bytes
bin "${X:0:4626}$(printf %02x $((16#${X:4626:2} ^ 1)))${X:4628}" > mldsa/sig/bad-flipped.sig # byte 2,313's low bit flipped
mlsign mldsa/a/key.pem mldsa/sig/text.txt mldsa/sig/bad-context.sig -pkeyopt context-string:dromas # a context string not empty
