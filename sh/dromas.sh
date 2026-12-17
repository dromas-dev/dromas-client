#!/usr/bin/env bash
# dromas.sh: the dromas client in stock tools (bash, OpenSSL, age, curl, jq, iconv and coreutils).
#
# The protocol in stock tools, on a mailbox of its own: the proof that a mailbox made of stock tools exchanges messages with a
# Go mailbox, held to the Go client on the vectors and where a difference would let through a forgery, a replay, a message its keys did not
# decrypt, a signature it should not make, or a pass sent where a network can read it (AGENTS.md § The shell client), not a client to run. It fails CLOSED:
# a failed check prints an error line, "REFUSED: <reason>", and stops (recv refuses that one message with a refused line, its code and its words, and goes on), and every API error prints its status and its code, and none of the server's words.
# It prints JSON lines, as the Go client does, each with its "type" first: what a command did and met on stdout, and on stderr the
# line that says it failed ("error", here sometimes more than one), that its command line was wrong ("usage_error"), or that it waits.
# Get it from https://github.com/dromas-dev/dromas-client at a commit you have read, never from the dromas.dev
# server: a server that could hand you this script could hand you one without its checks.
#
#   bash dromas.sh init [--restore]                make and register this mailbox; prints its link, $DR_SERVER_URL/to/<address>. --restore acknowledges records that do not match prekeys/, as after seen and seen-keys are lost or put back from an older copy with prekeys/ kept, which every command but addr refuses until then: a failure, after which a message accepted before may be delivered again. It adopts those prekeys and renews
#   bash dromas.sh addr                            print it again: give it to whoever should write to this mailbox
#   bash dromas.sh send <link> [file]             one message (the body from stdin without a file); a link or an address. Posted now or not at all: nothing waits
#   bash dromas.sh recv                            verified messages, a "message" line each; a refused one goes to refused/, with a "refused" line
#   bash dromas.sh prekey renew                    a new prekey, which the identity signs: at least every 6 days and 22 hours, as a prekey is valid for 8 days, or within the lifetime a prekey-lifetime file sets
#   bash dromas.sh help [<command>]                this, or a command's lines; --help after a command does the same, and runs nothing
#   The README has the rest: https://github.com/dromas-dev/dromas-client#readme
#
# Or source it at the top of every shell call and call the dr_* functions, which leaves out the command line's refusal of an openssl with no ML-DSA-87 (dr_openssl). Agent tools run each command in a fresh
# shell, so all state lives in files in the mailbox's directory, never in variables.
#
# It gives up conveniences the Go client has: recv drains once and never waits for a message, and each step runs several
# programs. And certificates: its own mailbox's identity signs its prekey statements, passes and messages (PROTOCOL.md §5),
# and it makes no working key. It reads and writes to mailboxes that sign either way. Needs bash >= 4, OpenSSL >= 3.5 (the first with ML-DSA-87, which makes and checks every signature; LibreSSL has none),
# age >= 1.3 with its age-inspect (the first with post-quantum keys, the one prekey type; Ubuntu to 26.04 and Debian 13
# ship older, and go install filippo.io/age/cmd/...@v1.3.2 is current), curl >= 8.4.0 (the first whose --max-filesize stops a body of unknown size, which dr_one's fetch relies on),
# jq >= 1.7.1 (1.7.0 can abort on a number a sender writes, CVE-2023-50246; Ubuntu 24.04's fixed jq prints jq-1.7),
# iconv, find, and coreutils (sha256sum, base64, base32, od, sync). Dates go through jq, never date -d, and base64 is never -w0.
# openssl pkeyutl reads what it signs and verifies from files, never stdin, and OpenSSL 3.5 signs no empty file: nothing the protocol signs is empty.

# recipe: setup
set -o pipefail; umask 077
export LC_ALL=C   # every pattern and tool reads bytes, as the Go client does: under another locale [0-9] can take a digit that is not ASCII, and [A-Z] can miss I
DR_SERVER_URL=${DR_SERVER_URL:-https://dromas.dev}
DR=${DR_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/dromas-sh/${DR_MAILBOX:-default}}   # one mailbox per directory, of this script's own: never the Go client's (its DROMAS_CONFIG and ~/.config/dromas/, dr_ownmailbox), and never the working directory
DR_VERSION=0.7   # the version of the protocol this script implements, which every request names in Dromas-Version (PROTOCOL.md §11.17): the major and minor of the Go client's release, which task release holds to the minor it releases
DR_LOCK_WAIT=${DR_LOCK_WAIT:-120}   # how many seconds a command waits for the mailbox's lock while another command of the mailbox holds it: what apt waits for its own lock when no one is at a terminal
dr_openssl(){ # → 0 only where openssl is OpenSSL 3.5 or later, the first with ML-DSA-87, which makes and checks every signature (PROTOCOL.md §3.2): LibreSSL has none
  local v; v=$(openssl version 2> /dev/null)
  [[ $v =~ ^OpenSSL\ ([0-9]+)\.([0-9]+)\. ]] && { [ "${BASH_REMATCH[1]}" -gt 3 ] || { [ "${BASH_REMATCH[1]}" -eq 3 ] && [ "${BASH_REMATCH[2]}" -ge 5 ]; }; } ||
    dr_refuse "this openssl is $(printf '%.40s' "${v:-not there}"), and every signature is ML-DSA-87's: the script needs OpenSSL 3.5 or later (PROTOCOL.md §3.2)"
}
dr_out(){ jq -cn --arg type "$1" "${@:2}" '$ARGS.named'; }      # <type> [--arg <name> <text> | --argjson <name> <JSON>]… → one line of JSON on stdout, its type first and then each member in turn, as the Go client prints one: what a command did or met on the way
dr_err(){ jq -cn --arg m "$*" '{type:"error", detail:$m}' >&2; }      # <words> → the line on stderr that says a command failed, in this script's own words
dr_refuse(){ dr_err "REFUSED: $*"; return 1; }
dr_hex(){ [[ $1 =~ ^[0-9a-f]{64}$ ]]; }      # a message's id: the SHA-256 of its ciphertext, 64 lowercase hex
dr_isaddr(){ [[ $1 =~ ^d_[a-z2-7]{76}[acegikmoqsuwy246]$ ]]; }      # an address: "d_", the one form of address this version defines, then 77 characters of lowercase base32 (RFC 4648 §6), the last carrying 4 bits and a zero bit, so each address has one spelling, compared exactly (PROTOCOL.md §4.2)
dr_address(){ local h; h=$(openssl dgst -sha384 -binary < "$1" | base32 | tr -d '\n=' | tr A-Z a-z) && [[ $h =~ ^[a-z2-7]{77}$ ]] && printf 'd_%s' "$h"; }      # <file> → its address: "d_" and the SHA-384 of its bytes in lowercase base32 without padding (PROTOCOL.md §4.2), by coreutils' base32, whose line breaks and padding go
dr_b64(){ base64 < "$1" | tr -d '\n'; }
dr_now(){ date -u +%s; }   # the one clock every check reads
dr_time(){ # <timestamp> → its Unix time, only for exactly YYYY-MM-DDTHH:MM:SSZ naming a real time
  local s; [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || return 1
  s=$(jq -nr --arg t "$1" '$t | fromdateiso8601 | select(todate == $t)' 2> /dev/null) && [ -n "$s" ] && echo "$s"
}
dr_api(){ # <METHOD> <PATH> [body file] [curl args…] → the body on stdout, as curl -o wrote it. The body file is sent as it is: a message's ciphertext, POSTed to …/messages, as application/vnd.age (PROTOCOL.md §11.10), and any other body as JSON. Any non-2xx: an error line with its status, its code (dr_code) and the wait its Retry-After asks for, and nothing the server wrote: its detail, hint and title are for a person reading the body (PROTOCOL.md §11.3). No answer at all: an error line with curl's words. Keeps the answer in $DR/error.json and what curl read of it in $DR/error.meta (dr_status), returns 1
  local m=$1 p=$2 f=${3-} t=application/json s c w v; local -a np=(); shift 2; [ $# -gt 0 ] && shift
  [[ "$m $p" == "POST /v1/"*"/messages?"* ]] && t=application/vnd.age
  dr_tls "$DR_SERVER_URL" || return 1
  dr_here "$DR_SERVER_URL" localhost && np=(--noproxy '*')      # a server on this machine is called directly, whatever proxy the environment names, as Go's ProxyFromEnvironment never proxies localhost or a loopback address
  rm -f "$DR/error.json" "$DR/error.meta" "$DR/response.body" "$DR/response.meta"
  curl -q -sS --tlsv1.2 "${np[@]}" --max-time 60 --max-filesize 16777216 --fail-with-body -o "$DR/response.body" -w '%{response_code}\n%header{retry-after}\n%header{date}\n' -X "$m" -H "Dromas-Version: $DR_VERSION" ${f:+-H "Content-Type: $t" --data-binary "@$f"} "$@" "$DR_SERVER_URL$p" > "$DR/response.meta" 2> "$DR/curl.err"; s=$?
  dr_datecheck "$DR/response.meta" || { rm -f "$DR/response.body" "$DR/response.meta"; return 1; }      # before anything of the answer is read, its status included
  [ "$s" = 0 ] && [[ $(sed -n 1p "$DR/response.meta") = 2?? ]] && { cat "$DR/response.body"; return 0; }      # -q first, or curl reads the user's .curlrc, where location, insecure or proxy change what is called. --tlsv1.2, the least the Go client takes (crypto/tls's default): curl's own default is TLS 1.2 only from 8.16.0, and before that a build may take 1.0 or 1.1. Only a 2xx is an answer: curl, which follows no redirect without -L, exits 0 on a 3xx too. The status and the two headers are the final answer's own, as curl read it: never a 1xx's line or a trailer, which the Go client never reads either
  mv "$DR/response.body" "$DR/error.json" 2> /dev/null; mv "$DR/response.meta" "$DR/error.meta" 2> /dev/null
  s=$(dr_status); c=$(dr_code); w=$(dr_wait); q=; u=; v=
  [ "$c" = rate_limited ] && q=$(dr_member quota_id "$DR_QUOTAS") && u=$(dr_member subject '["mailbox","ip"]')
  [ "$c" = client_version_unsupported ] && v=$(jq -r '.min_version | strings | select(test("\\A(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\z"))' "$DR/error.json" 2> /dev/null)      # a version is shown only once it has a policy version's form
  [ -n "$s" ] || { dr_err "no answer from $DR_SERVER_URL"; return 1; }      # curl's words, which can quote what the server sent (a certificate's name), are not printed
  jq -cn --argjson s "$s" --arg c "$c" --arg w "$w" --arg q "$q" --arg u "$u" --arg v "$v" --arg own "$DR_VERSION" '{type:"error", status:$s} + (if $c != "" then {code:$c} else {} end) + (if $q != "" then {quota_id:$q} else {} end) + (if $u != "" then {subject:$u} else {} end) + (if $v != "" then {min_version:$v} else {} end) + (if $w != "" then {retry_after:($w | tonumber)} else {} end) +
    {detail:("ERROR \($s)" + (if $c != "" then " \($c)" elif $s >= 300 and $s <= 399 then ": a redirect, which this client never follows: the API answers where it is called" else ": an answer this client does not know" end) + (if $c == "client_version_unsupported" then ": this server no longer takes this client'"'"'s version, \($own): upgrade this client" + (if $v != "" then "; the oldest it takes is \($v)" else "" end) else "" end) + (if $q != "" then ": the limit \($q)" else "" end) + (if $u == "mailbox" then ", counted against this mailbox" elif $u == "ip" then ", counted against this machine'"'"'s IP address" else "" end) + (if $w != "" then "; the server asks to wait \($w) seconds" else "" end))}' >&2; return 1
}
DR_TYPE='tag:dromas.dev,2026-10-26:errors/'      # an error's type is this and its code, which names the problem and resolves to nothing (PROTOCOL.md §11.3): a code counts only beside its own
DR_CODES='{"invalid_request":400,"invalid_address":400,"identity_mismatch":400,"invalid_key":400,"invalid_validity_period":400,"certificate_lifetime_too_long":400,"unsupported_key_type":400,"invalid_recipients":400,"invalid_revocation":400,"invalid_pass":401,"pass_expired":401,"certificate_superseded":401,"certificate_revoked":401,"sender_not_registered":403,"sender_revoked":403,"sender_not_allowed":403,"invalid_adopt_key":403,"mailbox_not_found":404,"message_not_found":404,"revocation_not_found":404,"mailbox_already_exists":409,"serial_too_low":409,"concurrent_modification":409,"prekey_superseded":409,"prekey_expired":409,"request_timeout":408,"mailbox_revoked":410,"client_version_unsupported":410,"precondition_failed":412,"content_too_large":413,"rate_limited":429,"fetch_rate_limited":429,"mailbox_full":429,"mailbox_rate_limited":429,"unavailable":503}'      # every code, and its status (PROTOCOL.md §11.3)
DR_QUOTAS='["polls","calls","sends","renewals","certificates","certificate_revocations","registrations","registrations_range","misses","misses_range","sends_before_pass","sends_before_pass_range","requests","requests_range"]'      # every limit a rate_limited may name in quota_id (PROTOCOL.md §11.5)
dr_member(){ jq -r --arg m "$1" --argjson known "$2" '.[$m] | strings | select(. as $v | $known | index([$v])) ' "$DR/error.json" 2> /dev/null; }      # <member> <known values, a JSON array> → the last API error's string member, only when it is one of them: a client shows no value it does not know (PROTOCOL.md §11.3)
dr_status(){ sed -n '1{/^[0-9][0-9][0-9]$/p;}' "$DR/error.meta" 2> /dev/null | grep -vx 000; }      # the status of the last API error. error.meta is what curl's -w read of the final answer, a line each: its status (000 for none), then its Retry-After and its Date, each the first given, trimmed, as Go's Header.Get reads one
dr_code(){ local s; s=$(dr_status) && [ -n "$s" ] && dr_shape "$DR/error.json" problem && jq -r --argjson codes "$DR_CODES" --argjson s "$s" --arg t "$DR_TYPE" '(.code | strings) as $c | select($codes[$c] == $s and .type == $t + $c) | $c' "$DR/error.json" 2> /dev/null; }   # the code of the last API error: one this client knows, under its own status, beside its own type, from an answer the Go client would read the same. Any other is no code
dr_wait(){ sed -n '2{/^[0-9]\{1,\}$/p;}' "$DR/error.meta" 2> /dev/null | sed 's/^0*\([0-9]\)/\1/' | awk '$1 > 0 { print ($1 > 86400 ? 86400 : $1) }'; }      # the seconds the last API error's Retry-After asks to wait, as a number of at most a day, or nothing. It is delay-seconds, digits alone (PROTOCOL.md §11.3): an HTTP-date asks for no wait
dr_dateof(){ local d; d=$(sed -n '3{/^[A-Za-z0-9 ,:]*$/p;}' "$1" 2> /dev/null) && [ -n "$d" ] && jq -nr --arg d "$d" '$d | strptime("%a, %d %b %Y %H:%M:%S GMT") | mktime' 2> /dev/null; }      # <what curl's -w read of an answer> → the Unix time its Date header gives, the server's word, read as IMF-fixdate, the form RFC 9110 §5.6.7 has every sender generate; nothing for no Date or one in another form, which is then not checked
dr_dated(){ local t; t=$(dr_dateof "$DR/error.meta") && [ -n "$t" ] && jq -nr --argjson t "$t" '$t | todate'; }      # the time the last API error's Date header gives, the server's word
dr_datecheck(){ # <what curl's -w read of an answer> → 0 when the answer carries no Date, or one within 5 minutes of this machine's clock, either way. Otherwise an error line that names both times, and 1: a client stops there, before it uses anything of the answer, since a server takes a pass from a clock as far behind as the pass is long, and never sets its clock by the server's (PROTOCOL.md §12.1)
  local d n; d=$(dr_dateof "$1") && [ -n "$d" ] || return 0
  n=$(dr_now); [ $((n - d)) -gt 300 ] || [ $((d - n)) -gt 300 ] || return 0
  dr_err "the server dates its answer $(jq -nr --argjson t "$d" '$t | todate'), and this machine's clock reads $(jq -nr --argjson t "$n" '$t | todate'). This client stops when its clock and its server's differ by more than 5 minutes, either way, and never sets its clock by a server's. Set this machine's clock from a time source you trust, not from the server"; return 1
}
dr_shape(){ # <answer> <mailbox|list|record|receipt|problem> → 0 only for one JSON object of that kind, each member this script reads of its type, and null as if the member were left out. An integer is from 0 to 2^53 - 1 and jq gives it back as digits, since bash reads it. A byte member is a string, read by dr_bytes. Members it does not read are ignored
  jq -en --arg k "$2" 'def s: . == null or type == "string"; def n: . == null or (type == "number" and . == floor and . >= 0 and . <= 9007199254740991 and (tostring | test("\\A(0|[1-9][0-9]*)\\z")));
    def record: (.type | . == null or . == "revocation_record") and all(.identity, .revocation_signature, .revoked_certificates, .revoked_certificates_signature; s);
    [inputs] | length == 1 and (.[0] | type == "object" and
    {mailbox: all(.identity, .prekey, .prekey_signature, .certificate, .certificate_signature, .revoked_certificates, .revoked_certificates_signature; s),
     list: ((.total_count | n) and (.messages | . == null or (type == "array" and all(.[]; . == null or (type == "object" and (.id | s) and (.size | n and (. // 0) <= 16777216)))))),
     record: record,
     receipt: all(.id, .received_at, .expires_at; s),
     problem: (all(.type, .code; s) and (.record | . == null or (type == "object" and record)))}[$k])' "$1" > /dev/null 2>&1
}
dr_bytes(){ # <answer> <member> <file> → the member's bytes into the file, only for base64 in its one encoding (RFC 4648 §3): padded, nothing outside the alphabet, a line break included, and the unused bits zero, which is what encoding the bytes again gives back. So a field has one text whatever base64 -d takes (GNU's refuses one unpadded, uutils' takes it), and the identity a plain/ vector carries is refused as the Go client refuses it. A member null or left out is no bytes. 1 for anything else
  jq -ejr --arg m "$2" '.[$m] | if . == null then "" else strings end' "$1" > "$3.b64" 2> /dev/null && base64 -d < "$3.b64" > "$3" 2> /dev/null && [ "$(dr_b64 "$3" | sha256sum)" = "$(sha256sum < "$3.b64")" ] || { rm -f "$3.b64"; return 1; }
  rm -f "$3.b64"
}
dr_authed(){ # <Authorization value> <METHOD> <PATH> [body file] [curl args…] → dr_api with that Authorization, which curl reads from a file in the mailbox's directory (-H @file), written under umask 077 and gone after the call: never an argument, which any local user reads in the process list while curl runs
  local r; printf 'Authorization: %s\n' "$1" > "$DR/authorization" || return 1
  dr_api "$2" "$3" "${4-}" -H "@$DR/authorization" "${@:5}"; r=$?
  rm -f "$DR/authorization"; return "$r"
}
dr_owner(){ # <METHOD> <PATH> [body file] [curl args…] → dr_api as this mailbox: adds its pass. If the server refuses the pass (it ran out sooner by the server's clock), signs another and tries once more. Its identity signs it, which no revocation of certificates covers (PROTOCOL.md §8), so no refusal of it is final. A pass refused twice for its time is the clock: it says what this one reads, beside the server's words
  local p; p=$(dr_pass) || return 1
  dr_authed "$p" "$@" && return 0
  case $(dr_code) in invalid_pass | pass_expired | certificate_superseded | certificate_revoked) ;; *) return 1 ;; esac
  rm -f "$DR/pass" "$DR/pass-server"; p=$(dr_pass) && dr_authed "$p" "$@" && return 0
  rm -f "$DR/pass" "$DR/pass-server"; dr_clock; return 1      # no pass is kept after the second try fails, whatever failed it: a clock too far ahead is refused at every call, never taken once the kept pass runs down
}
dr_look(){ # <address> → dr_api GET of a mailbox from this mailbox's server (GET /v1/<address>), with no pass: the read is public, and a server reads none on it (PROTOCOL.md §11.8)
  dr_api GET "/v1/$1"
}
dr_clock(){ # after a call the server refused: if it refused the pass, or a prekey statement, for its time, says what the server dates its answer and what this machine's clock reads. A new pass does not cure that, so it is nearly always a clock. The date is the server's word: a clock set by a server's lie makes an ended certificate valid again, so this sends its reader to a time source of their own
  local d; case $(dr_code) in pass_expired | invalid_validity_period) ;; *) return 0 ;; esac
  d=$(dr_dated) && d="the server dates its answer $d, and "
  dr_err "${d}this machine's clock reads $(jq -nr --argjson t "$(dr_now)" '$t | todate'). A server refuses a pass from a clock 60 minutes or more behind its own, or more than 5 ahead, and a prekey statement dated more than an hour ahead of it. Check this machine's clock against a time source you trust, not against the server"
}
dr_server(){ # <URL> → the server's name, as a pass names it (PROTOCOL.md §8): the URL's host, lowercase, and its port as a number, with none when it is 80 or 443
  local h=${1#*://} p=
  h=${h%%[/?#]*}; h=${h,,}
  if [[ $h =~ ^(.*):([0-9]*)$ ]]; then h=${BASH_REMATCH[1]}; p=${BASH_REMATCH[2]}; fi      # an IPv6 address ends in ], so a colon there begins no port
  [ -z "$p" ] || { p=$((10#$p)); case $p in 443 | 80) ;; *) h+=:$p ;; esac; }
  echo "$h"
}
dr_here(){ # <URL> [localhost] → 0 when the URL's host is this machine by its address, an IPv4 address in 127.0.0.0/8 or [::1], and with localhost, that name too. Other spellings of an IPv6 loopback address are read as no address of this machine
  local h=${1#*://}; h=${h%%[/?#]*}; h=${h,,}
  [[ $h =~ ^(.*):[0-9]*$ ]] && h=${BASH_REMATCH[1]}      # an IPv6 address ends in ], so a colon there begins no port
  [[ $h = '[::1]' || $h =~ ^127(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$ || ( ${2-} = localhost && $h = localhost ) ]]
}
dr_tls(){ # <URL> → 0 when it is a server this mailbox may call: https, or http only to a server on this machine, by its address: an IPv4 address in 127.0.0.0/8, or [::1]. A name is not, since localhost is what a resolver says it is (RFC 8252 §8.3), so that a pass, or the address a lookup asks about, never crosses a network in the clear (PROTOCOL.md §11.1). Otherwise a refusal, and 1
  local h=${1#*://}; h=${h%%[/?#]*}
  [[ $h != *@* && ${1#*://"$h"} =~ ^/?$ ]] || { dr_refuse "$(printf '%.80s' "$1") is not a server this client calls: one is a scheme, a host and an optional port, with no user information, query or fragment, and no path but /"; return 1; }      # PROTOCOL.md §11.1, as the Go client's bare
  if [[ ${1,,} = https://?* && $h =~ :0*80$ ]]; then dr_refuse "$(printf '%.80s' "$1") is not a server this client calls: https is never on port 80"; return 1; fi      # its server name would drop the port (PROTOCOL.md §8, §11.1). An IPv6 address ends in ], so a colon there begins no port
  [[ ${1,,} = https://?* ]] || { [[ ${1,,} = http://?* ]] && dr_here "$1"; } ||
    dr_refuse "$(printf '%.80s' "$1") is not a server this client calls: one is https, or http only to this machine, by its address (127.0.0.0/8, ::1)"
}
dr_pass(){ # [new] → the Authorization value of a call as this mailbox, signed by its identity, which a server always takes (PROTOCOL.md §8), unless it may act as its address no more (dr_finished). Without new: the pass kept in $DR/pass while it has more than 30 seconds left and no more than the hour it was signed for, and $DR/pass-server names the server $DR_SERVER_URL is, otherwise a new one, kept. With new: a new pass, for the call that publishes a prekey, left in $DR/pass.new (its server in $DR/pass.new-server) until the server has taken it (dr_keeppass)
  local A na h; A=$(cat "$DR/address") || return 1
  dr_finished || { dr_done $?; return 1; }
  h=$(dr_server "$DR_SERVER_URL")      # which server: a kept pass goes only to the one it names (PROTOCOL.md §8)
  if [ -z "${1-}" ]; then
    [ "$(cat "$DR/pass-server" 2> /dev/null)" = "$h" ] && na=$(dr_time "$(sed -n 's/.* not_after="\([^"]*\)".*/\1/p' "$DR/pass" 2> /dev/null)") && [ $((na - $(dr_now))) -gt 30 ] && [ $((na - $(dr_now))) -le 3600 ] && { cat "$DR/pass"; return; }      # more than an hour left: this machine's clock has gone back since it was signed, so a new one, dated by the clock as it is
    [ -s "$DR/serial" ] || dr_refuse "this mailbox has published no prekey: run init, or prekey renew for a mailbox restored from its identity" || return 1
  fi
  na=$(jq -nr --argjson t "$(dr_now)" '$t + 3600 | todate')      # who is calling, under which signer, the identity at rank 0, which server, and until when: an hour
  printf 'dromas-pass-v1\n%s\n0\n%s\n%s\n' "$A" "$h" "$na" > "$DR/pass.txt" && dr_sign "$DR/pass.txt" "$DR/pass.sig" ||
    dr_refuse "this mailbox's identity did not sign a pass" || return 1
  printf 'dromas-pass address="%s", rank="0", not_after="%s", signature="%s"\n' "$A" "$na" "$(dr_b64 "$DR/pass.sig")" > "$DR/pass.new" && printf '%s\n' "$h" > "$DR/pass.new-server" || return 1
  cat "$DR/pass.new"
  [ -n "${1-}" ] || dr_keeppass
}
dr_keeppass(){ # → the pass in $DR/pass.new, and its server, kept as this mailbox's pass
  mv "$DR/pass.new-server" "$DR/pass-server" && mv "$DR/pass.new" "$DR/pass"
}
dr_lock(){ # <command> [args] → runs that dr_ command with $DR/lock, the mailbox's lock, held, once the mailbox's directories and identity files are made (dr_dirs, dr_identity), as the Go client's Open makes them: so a mailbox restored from its identity alone runs. Every command that writes the mailbox runs so, from start to end, so one runs at a time and none reads a file another is writing. While another holds it, says so once and waits up to $DR_LOCK_WAIT seconds. If the command dies, the shell's EXIT trap removes it; a kill -9 leaves it behind. A TERM, INT or HUP ends the shell by a trap, which bash runs only once the foreground command it waits for has ended (bash(1), SIGNALS), so the lock goes only after the command's own child has ended
  local end=$((SECONDS + DR_LOCK_WAIT)) said= me=$DR outer=${DR_HELD-} trap sigs rc
  [ -s "$DR/identity" ] || { dr_refuse "no mailbox in $DR: run init first"; return 1; }
  dr_ownmailbox && dr_ours || return 1
  until mkdir "$me/lock" 2> /dev/null; do
    [ -n "$said" ] || { jq -cn '{type:"waiting", reason:"lock", detail:"waiting for this mailbox'"'"'s lock: another command of this mailbox is running, and a mailbox'"'"'s commands write its files one at a time"}' >&2; said=1; }
    [ "$SECONDS" -lt "$end" ] || { dr_refuse "another command of this mailbox held its lock, $me/lock, for as long as a command waits for it. If none is running, one that crashed left it behind: remove it"; return 1; }
    sleep 1
  done
  trap=$(trap -p EXIT); sigs=$(trap -p TERM INT HUP); DR_HELD=$me; trap 'rmdir "$DR_HELD/lock" 2> /dev/null' EXIT
  trap 'exit 143' TERM; trap 'exit 130' INT; trap 'exit 129' HUP      # the statuses a shell gives a command the signal ended
  dr_dirs && dr_identity && "$@"; rc=$?
  rmdir "$me/lock"; DR_HELD=$outer; eval "${trap:-trap - EXIT}"; trap - TERM INT HUP; eval "$sigs"; return $rc      # and the caller's own traps back
}
dr_ours(){ # [uid] → 0 only where $DR is this user's alone, as the Go client holds its state file and its kept directories (checkPrivateFileAs, checkKeptDirAs in client/keyfile_unix.go), and every other file so too, the identity among them: the Go client reads a key file another user owns under ssh's rule (checkKeyFileAs), and this script judges its identity as one more private file of its mailbox, a difference that lets through none of the five (AGENTS.md § The shell client): $DR and every directory in it owned by this user (or the uid given) or root, and writable by neither group nor others, and every other file in it owned so, with no permission for group or others but on identity.doc, which is public. Whoever can write there could rewrite seen, after which this mailbox takes a replay. One find walk, by -user and -perm, which POSIX defines, where stat -c is GNU's alone. A walk find could not finish is refused too
  local me=${1:-$UID} bad
  bad=$(find -H "$DR" \( \( ! -user "$me" ! -user 0 \) -o \( -type d \( -perm -020 -o -perm -002 \) \) -o \( ! -type d ! -name identity.doc \( -perm -040 -o -perm -020 -o -perm -010 -o -perm -004 -o -perm -002 -o -perm -001 \) \) \) -print 2> /dev/null) ||
    dr_refuse "$DR could not be read whole, to check that it is this user's alone" || return 1
  [ -z "$bad" ] || dr_refuse "$DR, or a directory or file in it, is owned by a user other than this one or root, or others can write a directory in it or have any permission on a private file in it, and whoever can write there could make this mailbox take a replay: if every file in it is yours, run chmod -R go-rwx on it, and otherwise make a mailbox somewhere else"
}
dr_ownmailbox(){ [ ! -e "$DR/state" ] || dr_refuse "$DR holds a state file: it is a mailbox of the Go client, which this script never runs, since the two keep their records apart and would undo each other's: set DR_HOME to a directory of this script's own"; }      # whether $DR is a mailbox of this script's, by the one file only the Go client makes
dr_held(){ [ "${DR_HELD-}" = "$DR" ]; }      # whether this shell holds this mailbox's lock: a command another command runs works under its caller's
dr_dirs(){ mkdir -p "$DR/prekeys" "$DR/peers" "$DR/inbox" "$DR/refused" "$DR/sent"; }      # the mailbox's directories, made where they are missing, as the Go client's Open makes them: by init, and by every command that writes the mailbox (dr_lock)
dr_identity(){ # → identity.doc and address, the identity as the mailbox's other files name it: the document made again from the identity's key at every command, its public key derived from the seed, and its address, its SHA-384, each written beside and moved into place only where its bytes differ (dr_put), as the Go client's Open writes them. So a mailbox restored from its identity alone gets both, init run again rewrites nothing a command beside it reads, and a crash leaves no file empty
  local a
  { printf 'dromas-identity-v1\n' && openssl pkey -in "$DR/identity" -pubout -outform DER < /dev/null 2> /dev/null; } > "$DR/id.doc" || dr_refuse "openssl cannot read this mailbox's identity, $DR/identity" || return 1
  cmp -s "$DR/id.doc" "$DR/identity.doc" || { dr_idcheck "$DR/id.doc" || dr_refuse "this mailbox's identity is not an ML-DSA-87 key: $DR/identity" || return 1; dr_put "$DR/id.doc" "$DR/identity.doc" || return 1; }      # checked before it is written: the key of another type would give the mailbox a document of a type no client verifies, and its signatures of another length
  a=$(dr_address "$DR/id.doc") && rm -f "$DR/id.doc" || return 1
  printf '%s\n' "$a" | cmp -s - "$DR/address" || dr_putline "$DR/address" "$a"
}

# recipe: keys and registration
dr_lifetime(){ # → the seconds each new prekey of this mailbox is valid for: what its prekey-lifetime file names, a number of seconds alone on its line from 86400 (a day) to 691200 (8 days), or 691200 when it has none. A file that names anything else is a refusal, never the default: no prekey is signed until it is put right (PROTOCOL.md §12.4)
  local l; [ -e "$DR/prekey-lifetime" ] || { echo 691200; return 0; }
  l=$(cat "$DR/prekey-lifetime" 2> /dev/null) && [[ $l =~ ^[1-9][0-9]{0,9}$ ]] && { printf '%s\n' "$l" | cmp -s - "$DR/prekey-lifetime" || printf '%s' "$l" | cmp -s - "$DR/prekey-lifetime"; } && [ "$l" -ge 86400 ] && [ "$l" -le 691200 ] && echo "$l" ||      # compared with itself rebuilt: $(…) drops line feeds and NULs
    dr_refuse "this mailbox's prekey-lifetime file names no lifetime: one is a number of seconds, alone on its line, from 86400 (a day) to 691200 (8 days)"
}
dr_prekey(){ # <serial> → prekeys/<serial>.agekey and its statement, signed by this mailbox's identity: a NEW key, valid for the mailbox's prekey lifetime (dr_lifetime), and prekeys/<serial>.made, when it was signed: a statement an earlier attempt left is sent again only while it was made for no longer than the mailbox's lifetime (dr_renew). A re-run reuses the key a failed attempt left, unless it is empty
  local A p="$DR/prekeys/$1" l t k; A=$(cat "$DR/address") || return 1
  [ -s "$p.txt.sig" ] && return 0
  dr_finished || { dr_done $?; return 1; }      # the one path to this mailbox's statements: a mailbox that may act as its address no more makes none, init and prekey renew alike
  l=$(dr_lifetime) || return 1
  dr_covered "$1" || return 1      # recorded before the key is made: a key this mailbox made opens nothing its replay set did not see (dr_restore)
  [ -s "$p.agekey" ] || { rm -f "$p.agekey"; age-keygen -pq -o "$p.agekey" 2> /dev/null; } || dr_refuse "age-keygen failed: a post-quantum key needs age >= 1.3" || return 1      # an empty key file, as a crash before the sync below leaves one, is no key, and no statement names it, so it is made again, as the Go client does
  k=$(age-keygen -y "$p.agekey" 2> /dev/null) || dr_refuse "age-keygen cannot read $p.agekey, the key this mailbox began prekey $1 with (a post-quantum one needs age >= 1.3)" || return 1      # never a statement with no key in it, which a server refuses at every try
  t=$(dr_now)
  printf 'dromas-prekey-v1\n%s\n0\n%s\n%s\n%s\n' "$A" "$1" "$k" "$(jq -nr --argjson t "$t" --argjson l "$l" '$t + $l | todate')" > "$p.txt" &&
  jq -nr --argjson t "$t" '$t | todate' > "$p.made" &&      # before the signature: a statement is signed once its record is there
  dr_sign "$p.txt" "$p.txt.sig" &&      # moved into place whole: never a stale or short .sig
  sync "$p.agekey" "$p.txt" "$p.made" "$p.txt.sig" "$DR/prekeys"      # on disk before any upload publishes the statement: a key lost to a crash after that is a message nobody can read
}
dr_init(){ # [--restore] → creates this mailbox, or finishes a half-done init, and registers it, its identity signing its first statement; prints its address and link. The registration carries a pass its identity signs, so the mailbox is in use at once. With --restore, first acknowledges records that do not match prekeys/ (dr_restore), then renews a mailbox registered already; without it, refuses them (dr_matched)
  local check=dr_matched; [ "${1-}" != --restore ] || check=dr_restore
  dr_ownmailbox || return 1
  dr_dirs || return 1
  [ -s "$DR/identity" ] || { rm -f "$DR/identity"; openssl genpkey -algorithm ML-DSA-87 -provparam ml-dsa.output_formats=seed-only -out "$DR/identity" 2> /dev/null; } || dr_refuse "openssl made no ML-DSA-87 key: the script needs OpenSSL 3.5 or later" || return 1      # PKCS #8 of the seed alone, PEM (RFC 9881 §6), as the Go client keeps one. An empty identity, as a crash before the sync below leaves one, is no key, and nothing was registered with it, so it is made again, as the Go client does
  dr_held || { dr_lock dr_init "$@"; return; }      # the rest under the mailbox's lock, from the records' check to the registration's writes, as every command that writes the mailbox runs (dr_lock): a command beside init reads identity.doc and address, and a renewal beside it would sign beside the first statement
  dr_identity && "$check" || return      # identity.doc and address made, and the records held to prekeys/
  sync "$DR/identity" "$DR" || return 1      # the identity on disk before it is registered
  [ ! -s "$DR/serial" ] || { [ "${DR_ACKED-}" != true ] || dr_rekey || return; dr_addr; return; }      # registered already; a restore it acknowledged renews at once (dr_restore)
  local A n p h m; A=$(cat "$DR/address")
  n=$(ls "$DR/prekeys" | sed -n 's/\.agekey$//p; s/\.txt\.sig$//p' | sort -n | tail -n 1); [ -n "$n" ] || n=$(dr_now); [ "$n" -ge 1 ] || n=1; p="$DR/prekeys/$n"      # the mailbox's first prekey takes its number as every later one does, from this machine's clock in seconds (dr_renew). An attempt that got as far as a key keeps the number it took, so a registration whose answer was lost is sent again as it was
  if [ -s "$p.txt.sig" ] && ! { m=$(dr_time "$(cat "$p.made" 2> /dev/null)") && [ "$m" -le "$(dr_now)" ]; }; then      # a first statement an earlier attempt left, made while this machine's clock read ahead of where it reads now, or with no record of when: a server may not take it until the clock catches up, as a pass made then is not used either (PROTOCOL.md §12.4). The statement is made again; the prekey's own key stays, since a server may have taken a registration whose answer was lost, and then messages may be waiting that only this key opens
    rm -f "$p.txt" "$p.made" "$p.txt.sig" "$DR/pass.new" "$DR/pass.new-server"
  fi
  dr_prekey "$n" || return 1
  jq -n --arg i "$(dr_b64 "$DR/identity.doc")" --arg p "$(dr_b64 "$p.txt")" --arg s "$(dr_b64 "$p.txt.sig")" '{identity:$i, prekey:$p, prekey_signature:$s}' > "$DR/register.json"
  h=$(dr_pass new) && { dr_authed "$h" PUT "/v1/$A" "$DR/register.json" > /dev/null || { dr_clock; dr_own; false; }; } && dr_keeppass && dr_putline "$DR/serial" "$n" && dr_addr
}
dr_addr(){ local a; dr_held || { [ -s "$DR/identity" ] && [ -s "$DR/address" ]; } || { dr_lock dr_addr; return; }; a=$(cat "$DR/address") && dr_out mailbox --arg address "$a" --arg link "$DR_SERVER_URL/to/$a"; }      # the mailbox's address and its link: what to give whoever should write to it. Read with no lock; with no mailbox, dr_lock's refusal, and a mailbox restored from its identity alone has its files made under the lock first (dr_identity), as the Go client's Open makes them
dr_dest(){ # <link or address> → the address a person gave, lowercased first (PROTOCOL.md §4.2), or read so from a link to this mailbox's server, <server>/to/<address>: its scheme and server name compared as the Go client compares them, either in any case and a default port written or not, its last path segment percent-decoded where that gives an unreserved character (RFC 3986 §2.3, §6.2.2.2), and its query and fragment not read (PROTOCOL.md §4.3)
  local a=$1 o= x c u=${DR_SERVER_URL%%://*}
  if [[ $1 = *://* ]]; then
    [[ $1 =~ ^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*) ]] || { dr_refuse "not an address or a link to one: $1"; return 1; }      # RFC 3986 Appendix B's reading: scheme, authority, path, and what follows unread
    a=${BASH_REMATCH[1],,}; x=${BASH_REMATCH[2]}; c=${BASH_REMATCH[3]}
    [[ $x != *@* && $a = "${u,,}" && $(dr_server "$a://$x") = "$(dr_server "$DR_SERVER_URL")" && ! ( $a = https && $x =~ :0*80$ ) ]] || { dr_refuse "a link to another server: this mailbox's server is $DR_SERVER_URL"; return 1; }      # as the Go client's ownLink: no user information, and https never on port 80. An IPv6 address ends in ], so a colon there begins no port
    [[ $c =~ ^/to/([^/]*)$ ]] || { dr_refuse "not a link to an address on this mailbox's server, $DR_SERVER_URL/to/<address>: $1"; return 1; }
    a=${BASH_REMATCH[1]}
    while [[ $a =~ ^([^%]*)%([0-9A-Fa-f]{2})(.*)$ ]]; do o+=${BASH_REMATCH[1]}; x=${BASH_REMATCH[2]}; a=${BASH_REMATCH[3]}; printf -v c %b "\\x$x"; [[ $c =~ ^[A-Za-z0-9._~-]$ ]] && o+=$c || o+=%$x; done; a=$o$a
  fi
  a=${a,,}      # LC_ALL=C: ASCII letters alone
  [ "${#a}" -eq 79 ] || { dr_refuse "not an address: expected 79 characters, got ${#a}"; return 1; }
  dr_isaddr "$a" || { dr_refuse "not an address: an address is \"d_\" and 77 characters of base32 (a-z, 2-7): $(printf '%.90s' "$1")"; return 1; }
  printf '%s\n' "$a"
}

# recipe: verify a peer
DR_MLDSA87=30820a32300b060960864801650304031303820a2100   # the 22 bytes of DER before the key in the SubjectPublicKeyInfo of every ML-DSA-87 key: id-ml-dsa-87, its parameters absent, and a BIT STRING of the 2,592-byte key (PROTOCOL.md §4.1; RFC 9881 §4)
dr_spki(){ # <file> [bytes to skip] → 0 only for the DER SubjectPublicKeyInfo of an ML-DSA-87 key after those bytes, mldsa87-spki: those 22 bytes, then 2,592, and nothing after. FIPS 204 takes every 2,592-byte string as a key, so a key has no checks, and one key has one form. 2 for other-spki: one DER SEQUENCE of an AlgorithmIdentifier whose OID is not id-ml-dsa-87 and a BIT STRING, and nothing after, as openssl asn1parse reads it, a key of a type this script does not verify: what asn1parse does not check (a BIT STRING's unused bits) or cannot read (parameters whose contents are not DER) it may class otherwise, refused either way. 1 for anything else, id-ml-dsa-87 in another form among it (PROTOCOL.md §4.1)
  local k=${2:-0} n; n=$(($(wc -c < "$1") - k))
  [ "$(tail -c +$((k + 1)) "$1" | head -c 22 | od -An -v -tx1 | tr -d ' \n')" = "$DR_MLDSA87" ] && { [ "$n" -eq 2614 ]; return; }
  tail -c +$((k + 1)) "$1" | openssl asn1parse -inform DER 2> /dev/null | awk -v n="$n" '{ gsub(/[:=]/, " ") } $2 != "d" || $4 != "hl" || $6 != "l" || $7 !~ /^[0-9]+$/ || $5 != ($7 < 128 ? 2 : $7 < 256 ? 3 : $7 < 65536 ? 4 : 5) { bad = 1 }
    NR == 1 { top = $1 == 0 && $3 == 0 && $8 == "cons" && $9 == "SEQUENCE" && $5 + $7 == n } NR > 1 && $3 == 0 { bad = 1 }
    $3 == 1 { kids = kids " " $8 $9 } $3 == 2 && !seen++ { oid = $8 == "prim" && $9 == "OBJECT" && $10 != "ML-DSA-87" && $10 != "BAD" } $3 == 2 { parts++ }
    END { exit bad || !top || kids != " consSEQUENCE primBIT" || !oid || parts > 2 }' && return 2      # one object, the whole file, whose two parts are the AlgorithmIdentifier, its OID in DER then at most one element of parameters, and the BIT STRING, each length in its fewest bytes; asn1parse refuses bytes after it
  return 1
}
dr_idcheck(){ # <identity document> [address] → 0 only for "dromas-identity-v1", LF, and the SubjectPublicKeyInfo of an ML-DSA-87 key, mldsa87-spki, and not a byte else (and hashing to the address, given one): 2,633 bytes, the first 41 the same in every document (PROTOCOL.md §4.1). 2 for the tag line and other-spki, a well-formed document of a key type this script does not verify: nothing is wrong with it, and nothing it signed can be checked here. 1 for anything else
  [ "$(head -c 19 "$1" | od -An -v -tx1 | tr -d ' \n')" = 64726f6d61732d6964656e746974792d76310a ] || return 1      # dromas-identity-v1 and LF, as bytes
  [ -z "${2-}" ] || [ "$(dr_address "$1")" = "$2" ] || return 1
  dr_spki "$1" 19
}
dr_sign(){ # <file> <signature file> → this mailbox's identity's signature over the file's bytes: ML-DSA-87, hedged, with the empty context string, OpenSSL's defaults (PROTOCOL.md §3.2), moved into place only once it is whole, exactly 4,627 bytes. openssl does not check its write: a full disk would leave it short
  openssl pkeyutl -sign -rawin -inkey "$DR/identity" -in "$1" -out "$2.new" < /dev/null 2> /dev/null && [ "$(wc -c < "$2.new")" -eq 4627 ] && mv "$2.new" "$2" || { rm -f "$2.new"; return 1; }
}
dr_verify(){ # <the signer's SubjectPublicKeyInfo, which dr_spki took as ML-DSA-87's> <signed bytes> <signature> → 0 only for a signature of exactly 4,627 bytes, the length of an ML-DSA-87 signature, refused before it is verified (PROTOCOL.md §3.2), that verifies under that key over those bytes with the empty context string. openssl verifies under whatever ML-DSA parameter set a key names, so the key's type is its caller's to hold (PROTOCOL.md Appendix A)
  [ "$(wc -c < "$3")" -eq 4627 ] && openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$1" -in "$2" -sigfile "$3" < /dev/null > /dev/null 2>&1
}
dr_certkey(){ # <certificate statement> → 0 only for six lines, each ending in LF and holding no NUL, the first its tag, whose line 6 is the base64, in its one encoding, of an ML-DSA-87 key's SubjectPublicKeyInfo, left in $DR/cert.spki: how a reader learns the type of the key that signed, before it takes the signature (PROTOCOL.md §9.2). 4 where line 6 is other-spki, a working key of a type this script does not verify. 1 for anything else. The other lines are dr_cert's
  local L
  mapfile -t L < "$1"
  [ "$(printf '%s\n' "${L[@]}" | sha256sum)" = "$(sha256sum < "$1")" ] && [ ${#L[@]} -eq 6 ] && [ "${L[0]}" = dromas-cert-v1 ] || return 1      # the file against itself rebuilt from its lines: every line ends in LF, and nothing is in it that a shell variable drops (a NUL)
  [[ ${L[5]} =~ ^[A-Za-z0-9+/]+={0,2}$ ]] && printf %s "${L[5]}" | base64 -d > "$DR/cert.spki" 2> /dev/null && [ "$(dr_b64 "$DR/cert.spki")" = "${L[5]}" ] || return 1      # padded, and the unused bits zero: what encoding the bytes again gives back
  dr_spki "$DR/cert.spki"; case $? in 0) ;; 2) return 4 ;; *) return 1 ;; esac
}
dr_cert(){ # <certificate statement> <its signature> <identity document> <address> → "<serial> <valid after> <valid before>", as Unix times, only for a certificate of that address in its one form, by every rule of PROTOCOL.md §7 but its dates: its working key ML-DSA-87's (dr_certkey) and never the identity's, the address, a serial from 1 to 2^53 - 1, two times, at most 45 days and an hour (3891600 seconds, the Go client's protocol.MaxCertificateLifetime) from one to the other, and the identity's own signature over it. Its working key is left in $DR/cert.spki. Whether it holds at a time is dr_signed's. 4 for a working key of a type this script does not verify; 1 for anything else
  local L a b
  dr_certkey "$1" || return
  mapfile -t L < "$1"
  [ "${L[1]}" = "$4" ] && [[ ${L[2]} =~ ^[1-9][0-9]{0,15}$ ]] && [ "${L[2]}" -le 9007199254740991 ] && a=$(dr_time "${L[3]}") && b=$(dr_time "${L[4]}") || return 1      # the principal, the serial, valid after, valid before
  ! tail -c +20 "$3" | cmp -s - "$DR/cert.spki" || return 1      # never the identity key: the identity's own signature would otherwise read as a certificate's, ranked at its serial
  tail -c +20 "$3" > "$DR/key.spki" && dr_verify "$DR/key.spki" "$1" "$2" || return 1      # signed by the identity, the key after the document's tag line
  [ $((b - a)) -le 3891600 ] && echo "${L[2]} $a $b"      # forever is refused for its form, never as not begun or not ended: a time is at or before 9999-12-31T23:59:59Z (dr_time)
}
dr_signed(){ # <address> <identity document> <signature> <signed bytes> <certificate> <its signature> [at] → the rank of the signer, by PROTOCOL.md §5.4: 0 for the identity's own key where neither certificate file holds anything, or else the serial of that certificate (dr_cert), valid at the time given (now, without one): begun and not ended, checked last of its rules, and its working key's signature. The signature is exactly 4,627 bytes, refused before anything else is checked. 1 otherwise; 2 when all that fails is that the certificate has ended, 3 that it has not begun; 4 for a certificate of a working key of a type this script does not verify. Whether the address's revocation of certificates covers that signer is dr_certrevoked's, and whether a rank the signed object names is this one, its caller's
  local r n a b t=${7:-$(dr_now)}
  { [ -s "$5" ]; r=$?; [ -s "$6" ]; [ $? = $r ]; } || return 1      # a certificate travels with the identity's signature over it, or neither does
  [ "$(wc -c < "$3")" -eq 4627 ] || return 1      # step 1: the length of the key type's signatures, ML-DSA-87's for either signer, before the certificate is read
  if [ ! -s "$5" ]; then tail -c +20 "$2" > "$DR/key.spki" && dr_verify "$DR/key.spki" "$4" "$3" && echo 0; return; fi      # step 2: the identity's own key, the document's after its tag line
  r=$(dr_cert "$5" "$6" "$2" "$1") || return; read -r n a b <<< "$r"      # step 3
  [ "$a" -le "$t" ] || return 3; [ "$t" -lt "$b" ] || return 2
  dr_verify "$DR/cert.spki" "$4" "$3" && echo "$n"      # step 4, under the working key
}
dr_certrevoked(){ # <address> <its signer's rank> → 0 if the address's identity has revoked that signer, by what this mailbox holds: a certificate at or below the serial the revocation of its certificates runs through (PROTOCOL.md §5.1, §10.2). 1 if not: the identity, rank 0, which no revocation of certificates covers, or a certificate above what is kept, or nothing kept. 3 if what is kept does not verify
  local x
  x=$(dr_certskept "$1") || return
  [ "$2" != 0 ] && [ "$2" -le "$x" ]
}
dr_bech32(){ # <string> → its human-readable part, only for a Bech32 string (BIP 173) as age writes a recipient: in lowercase, its checksum good, and its data whole bytes, with fewer than five bits left over and those zero. age takes one of any length, where BIP 173 stops at 90, and so does this. 1 for anything else
  local s=$1 h d cs=qpzry9x8gf2tvdw0s3jn54khce6mua7l v=() i c k m n chk=1 top g=(0x3b6a57b2 0x26508e6d 0x1ea119fa 0x3d4233dd 0x2a1462b3)
  [[ $s = *1* ]] || return 1; h=${s%1*}; d=${s##*1}; [ ${#h} -ge 1 ] && [ ${#d} -ge 6 ] || return 1      # split at the last 1: a part before it, and six characters of checksum at least after it
  for ((i = 0; i < ${#h}; i++)); do c=$(printf %d "'${h:i:1}"); ((c >= 33 && c <= 126 && (c < 65 || c > 90))) || return 1; v+=($((c >> 5))); done; v+=(0)      # printable ASCII, no capital
  for ((i = 0; i < ${#h}; i++)); do v+=($(($(printf %d "'${h:i:1}") & 31))); done
  for ((i = 0; i < ${#d}; i++)); do k=${cs%%"${d:i:1}"*}; [ ${#k} -lt 32 ] || return 1; v+=(${#k}); done      # each character's value is its place in the alphabet
  for k in "${v[@]}"; do top=$((chk >> 25)); chk=$((((chk & 0x1ffffff) << 5) ^ k)); for i in 0 1 2 3 4; do ((top >> i & 1)) && chk=$((chk ^ g[i])); done; done
  n=$((${#d} - 6)); c=$((n * 5 % 8)); k=$((n > 0 ? v[${#v[@]} - 7] : 0)); m=$(((1 << c) - 1))      # the bits left over are the low bits of the last data character
  ((chk == 1 && c < 5 && (k & m) == 0)) || return 1
  printf '%s\n' "$h"
}
dr_prekeycheck(){ # <statement> <signature> <address> <identity document> <certificate> <its signature> → "<serial> <age recipient> <not_after as Unix time> <its signer's rank>" only for six LF-ended lines naming that address and its signer's rank, signed by its identity, with no certificate beside it, or by a working key under the certificate beside it, which its identity made at that rank (dr_signed), holding a key age will encrypt to; otherwise the reason, and 1. Whether the address's identity has revoked that signer is the caller's (dr_certrevoked). 2, with the reason, for one good in every other way whose key is a well-formed age recipient of a type this script cannot encrypt to: its Bech32 human-readable part begins age and is not the hybrid's age1pq, X25519's age among them. Nothing is wrong with such a statement (PROTOCOL.md §6), so its key's type is the last thing checked
  local p=$1 B=$3 s k na c L
  c=$(dr_signed "$B" "$4" "$2" "$p" "$5" "$6"); case $? in 0) ;;
    2) echo "$B's prekey: the certificate the prekey is signed under has ended"; return 1 ;;
    3) echo "$B's prekey: the certificate the prekey is signed under has not begun, by the clock that checked it"; return 1 ;;
    *) echo "$B's prekey is not signed by its identity, or by a working key its identity certified under a certificate that holds now"; return 1 ;;
  esac
  mapfile -t L < "$p"
  [ "$(printf '%s\n' "${L[@]}" | sha256sum)" = "$(sha256sum < "$p")" ] && [ ${#L[@]} -eq 6 ] && [ "${L[0]}" = dromas-prekey-v1 ] && [ "${L[1]}" = "$B" ] ||      # the file against itself rebuilt from its lines: every line ends in LF, and nothing is in it that a shell variable drops (a NUL)
    { echo "the prekey statement is not $B's: six lines, each ending in LF"; return 1; }
  [ "${L[2]}" = "$c" ] || { echo "$B's prekey statement names a rank that is not its signer's"; return 1; }      # its signer, compared as text with the rank dr_signed found, so no other form of that number passes: 0 with no certificate beside it, or that certificate's serial (PROTOCOL.md §5.2)
  s=${L[3]}; [[ $s =~ ^[1-9][0-9]{0,15}$ ]] && [ "$s" -le 9007199254740991 ] || { echo "$B's prekey serial is malformed"; return 1; }      # from 1 to 2^53 - 1, as every serial is written
  na=$(dr_time "${L[5]}") || { echo "$B's prekey has no valid not_after"; return 1; }
  k=${L[4]}
  case $(dr_bech32 "$k") in      # the key's type is its human-readable part, read before age is: age 1.3 encrypts to more types than the protocol defines, and to an SSH key
    age1pq) if ! age -r "$k" < /dev/null > /dev/null 2>&1; then
        echo "$B's prekey is post-quantum, and this age ($(age --version 2> /dev/null)) cannot encrypt to one: that takes age >= 1.3"; return 1
      fi ;;
    age*) echo "$B's prekey is an age recipient of a type this script cannot encrypt to, so nothing is sent"; return 2 ;;
    *) echo "$B's prekey is not an age key that age will encrypt to"; return 1 ;;
  esac
  echo "$s $k $na $c"
}
dr_resolve(){ # <address> [the mailbox dr_lookup read] → prints "<serial> <age recipient> <its signer's rank> <the statement's SHA-256>" only when EVERY check passes; otherwise there is nothing to encrypt to. The identity is the pinned one, or at first contact the served one, kept only once its prekey statement has verified. Without a mailbox read for it, it reads one, and keeps what verifies of the revocation of certificates it carries before the statement is checked against it
  local B=$1 d="$DR/peers/$1" f r s k na c sc h
  dr_isaddr "$B" || dr_refuse "not an address" || return 1
  dr_gone "$B"; case $? in      # a peer this mailbox holds a revocation of is refused before anything is asked, whatever the server now serves for it
    0) dr_err "REVOKED: $B is revoked, for good, and the revocation verifies: ask its owner for their new address"; return 1 ;;
    3) dr_refuse "the revocation kept for $B does not verify"; return 1 ;;
  esac
  if [ -n "${2-}" ] && [ -s "$2" ]; then cp "$2" "$DR/peer.json" || return 1
  else dr_look "$B" > "$DR/peer.json" || return 1
    dr_ismailbox "$DR/peer.json" && jq -c '{identity, revoked_certificates, revoked_certificates_signature}' "$DR/peer.json" > "$DR/rev.json" ||
      dr_refuse "the server's answer for $B is not one this client reads: one JSON object, each byte field base64" || return 1
    dr_take "$B"; [ $? != 3 ] || dr_refuse "what this mailbox keeps about $B does not verify, or could not be written" || return 1
  fi
  dr_shape "$DR/peer.json" mailbox && dr_bytes "$DR/peer.json" identity "$DR/new.doc" && dr_bytes "$DR/peer.json" prekey "$DR/peer.txt" && dr_bytes "$DR/peer.json" prekey_signature "$DR/peer.sig" &&
    dr_bytes "$DR/peer.json" certificate "$DR/peer.cert" && dr_bytes "$DR/peer.json" certificate_signature "$DR/peer.csig" ||
    dr_refuse "the server's answer for $B is not one this client reads: one JSON object, each byte field base64" || return 1
  f="$d/identity.doc"      # a pin always wins
  [ -e "$f" ] || { f="$DR/new.doc"; [ -s "$f" ] || dr_refuse "no identity for $B in the response" || return 1; }
  [ "$(dr_address "$f")" = "$B" ] || dr_refuse "the identity the server sent does not hash to $B" || return 1
  dr_idcheck "$f"; case $? in 0) ;;
    2) dr_refuse "$B's identity is of a key type this script does not verify, so nothing it signs can be checked here and nothing is sent"; return 1 ;;
    *) dr_refuse "$B's identity is not an identity document: its tag line, then an ML-DSA-87 key's SubjectPublicKeyInfo in its one form"; return 1 ;;
  esac
  [ -s "$DR/peer.txt" ] && [ -s "$DR/peer.sig" ] || dr_refuse "no prekey for $B in the response" || return 1
  r=$(dr_prekeycheck "$DR/peer.txt" "$DR/peer.sig" "$B" "$f" "$DR/peer.cert" "$DR/peer.csig"); case $? in 0) ;;
    2) jq -cn --arg m "REFUSED: $r" '{type:"error", code:"unsupported_prekey_type", detail:$m}' >&2; return 1 ;;      # a refusal with a code of its own: nothing is wrong with the statement
    *) dr_refuse "$r"; return 1 ;;
  esac
  read -r s k na c <<< "$r"
  sc=$(cat "$d/rank" 2> /dev/null || echo 0)      # a mailbox's statements are ordered by (c, p), their signer's rank first, then their own serial (PROTOCOL.md §5.3): a later signer outranks any serial under an earlier one, so a mailbox that moved to a new certificate is followed whatever serial it publishes
  [ "$c" -ge "$sc" ] || dr_refuse "rollback: $B's prekey is signed by a signer of rank $c, below one already seen" || return 1
  [ "$c" -gt "$sc" ] || [ "$s" -ge "$(cat "$d/serial" 2> /dev/null || echo 0)" ] || dr_refuse "rollback: $B's prekey serial $s is below one already seen" || return 1
  dr_certrevoked "$B" "$c"; case $? in      # by what this mailbox holds, which the read above kept: only the identity's own signature revokes a certificate
    0) dr_refuse "$B's prekey is signed under a certificate its identity has revoked: its owner must publish a new one"; return 1 ;;
    3) dr_refuse "the revocation of certificates kept for $B does not verify"; return 1 ;;
  esac
  dr_meet "$B" "$f" && dr_putline "$d/serial" "$s" && dr_putline "$d/rank" "$c" || return 1      # the floor is the latest (c, p) seen on a statement that verified (PROTOCOL.md §6), so a statement refused below as ended still stops an earlier one
  [ "$na" -gt "$(dr_now)" ] || dr_refuse "$B's prekey has expired: its owner must publish a new one" || return 1
  [ "$na" -le $(($(dr_now) + 8*86400 + 3600)) ] || dr_refuse "$B's prekey ends further ahead than any server takes, 8 days and an hour" || return 1      # a statement no server takes, so a stolen working key's statement lasts no longer than an honest one (PROTOCOL.md §6)
  h=$(sha256sum < "$DR/peer.txt" | cut -c1-64) && dr_hex "$h" || return 1      # the statement's bytes as served, never its signature or its certificate (PROTOCOL.md §11.10)
  dr_put "$DR/peer.txt" "$d/prekey.txt" && dr_put "$DR/peer.sig" "$d/prekey.sig" || return 1      # the statement accepted, recorded only after every check passed
  echo "$s $k $c $h"
}
dr_put(){ local d; d=$(dirname "$2") && cp "$1" "$2.new" && sync "$2.new" && mv "$2.new" "$2" && sync "$d"; }      # <file> <path> → <path> holds the file's bytes, on disk before this returns: written beside it, synced, moved into place, and its directory synced, as the Go client's writeFile does. A crash leaves the old file or the new one, never an empty one
dr_putline(){ local d; d=$(dirname "$1") && printf '%s\n' "$2" > "$1.new" && sync "$1.new" && mv "$1.new" "$1" && sync "$d"; }      # <path> <value> → dr_put of the value alone on its line
dr_putout(){ local d; d=$(dirname "$1") && "${@:2}" > "$1.new" && sync "$1.new" && mv "$1.new" "$1" && sync "$d" || { rm -f "$1.new"; return 1; }; }      # <path> <command> [args] → dr_put of what the command prints: a command that fails or is stopped midway leaves no file cut short
dr_meet(){ local d="$DR/peers/$1"; mkdir -p "$d" && { [ -e "$d/identity.doc" ] || dr_put "$2" "$d/identity.doc"; }; }      # <address> <its checked identity document> → pinned, unless it is already: called only for an identity that signed something this mailbox verified

# recipe: revocation
dr_revcheck(){ # <address> <identity document> <signature> → 0 only for a revocation of that address: the document hashes to it and is one this script verifies, and the signature is that identity's OWN over the fixed statement, built here from the address (PROTOCOL.md §10.1). It is verified under the identity's key alone, so a working key's signature is not taken: a working key can be stolen without the identity, and must not end the address
  dr_idcheck "$2" "$1" && printf 'dromas-revoke-v1\n%s\n' "$1" > "$DR/revoke.stmt" && tail -c +20 "$2" > "$DR/key.spki" && dr_verify "$DR/key.spki" "$DR/revoke.stmt" "$3"
}
dr_gone(){ # <address> → 0 if this mailbox holds a revocation of it: peers/<address>/revoke.sig beside its pinned identity, or revoked.sig for this mailbox's own. It is checked again each time. 1 if none is kept. 3 if one is kept and does not verify: a fault of this mailbox, never a quiet "not revoked"
  local d="$DR/peers/$1/identity.doc" s="$DR/peers/$1/revoke.sig"
  [ "$1" != "$(cat "$DR/address" 2> /dev/null)" ] || { d="$DR/identity.doc"; s="$DR/revoked.sig"; }
  [ -e "$s" ] || return 1
  dr_revcheck "$1" "$d" "$s" || return 3
}
dr_certscheck(){ # <address> <identity document> <statement> <signature> → the serial it revokes through, only for a revocation of that address's certificates: signed by its identity's OWN key, as a revocation of the address is, so a certificate cannot revoke another, or itself, and in its one exact form, the tag, the address and a serial, each on a line ending in LF, and nothing else (PROTOCOL.md §10.2). The serial is from 1 to 2^53 - 1 with no leading zero, compared by bash, whose numbers are exact there where awk's are not
  local L
  dr_idcheck "$2" "$1" && tail -c +20 "$2" > "$DR/key.spki" && dr_verify "$DR/key.spki" "$3" "$4" || return 1
  mapfile -t L < "$3"
  [ "$(printf '%s\n' "${L[@]}" | sha256sum)" = "$(sha256sum < "$3")" ] || return 1      # the file against itself rebuilt from its lines: every line ends in LF, and nothing is in it that a shell variable drops (a NUL)
  [ ${#L[@]} -eq 3 ] && [ "${L[0]}" = dromas-revoke-certs-v1 ] && [ "${L[1]}" = "$1" ] && [[ ${L[2]} =~ ^[1-9][0-9]{0,15}$ ]] && [ "${L[2]}" -le 9007199254740991 ] || return 1
  echo "${L[2]}"
}
dr_certskept(){ # <address> → the serial through which this mailbox holds that address's certificates revoked, checked again as it is read. It is kept as the record that carries it, one line of JSON {type, identity, revoked_certificates, revoked_certificates_signature}: peers/<address>/revoked-certs.json beside the pinned identity, or revoked-certs.json for this mailbox's own. 1 if none is kept. 3 if one is kept and does not verify under the identity this mailbox holds for the address: a fault of this mailbox, never a quiet "nothing revoked"
  local d="$DR/peers/$1/identity.doc" f="$DR/peers/$1/revoked-certs.json"
  [ "$1" != "$(cat "$DR/address" 2> /dev/null)" ] || { d="$DR/identity.doc"; f="$DR/revoked-certs.json"; }
  [ -e "$f" ] || return 1
  dr_shape "$f" record && dr_bytes "$f" revoked_certificates "$DR/kept.certs" && dr_bytes "$f" revoked_certificates_signature "$DR/kept.csig" &&
    dr_certscheck "$1" "$d" "$DR/kept.certs" "$DR/kept.csig" || return 3
}
dr_keepcerts(){ # <address> <identity document> <statement> <signature> → keeps the revocation of the address's certificates, if it verifies and runs through a higher serial than the one this mailbox holds: the highest stands, and a certificate once revoked stays so. One that does not verify, or runs no higher, changes nothing. 1 only for a fault of this mailbox
  local f="$DR/peers/$1/revoked-certs.json" v h
  [ "$1" != "$(cat "$DR/address" 2> /dev/null)" ] || f="$DR/revoked-certs.json"
  v=$(dr_certscheck "$1" "$2" "$3" "$4") || return 0
  h=$(dr_certskept "$1"); case $? in 0) [ "$v" -gt "$h" ] || return 0 ;; 1) ;; *) return 1 ;; esac
  [ "$f" = "$DR/revoked-certs.json" ] || dr_meet "$1" "$2" || return 1
  dr_b64 "$2" > "$f.i" && dr_b64 "$3" > "$f.l" && dr_b64 "$4" > "$f.g" && jq -cn --rawfile i "$f.i" --rawfile l "$f.l" --rawfile g "$f.g" '{type:"revocation_record", identity:$i, revoked_certificates:$l, revoked_certificates_signature:$g}' > "$f.new" && sync "$f.new" && mv "$f.new" "$f" && sync "$(dirname "$f")" && rm -f "$f.i" "$f.l" "$f.g"      # one file, moved into place whole and on disk before anything reads it: a statement is never kept without the signature that goes with it
}
dr_keep(){ # <address> <its identity document> <signature> → the revocation, kept for good: called only once dr_revcheck took it. A revoked address stays revoked
  if [ "$1" = "$(cat "$DR/address" 2> /dev/null)" ]; then dr_put "$3" "$DR/revoked.sig"; else dr_meet "$1" "$2" && dr_put "$3" "$DR/peers/$1/revoke.sig"; fi
}
dr_record(){ # <record> → the address it is a revocation of, only if it verifies; its parts are left in $DR/rev.doc and $DR/rev.sig. A record is one line of JSON, {type, identity, revocation_signature}: its type, revocation_record or left out (dr_shape), then the identity document and the signature, each base64
  local A
  dr_isrecord "$1" && dr_bytes "$1" identity "$DR/rev.doc" && dr_bytes "$1" revocation_signature "$DR/rev.sig" || return 1
  A=$(dr_address "$DR/rev.doc") && dr_revcheck "$A" "$DR/rev.doc" "$DR/rev.sig" && printf '%s\n' "$A"
}
dr_isrecord(){ # <file> → 0 only for a record: an answer dr_shape takes as a record, and each of its four byte members base64, or left out. What it holds is checked by whoever uses it
  local m r=0
  dr_shape "$1" record || return 1
  for m in identity revocation_signature revoked_certificates revoked_certificates_signature; do dr_bytes "$1" $m "$DR/record.part" || { r=1; break; }; done
  rm -f "$DR/record.part"; return $r
}
dr_ismailbox(){ # <file> → 0 only for a mailbox: an answer dr_shape takes as a mailbox, and each of its byte members base64, or left out. What it holds is checked by whoever uses it
  local m r=0
  dr_shape "$1" mailbox || return 1
  for m in identity prekey prekey_signature certificate certificate_signature revoked_certificates revoked_certificates_signature; do dr_bytes "$1" $m "$DR/mailbox.part" || { r=1; break; }; done
  rm -f "$DR/mailbox.part"; return $r
}
dr_take(){ # <address> → keeps what verifies of $DR/rev.json, a server's answer about the address: a revocation of its certificates, of the address, or both. 0: this mailbox now holds a revocation of the address. 1: it does not: what the answer showed of one does not verify, which counts as nothing shown. 3: a fault of this mailbox
  if dr_bytes "$DR/rev.json" identity "$DR/rev.doc" && dr_bytes "$DR/rev.json" revoked_certificates "$DR/rev.certs" && [ -s "$DR/rev.certs" ] &&
    dr_bytes "$DR/rev.json" revoked_certificates_signature "$DR/rev.csig"; then      # a revocation of certificates rides in the same record. It is taken or not on its own: the address may well go on
    dr_keepcerts "$1" "$DR/rev.doc" "$DR/rev.certs" "$DR/rev.csig" || return 3
  fi
  [ "$(dr_record "$DR/rev.json")" = "$1" ] || return 1
  dr_keep "$1" "$DR/rev.doc" "$DR/rev.sig" || return 3
}
dr_lookup(){ # <address> → reads the address's mailbox from this mailbox's server (GET /v1/<address>, dr_look), and keeps what verifies of the revocations it carries. A mailbox served carries the revocation of its certificates the server holds, and a revoked address is answered 410 mailbox_revoked with its record. The mailbox served is left in $DR/mailbox.json, for the seal that follows. 0: this mailbox holds a revocation of the address, and that is final. 1: none: the server served the mailbox, or holds no such mailbox, or said revoked and showed nothing that verifies, which comes to the same: only the identity's own signature revokes. 2: no answer from the mailbox's own server, which is not "none". 3: a fault of this mailbox: what it keeps for the address does not verify, or cannot be written
  local r
  rm -f "$DR/mailbox.json"
  dr_gone "$1"; case $? in 0) return 0 ;; 3) return 3 ;; esac
  if dr_look "$1" > "$DR/look.json" 2> "$DR/read.err"; then dr_ismailbox "$DR/look.json" || return 2; mv "$DR/look.json" "$DR/mailbox.json"      # a 2xx that is no mailbox is no answer, as one that is no JSON is
    jq -c '{identity, revoked_certificates, revoked_certificates_signature}' "$DR/mailbox.json" > "$DR/rev.json" && dr_take "$1"; r=$?; [ $r = 1 ] || return $r
  else case $(dr_code) in
    mailbox_revoked) dr_takerecord "$1"; r=$?; [ $r = 1 ] || return $r ;;      # the record it carries proves itself, or counts as nothing shown
    mailbox_not_found) ;;
    *) cat "$DR/read.err" >&2; return 2 ;; esac; fi      # no answer: its error line, the status, the code and the wait, and none of the server's words
  return 1
}
dr_revocations(){ # <address> → reads the address's revocations from this mailbox's server (GET /v1/<address>/revocation), which a server keeps with a mailbox there or none (PROTOCOL.md §11.15), and keeps what verifies: dr_lookup's answer. dr_judge's, for each sender in a drain (PROTOCOL.md §12.3 check 7), and dr_renew's, for a mailbox its server holds no more. A revocation of the address this mailbox keeps answers with no call. A record served and revocation_not_found are answers, and anything else is none: a record that is no record, and revoked with nothing that verifies, among them (PROTOCOL.md §12.3 check 7)
  local r w=$1; [ "$1" != "$(cat "$DR/address" 2> /dev/null)" ] || w="this mailbox"
  dr_gone "$1"; case $? in 0) return 0 ;; 3) return 3 ;; esac
  if dr_api GET "/v1/$1/revocation" > "$DR/rev.json" 2> "$DR/read.err"; then
    dr_isrecord "$DR/rev.json" || { dr_refuse "the server's answer for $w's revocations is not one this client reads: a record, each byte field base64"; return 2; }      # a 2xx that is no record is no answer, as one that is no JSON is (PROTOCOL.md §12.3 check 7)
    dr_take "$1"; return
  fi
  case $(dr_code) in
    mailbox_revoked) dr_takerecord "$1"; r=$?; [ $r = 1 ] || return $r; cat "$DR/read.err" >&2; return 2 ;;      # the record it carries proves itself; without one that verifies, the server's word is no answer
    revocation_not_found) ;;
    *) cat "$DR/read.err" >&2; return 2 ;;
  esac
  return 1
}
dr_takerecord(){ # <address> → keeps what verifies of the record a 410 mailbox_revoked carries, in $DR/error.json: dr_take's answer, or 1 where it carries no record
  jq -ce '.record | objects' "$DR/error.json" > "$DR/rev.json" 2> /dev/null && dr_isrecord "$DR/rev.json" || return 1
  dr_take "$1"
}
dr_finished(){ # → 0 while this mailbox may act as its address. 1: it holds its own revocation, which verifies, and signs nothing more as that address, no pass, no message and no statement, whatever any server answers: a server that never saw the revocation would take it all (PROTOCOL.md §12.5). It still asks and keeps records, which carry no pass. 3: the one it keeps does not verify, a fault of this mailbox, which stops the same. A revocation of its certificates stops nothing: it makes none, and its identity, which signs all it says, is ended only by revoking the address (PROTOCOL.md §10.2)
  dr_gone "$(cat "$DR/address" 2> /dev/null)"; case $? in 1) return 0 ;; 0) return 1 ;; *) return 3 ;; esac
}
dr_done(){ # <what dr_finished returned> → says on stderr why this mailbox acts as its address no more
  case $1 in
    1) dr_err "REVOKED: this mailbox's own address is revoked, for good, and the revocation verifies. It can send and receive nothing more: make a new mailbox and give its address to those who write to this one" ;;
    *) dr_refuse "this mailbox's own revocation (revoked.sig) does not verify: a fault of this mailbox, which acts as its address no more until it is put right" ;;
  esac
  return 1
}
dr_own(){ # after a call as this mailbox failed: if the server said this mailbox is revoked, asks it for the revocation, and says which it is. A server's word revokes nothing
  [ "$(dr_code)" = mailbox_revoked ] || return 0
  if dr_lookup "$(cat "$DR/address")"; then dr_err "REVOKED: this mailbox's own address is revoked, for good, and the revocation verifies. It can send and receive nothing more: make a new mailbox and give its address to those who write to this one"
  else dr_err "the server showed no revocation of this mailbox that verifies, so this mailbox does not take itself as revoked"; fi
}

# recipe: send
dr_uuid(){ local h; h=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n'); printf '%s-%s-4%s-%x%s-%s\n' "${h:0:8}" "${h:8:4}" "${h:13:3}" $(( 0x${h:16:1} & 3 | 8 )) "${h:17:3}" "${h:20:12}"; }
dr_send(){ # <link or address> [body file] → one message, posted now or not at all: its envelope built once, then sealed and posted (dr_post), and nothing kept to post again. A send that fails says so and leaves nothing: run it again, and if the first post's answer was lost its reader gets two messages, under two msg_ids
  dr_held || { dr_lock dr_send "$@"; return; }
  dr_matched || return      # nothing sent on records that do not match prekeys/
  local B f A id
  f=${2-}; A=$(cat "$DR/address") && B=$(dr_dest "${1-}") || return 1
  { if [ -n "$f" ]; then cat < "$f"; else cat; fi; } > "$DR/body.new" 2> /dev/null && mv "$DR/body.new" "$DR/body.txt" || { rm -f "$DR/body.new"; dr_err "the body${f:+ file $f} could not be read: nothing is sent"; return 1; }; f="$DR/body.txt"      # read ONCE, from the file named or stdin, into a new file moved into place: every check below and the envelope read these bytes, so a body from a pipe is sent, one changed after its check is not, and a body named $DR/body.txt is not emptied before it is read
  iconv -f UTF-8 -t UTF-8 < "$f" > /dev/null 2>&1 || { dr_spent; dr_refuse "the body is not UTF-8 text"; return 1; }
  id=$(dr_uuid) || { dr_spent; return 1; }
  jq -cn --arg from "$A" --arg to "$B" --arg id "$id" --argjson t "$(dr_now)" --arg i "$(dr_b64 "$DR/identity.doc")" --rawfile body "$f" \
    '{v:1, from:$from, to:$to, sent_at:($t|todate), msg_id:$id, identity:$i, body:$body}' > "$DR/send.P" 2> /dev/null || { dr_spent; dr_err "the envelope could not be built: nothing is sent"; return 1; }      # ONE line, ending in a line feed: exactly the bytes that are signed. It carries this mailbox's identity document, so its reader need not ask the server who wrote it
  why=$(dr_envcheck "$DR/send.P" "$A" "$B") || { dr_spent; dr_refuse "nothing is sent, since its reader would refuse this message: ${why#*: }"; return 1; }      # read back as its reader will, and as dr_seal does
  dr_post "$B" "$DR/send"; local rc=$?; dr_spent; return $rc
}
dr_spent(){ rm -f "$DR/body.txt" "$DR/send.P" "$DR/seal.P" "$DR/seal.sig" "$DR/seal.age" "$DR/seal.query" "$DR/mailbox.json" "$DR/receipt.json"; }      # what a send wrote to post its message, gone once it is posted or refused: the body, the envelope, its seal, the mailbox it was sealed to and the server's receipt. sent/ is the record of what was sent
dr_agehead(){ echo 1627; }      # <age recipient> → the size of an age file's header for one key of its type, mlkem768x25519, the one a prekey has: its fields are fixed-size, so as age writes it, it never varies
dr_sealed(){ echo $(($(dr_agehead "$2") + 16 + $1 + 16 * ($1 > 65536 ? ($1 + 65535) / 65536 : 1))); }      # <plaintext bytes> <age recipient> → the size of the age file holding them: the header, a 16-byte nonce, and a 16-byte tag after each 64 KiB chunk
dr_blocks(){ # <size> → the size rounded up to a whole number of blocks. A block is 1/16 of the size, rounded up to a power of two, and never under 1 KiB: 1 KiB blocks up to 16 KiB, 2 KiB up to 32 KiB, and on
  local b=1024; while [ $((16 * b)) -lt "$1" ]; do b=$((b * 2)); done; echo $((($1 + b - 1) / b * b))
}
dr_padding(){ # <message bytes: the envelope's line and its signature> <age recipient> → "<padding bytes> <age file size>": the padding after the signature that makes the age file a whole number of blocks, so the server sees a message's size only to within a block. A message already on a block gets none
  local n=$1 s c; s=$(dr_blocks "$(dr_sealed "$n" "$2")"); c=$((s - $(dr_agehead "$2") - 16))      # what a file of that size has for its chunks, each with its tag
  echo "$((c - 16 * (c > 65552 ? (c + 65551) / 65552 : 1) - n)) $s"
}
dr_seal(){ # <address> <envelope stem> [the mailbox dr_lookup read] → what to post: $DR/seal.age, the envelope <stem>.P dated at this post ($DR/seal.P: its sent_at this clock, and nothing else changed, as a signed request's time is when it was signed, made anew for each attempt), signed by this mailbox's identity, then the line, its raw 4,627-byte signature and the padding encrypted to the recipient's VERIFIED prekey (PROTOCOL.md §9.2); and $DR/seal.query, the query that names that prekey statement. The envelope names its recipient, so the signature holds for that recipient only. The envelope is read as its recipient will read it first. A seal is made for one post and never kept: dr_post seals the envelope again for its one retry
  local B=$1 o=$2 s="$DR/seal" A r k f t why ps pc ph d; rm -f "$s.P" "$s.sig" "$s.age" "$s.query"; A=$(cat "$DR/address") || return 1
  why=$(dr_envcheck "$o.P" "$A" "$B") && [ "$(wc -l < "$o.P")" -eq 1 ] && [ "$(jq -r .identity "$o.P")" = "$(dr_b64 "$DR/identity.doc")" ] || dr_refuse "the envelope is not one this mailbox made for that address${why:+: $why}" || return 1
  d=$(jq -nr --argjson t "$(dr_now)" '$t | todate') && jq -c --arg d "$d" '.sent_at = $d' "$o.P" > "$s.P" || return 1      # written again by jq, as dr_send wrote it: the script seals only an envelope it has just built
  r=$(dr_resolve "$B" "${3-}") && read -r ps k pc ph <<< "$r" && [ -n "$ph" ] || return 1
  dr_finished || { dr_done $?; return 1; }      # at every signature, as at every pass and statement
  dr_sign "$s.P" "$s.sig" || dr_refuse "the identity did not sign the message whole: nothing is sent" || return 1
  read -r f t <<< "$(dr_padding $(($(wc -c < "$s.P") + $(wc -c < "$s.sig"))) "$k")" && [ -n "$t" ] || return 1
  { cat "$s.P" "$s.sig" && head -c "$f" /dev/zero | tr '\0' .; } | age -r "$k" > "$s.age" || return 1
  [ "$(wc -c < "$s.age")" -eq "$t" ] || { rm -f "$s.age"; dr_refuse "the encrypted message is not the $t bytes its padding was made for: it is not sent at a size that tells its length"; return 1; }
  printf 'prekey_sha256=%s\n' "$ph" > "$s.query"      # the prekey statement is named by the SHA-256 of its bytes as served, in lowercase hex (dr_resolve; PROTOCOL.md §11.10). The body is the age file as it is, and no signature is beside it: the server knows the sender from the pass the post carries
}
dr_post(){ # <address> <envelope stem> → seals it and POSTs it; on 409 prekey_superseded, seals the SAME envelope again, once, to the mailbox read again. Before each seal, the recipient's mailbox is read (dr_lookup), and the seal is made to what this mailbox then holds, dated after that read. A post that fails is told, and nothing is kept
  local B=$1 o=$2 c try
  dr_finished; c=$?; case $c in      # a mailbox that holds its own revocation can never deliver it: every reader that holds the revocation refuses its messages, whenever they were signed
    0) ;;
    1) dr_err "REVOKED: this mailbox's own address is revoked, for good, and the revocation verifies, so its messages can never be delivered: nothing is sent"; return 1 ;;
    *) dr_done $c; return 1 ;;
  esac
  for try in first retry; do
    rm -f "$DR/error.json"
    dr_lookup "$B"; case $? in      # asked before every post, the retry's included: what verifies is kept, and "none held" is the server's word, kept nowhere
      0) dr_err "REVOKED: $B is revoked, for good, and the revocation verifies, so it can never be delivered: nothing is sent"; return 1 ;;
      1) rm -f "$DR/error.json" ;;      # its 404 is an answer, and not one about the message
      2) rm -f "$DR/error.json"; dr_err "the mailbox $B could not be read, so nothing is sent"; return 1 ;;      # no answer is not "none held". Whatever code the failed lookup carried is no answer about the message
      *) dr_refuse "what this mailbox keeps about $B does not verify, or could not be written: nothing is sent"; return 1 ;;
    esac
    dr_seal "$B" "$o" "$DR/mailbox.json" && dr_owner POST "/v1/$B/messages?$(cat "$DR/seal.query")" "$DR/seal.age" > "$DR/receipt.json" && dr_receipt && { dr_sent "$B"; return; }      # sealed to the mailbox the lookup read, and dated once it was read
    [ "$try" = first ] && [ "$(dr_code)" = prekey_superseded ] || break      # a newer prekey: the same envelope, sealed again once, to the mailbox read again
  done
  c=$(dr_code)
  case $c in mailbox_revoked) dr_lookup "$B" ;; sender_revoked) dr_lookup "$(cat "$DR/address")" ;; esac      # a server's "revoked" is checked: with the revocation in hand it is final, and without one it is a call that failed
  if dr_gone "$B" || dr_gone "$(cat "$DR/address")"; then dr_err "REVOKED: the revocation verifies, so it can never be delivered: nothing is sent"; return 1; fi
  case $c in
    mailbox_revoked | sender_revoked) dr_err "the server showed no revocation that verifies, so this mailbox does not take that address as revoked: nothing is sent" ;;
    *) dr_err "nothing is sent" ;;
  esac
  return 1
}
dr_receipt(){ # → 0 only for a receipt in $DR/receipt.json that names the ciphertext this mailbox posted, $DR/seal.age (its id the SHA-256 of it, PROTOCOL.md §11.10), and whose times are times. Anything else is no receipt, and nothing is recorded as sent
  dr_shape "$DR/receipt.json" receipt && jq -e --arg h "$(sha256sum < "$DR/seal.age" | cut -c1-64)" '.id == $h and all(.received_at, .expires_at; test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\\z"))' "$DR/receipt.json" > /dev/null 2>&1 &&      # compared in jq: $(…) drops trailing LFs and every NUL, so a time is held to its form there before dr_time reads it
    dr_time "$(jq -r '.received_at | strings' "$DR/receipt.json")" > /dev/null && dr_time "$(jq -r '.expires_at | strings' "$DR/receipt.json")" > /dev/null && return 0
  dr_refuse "the server's receipt does not name the ciphertext this mailbox posted, or its times are not times: it is not recorded as sent"
}
dr_sent(){ # <address> → sent/<address>.<msg_id>.json, one line, {"envelope":…,"receipt":…}: the envelope as the post that was taken dated and signed it ($DR/seal.P), as the recipient's inbox/ keeps it, and the server's receipt; and a sent line: the server's id, the msg_id and the address, both from the envelope posted. sent/ is yours to prune
  local m t; m=$(jq -r .msg_id "$DR/seal.P") && t="$DR/sent/$1.$m.json" || return 1
  mkdir -p "$DR/sent" && dr_putout "$t" dr_line "$DR/seal.P" "$DR/receipt.json" || { dr_err "sent, but not recorded in sent/"; return 1; }
  dr_out sent --arg id "$(jq -r .receipt.id "$t")" --arg msg_id "$m" --arg to "$1"
}

# recipe: receive
dr_recv(){ # drains the mailbox, a page at a time, up to a drain's limits. ACCEPT → inbox/ and a message line on stdout. REFUSED → refused/, never delivered, and a refused line on stdout. Both are acked
  dr_held || { dr_lock dr_recv "$@"; return; }
  dr_drain; local rc=$? at; at=$(dr_now) && dr_prune "$at"; return $rc      # prekeys, current or retired, deleted by this machine's clock, whether or not the server answered: a server that refuses the mailbox cannot keep them (PROTOCOL.md §12.4, §15.3)
}
dr_drain(){ # lists the oldest page, fetches and acks it, and lists again while total_count says more remain. Stops at a transient error or a fault of this mailbox, leaving the rest on the server for the next drain. And at a number of messages and of lists (below): a server that lists messages without end costs one run that much
  local B n i id k=0 lists=0 at; B=$(cat "$DR/address") || return 1
  dr_finished || { dr_done $?; return 1; }
  dr_matched || return      # nothing listed, fetched or acked on records that do not match prekeys/
  rm -f "$DR/asked"      # the senders this drain has asked the server about: one lookup each
  while :; do
    [ $((lists += 1)) -le 100 ] || { dr_out more --arg detail "this run stopped at the most one drain takes: run recv again for the rest, which is still on the server"; return 0; }
    dr_owner GET "/v1/$B/messages" > "$DR/list.json" || { dr_own; return 1; }
    [ "$lists" -gt 1 ] || { at=$(dr_now) && dr_forget "$at"; } || return 1      # the replay set pruned only once the server has answered the list, by the clock read then: a clock more than 5 minutes off the server's Date is stopped at that answer first (dr_datecheck), and at a server that sends no Date, one more than 5 minutes ahead, or 60 or more behind, at its pass
    dr_shape "$DR/list.json" list && n=$(jq -r '.messages | length' "$DR/list.json") || { dr_err "the server's list of messages is not one this client reads: the messages stay on the server"; return 1; }
    for ((i = 0; i < n; i++)); do
      id=$(jq -r --argjson i "$i" '.messages[$i].id | strings | select(test("\\A[0-9a-f]{64}\\z"))' "$DR/list.json") && dr_hex "$id" || continue      # tested in jq: $(…) drops trailing LFs and every NUL
      [ $((k += 1)) -le 1000 ] || { dr_out more --arg detail "this run stopped at the most one drain takes: run recv again for the rest, which is still on the server"; return 0; }
      if ! grep -q "^$id " "$DR/seen" 2> /dev/null; then jq -c --argjson i "$i" '.messages[$i]' "$DR/list.json" > "$DR/entry.json" && dr_one "$B" "$id" "$DR/entry.json" || return 1; fi   # an id already handled is only acked again
      dr_owner DELETE "/v1/$B/messages/$id" > /dev/null || [ "$(dr_code)" = message_not_found ] || return 1
    done
    [ "$(jq -r '.total_count // 0' "$DR/list.json")" -gt "$n" ] || return 0      # every message of the page is acked, so the next list answers the oldest left (PROTOCOL.md §12.3); an integer of at most 2^53 - 1 (dr_shape)
  done
}
dr_one(){ # <me> <id> <its list entry> → 0 once the message is judged and its verdict is on disk; 1 on a transient error or a fault of this mailbox, so it is not acked. The fetch answers the ciphertext alone, of the size the list gives; when it came, on the server's word, is the list entry's, and who sent it is its signature's: a from the entry carries is never read
  local B=$1 id=$2 m="$DR/msg" A why rc h z
  rm -f "$m.json" "$m.age" "$m.ins" "$m.sig" "$m.P" "$m.T" "$m.doc" "$m.cert" "$m.csig"
  cp "$3" "$m.json" && z=$(jq -r '.size // 0' "$m.json") || return 1      # an integer from 0 to 16 MiB, the protocol's largest ciphertext, or null, which is 0 (dr_shape's list; PROTOCOL.md §11.10)
  if dr_owner GET "/v1/$B/messages/$id" "" --max-filesize $((z > 0 ? z : 1)) > "$m.age"; then :      # no more than the list says it holds, and every size up to 16 MiB, the protocol's largest ciphertext, which every reader takes; the list's form holds the size to it (dr_shape; PROTOCOL.md §11.10, §12.3)
  elif [ "$(dr_code)" = message_not_found ]; then return 0      # already gone
  elif [[ $(dr_status) != 2?? ]]; then return 1; fi      # a 2xx that curl cut short is a body past its size
  [ "$(wc -c < "$m.age" 2> /dev/null)" = "$z" ] || { dr_err "the server's answer for message $id is not the $z bytes of ciphertext its list gives: it stays on the server"; return 1; }      # an answer that breaks its form, the server's fault and not the sender's: no verdict, and no ack
  h=$(sha256sum < "$m.age" | cut -c1-64)      # files are named by the hash computed here, never the server's id
  rm -f "$DR/said"; why=$(dr_judge "$B" "$m"); rc=$?; cat "$DR/said" 2> /dev/null; rm -f "$DR/said"      # what the judge met on the way is printed here: its stdout is its verdict
  if [ $rc -eq 0 ] || [ $rc -eq 2 ]; then [ "$h" = "$id" ] || { why="id_mismatch: the server's id for it is not the SHA-256 of its ciphertext"; rc=1; }; fi
  case $rc in
    0) A=$(jq -r .from "$m.P") && dr_putout "$DR/inbox/$h.json" dr_line "$m.P" && dr_seen "$A" "$m" "$h" || return 1      # stored, then seen, all on disk before the ack: a crash delivers again, never loses
       printf '{"type":"message","id":"%s","envelope":' "$h" && cat "$DR/inbox/$h.json" && echo '}' ;;      # the envelope the line inbox/ keeps, as its bytes are (jq would write the line breaks dr_line escaped), and only inside "envelope", so a member it gains later never meets the line's own (#356)
    2) dr_out duplicate --arg id "$h" --arg detail "a retry of a message already delivered: not delivered again" ;;
    3) dr_err "$why: nothing is judged or acked until this mailbox is fixed"; return 1 ;;
    4) dr_err "$why: the message stays on the server, and the next recv asks again"; return 1 ;;
    *) dr_putout "$DR/refused/$h.json" dr_kept "$m" "$h" && dr_putline "$DR/refused/$h.reason" "$why" || return 1      # what dr_kept keeps of the message, the id this script hashed and the ciphertext in base64, and beside it why: "<code>: <words>", this script's own words, never the message's
       dr_out refused --arg id "$h" --arg code "${why%%: *}" --arg detail "${why#*: }" ;;
  esac
}
dr_kept(){ # <message stem> <id> → the message as refused/ keeps it: the id this script hashed, and the ciphertext its fetch answered, <stem>.age, in base64; none of the server's strings, so nothing the server chose is there to be read
  local rc; dr_b64 "$1.age" > "$1.b64" && jq -cj -n --rawfile c "$1.b64" --arg id "$2" '{id: $id, ciphertext: $c}'; rc=$?; rm -f "$1.b64"; return $rc      # base64 of the bytes, a file of ASCII, which jq carries as it is
}
dr_judge(){ # <me> <message stem> → 0 only if EVERY check passes, in this order; 2 for a resend of an accepted msg_id; 1 refused, with "<code>: <words>" on stdout, the words this script's own and never the message's; 3 a fault of this mailbox, no verdict; 4 no answer from the server on whether the sender is revoked, no verdict. Who the sender is, is never asked of the server, nor read from its list: the message carries what proves it. The one thing asked is whether a revocation of that sender, or of its certificates, exists, and the answer proves itself
  local B=$1 m=$2 ids=() k n h A c f t
  for k in "$DR"/prekeys/*.agekey; do [ -e "$k" ] || continue; n=$(basename "$k" .agekey); grep -qxF -e "$n" "$DR/seen-keys" 2> /dev/null || continue      # only a key seen-keys names: one it does not name opens nothing until dr_restore has named it, a file whose name is no serial or one that appears during the drain among them
    age-keygen -y "$k" > /dev/null 2>&1 || { echo "cannot read the prekey key $k"; return 3; }
    ids+=(-i "$k"); done      # a key file age cannot read is a fault of this mailbox, which stops the drain: never a message refused for it
  [ ${#ids[@]} -gt 0 ] || { echo "this mailbox has no prekeys"; return 3; }
  age-inspect --json < "$m.age" > "$m.ins" 2> /dev/null; case $? in 0) ;;      # the stanzas counted as age reads them, before age is given any prekey: a file of many costs a reader a key agreement for each, with each prekey (PROTOCOL.md §12.3 check 1)
    1) echo "decrypt_error: age does not read it as an age file: nothing was decrypted"; return 1 ;;      # age-inspect's one refusal of a file
    *) echo "age-inspect, which counts a message's stanzas, did not run"; return 3 ;; esac      # missing, not executable or killed: a fault of this mailbox, which stops the drain, never a message refused for it
  case $(jq -r 'if .armor != false then "armoured" elif [.stanza_types[] | select(. == "mlkem768x25519")] | length != 1 then "stanzas" else "one" end' "$m.ins" 2> /dev/null) in one) ;;
    armoured) echo "decrypt_error: it is age's armoured text, not the binary format that every server takes as a send: nothing was decrypted"; return 1 ;;      # age -d would take it, and the Go client reads the binary format alone (PROTOCOL.md §9.4)
    stanzas) echo "decrypt_error: it is not encrypted to exactly one recipient of a prekey's type, as every server takes a send: nothing was decrypted"; return 1 ;;
    *) echo "cannot read what age-inspect printed"; return 3 ;; esac
  age -d "${ids[@]}" < "$m.age" > "$m.T" 2> /dev/null || { echo "decrypt_error: it does not decrypt with this mailbox's prekeys"; return 1; }
  A=$(dr_open "$B" "$m") || { echo "$A"; return 1; }; read -r A c <<< "$A"      # the sender, proved by what was decrypted, and its signer's rank
  t=$(dr_time "$(jq -r .sent_at "$m.P")") || { echo "cannot read the sent_at of what was decrypted"; return 3; }
  if ! grep -qxF -e "$A" "$DR/asked" 2> /dev/null; then      # the server is asked once for each sender in a drain, by a read of its revocations, which the server serves whether or not it holds the sender's mailbox. That it holds none is an answer; no answer is not, and the message then stays where it is
    dr_revocations "$A" >> "$DR/said"; case $? in 0) ;; 1) printf '%s\n' "$A" >> "$DR/asked" ;; 3) echo "what this mailbox keeps of its sender's revocations does not verify, or cannot be written"; return 3 ;; *) echo "whether its sender is revoked could not be asked"; return 4 ;; esac
  fi
  dr_gone "$A"; case $? in      # nobody can vouch for when a signature was made, so a revocation reaches back over everything that address signed
    0) echo "sender_revoked: its sender's address is revoked, and the revocation verifies: nothing signed for that address is taken, whenever it was signed"; return 1 ;;
    3) echo "the revocation kept for $A does not verify"; return 3 ;;
  esac
  dr_certrevoked "$A" "$c"; case $? in      # the same answer carried the sender's revocation of its certificates, if it has one: the address goes on, its identity's signature with it, and what a revoked certificate signed is refused
    0) echo "certificate_revoked: it is signed under a certificate its sender's identity has revoked: nothing signed under it is taken, whenever it was signed"; return 1 ;;
    3) echo "the revocation of certificates kept for $A does not verify"; return 3 ;;
  esac
  [ ! -e "$DR/seen" ] || [ -r "$DR/seen" ] || { echo "cannot read $DR/seen"; return 3; }
  h=$(sha256sum < "$m.age" | cut -c1-64)
  ! grep -q "^$h " "$DR/seen" 2> /dev/null || { echo "message_already_received: this ciphertext was already received"; return 1; }
  dr_meet "$A" "$m.doc" || { echo "cannot write under $DR/peers"; return 3; }
  ! grep -q " $A $(jq -r .msg_id "$m.P")\$" "$DR/seen" 2> /dev/null || return 2
}
dr_open(){ # <me> <message stem> → "<the sender's address> <its signer's rank>", only if what was decrypted, <stem>.T, is a message for this mailbox that its sender signed; otherwise "<code>: <words>", and 1. It leaves the envelope in <stem>.P, its signature in <stem>.sig, the sender's identity document in <stem>.doc, and the certificate the envelope carries, and the identity's signature over it, in <stem>.cert and <stem>.csig, each empty where it carries none
  local B=$1 m=$2 A c
  # Line 1 is the envelope, ending at the first LF; read from it, its signer's key type gives the signature's length, 4,627 bytes for ML-DSA-87, and those bytes after the LF are the signature. What follows is padding, never read. Each part has one place; nothing is searched for (PROTOCOL.md §9.2)
  head -n 1 "$m.T" > "$m.P"
  [ "$(tail -c 1 "$m.P" | od -An -tx1 | tr -d ' \n')" = 0a ] || { echo "malformed_message: what was decrypted has no line feed to end the envelope's line"; return 1; }      # compared as bytes: $(…) drops a NUL
  dr_envform "$m.P" || return 1
  jq -e '.from | . == null or type == "string"' "$m.P" > /dev/null 2>&1 || { echo "invalid_envelope: the envelope is malformed: its from is not what that field holds"; return 1; }
  dr_bytes "$m.P" identity "$m.doc" || { echo "invalid_identity: the envelope's identity is not base64 of an identity document"; return 1; }      # its bytes, compared as bytes
  [ -s "$m.doc" ] || { echo "invalid_identity: the envelope carries no identity document"; return 1; }
  dr_idcheck "$m.doc"; case $? in 0) ;;      # a well-formed document of a key type this script does not verify has its own code, once it is known to be the sender's
    2) jq -e --arg a "$(dr_address "$m.doc")" '.from == $a' "$m.P" > /dev/null 2>&1 || { echo "sender_mismatch: the envelope's from is not the address of the identity it carries"; return 1; }
       echo "unsupported_key_type: the sender's identity is of a key type this client does not verify"; return 1 ;;
    *) echo "invalid_identity: the envelope's identity document breaks its format"; return 1 ;;
  esac
  A=$(dr_address "$m.doc")      # the sender: the hash of the identity document the envelope carries. The document proves itself, and the signature must now verify under it
  jq -e --arg a "$A" '.from == $a' "$m.P" > /dev/null 2>&1 || { echo "sender_mismatch: the envelope's from is not the address of the identity it carries"; return 1; }
  dr_bytes "$m.P" certificate "$m.cert" && dr_bytes "$m.P" certificate_signature "$m.csig" || { echo "invalid_signature: the envelope's certificate or certificate_signature is not base64"; return 1; }      # the two come together, or neither does, which dr_signed holds
  if [ -s "$m.cert" ]; then dr_certkey "$m.cert"; case $? in 0) ;;      # the working key's type, before the signature is taken
    4) echo "unsupported_key_type: the sender's working key is of a key type this client does not verify"; return 1 ;;
    *) echo "invalid_signature: the envelope's certificate does not name a working key on its line 6"; return 1 ;;
  esac; fi
  tail -c +$(($(wc -c < "$m.P") + 1)) "$m.T" | head -c 4627 > "$m.sig"
  [ "$(wc -c < "$m.sig")" -eq 4627 ] || { echo "malformed_message: what was decrypted ends before the signature after the envelope's line does"; return 1; }
  c=$(dr_signed "$A" "$m.doc" "$m.sig" "$m.P" "$m.cert" "$m.csig"); case $? in      # over line 1 exactly as decrypted, never over anything rebuilt: by the identity, or under the certificate the envelope carries, which check 7 holds to the revocation of its certificates (dr_judge)
    0) ;; 2) echo "invalid_signature: the certificate of the key that signed it has ended"; return 1 ;;
    3) echo "invalid_signature: the certificate of the key that signed it has not begun, by this machine's clock"; return 1 ;;
    *) echo "invalid_signature: it is not signed for this mailbox by the sender's identity, or by a working key the sender's identity certified"; return 1 ;;
  esac
  dr_envcheck "$m.P" "$A" "$B" || return 1
  printf '%s %s\n' "$A" "$c"
}
dr_envform(){ # <envelope> → 0 only for one JSON object with no member named twice in any object in it: a name given twice could be read as two values of one signed text. Otherwise the reason, and 1
  local n; n=$(jq -n --stream '[inputs | if length == 2 then .[0] else .[0][:-1] end | select(length > 0 and (.[-1] | type) == "string")] | length' "$1" 2> /dev/null) &&      # every member of every object, as written: one named twice is counted twice here, and once below
    jq -en --argjson n "$n" '[inputs] | length == 1 and (.[0] | type == "object" and ([.. | objects | length] | add) == $n)' "$1" > /dev/null 2>&1 ||
    { echo "invalid_envelope: the envelope is not one JSON object with no member named twice"; return 1; }
}
dr_envcheck(){ # <envelope> <signer> <this mailbox> → 0 only for one JSON object, keys exact and none twice, checked in PROTOCOL.md §12.3 check 6's order: a body and fields that are strings, v the number 1, from the signer and to this mailbox, a msg_id, and sent_at no older than 7 days and no more than an hour ahead; otherwise the reason, and 1
  local e=$1 sa
  dr_envform "$e" || return 1
  jq -e 'has("body") and all(.from, .to, .msg_id, .sent_at, .subject, .in_reply_to, .supersedes, .identity, .certificate, .certificate_signature; . == null or type == "string") and .v == 1' "$e" > /dev/null 2>&1 ||
    { echo "invalid_envelope: the envelope is malformed: a body, fields that are strings, and v the number 1"; return 1; }      # in PROTOCOL.md §12.3 check 6's order: a body and every member of its type, v, to, msg_id, then the time
  jq -e --arg a "$2" '.from == $a' "$e" > /dev/null 2>&1 || { echo "sender_mismatch: the envelope's from is not the address of the identity that signed it"; return 1; }
  jq -e --arg b "$3" '.to == $b' "$e" > /dev/null 2>&1 || { echo "recipient_mismatch: the envelope's to is not this mailbox"; return 1; }
  jq -e '.msg_id | type == "string" and test("\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z")' "$e" > /dev/null 2>&1 || { echo "invalid_envelope: the envelope has no valid msg_id"; return 1; }
  jq -e '.sent_at | strings | test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\\z")' "$e" > /dev/null 2>&1 && sa=$(dr_time "$(jq -r .sent_at "$e")") || { echo "invalid_envelope: the envelope's sent_at is not a UTC timestamp to the second"; return 1; }      # its grammar tested in jq first: $(…) drops trailing LFs and every NUL
  [ "$sa" -ge $(($(dr_now) - 7*86400)) ] || { echo "message_expired: sent_at is older than 7 days"; return 1; }
  [ "$sa" -le $(($(dr_now) + 3600)) ] || { echo "message_not_yet_valid: sent_at is more than 60 minutes ahead of this machine's clock"; return 1; }
}
dr_line(){ # <checked envelope> [receipt] → the one line delivered: built from the checked fields, never the sender's bytes, without the identity document and with the certificate it was signed under, as the Go client keeps one, its group as the Go client reads one (PROTOCOL.md §9.1: sorted, each once, none where it lacks from or to), with U+0085, U+2028 and U+2029 escaped (Python's splitlines and Node's readline end lines there), every character of Unicode 18.0's Default_Ignorable_Code_Point, which nobody sees and a model reads (tag characters, BiDi controls, zero-width characters, variation selectors), the controls JSON leaves raw (U+007F and the C1 block, which a terminal can act on), and U+FFF9 to U+FFFB, which some renderers hide text between: the Go client's escapeUnseen, in its set and its form. With a receipt it is dr_sent's record, the envelope inside "envelope" and the receipt beside it
  jq -j --slurpfile r "${2:-/dev/null}" 'def h4: . as $n | [range(3; -1; -1) | ($n / pow(16; .) | floor) % 16] | map("0123456789abcdef"[.:. + 1]) | add;
    def dr_esc: if . > 65535 then (. - 65536) as $v | "\\u" + ((55296 + ($v / 1024 | floor)) | h4) + "\\u" + ((56320 + $v % 1024) | h4) else "\\u" + h4 end;      # a code point as JSON escapes it, lowercase, as Go writes it: a surrogate pair above U+FFFF
    ({v: 1, from, to, sent_at, msg_id} + ([{certificate}, {certificate_signature}] | map(select(.[] | . != null and . != "")) | add // {}) + {body} + ([{subject}, {in_reply_to}, {supersedes}] | map(select(.[] | . != null and . != "")) | add // {}) + (. as $x | .group | if type == "array" and all(.[]; type == "string") and any(.[]; . == $x.from) and any(.[]; . == $x.to) then {group: unique} else {} end)) as $e | ($r[0] | if . then {envelope: $e, receipt: {id, received_at, expires_at}} else $e end) | tojson | gsub("(?<c>[\\x{7F}-\\x{9F}\\x{2028}\\x{2029}\\x{AD}\\x{34F}\\x{61C}\\x{115F}-\\x{1160}\\x{17B4}-\\x{17B5}\\x{180B}-\\x{180F}\\x{200B}-\\x{200F}\\x{202A}-\\x{202E}\\x{2060}-\\x{206F}\\x{3164}\\x{FE00}-\\x{FE0F}\\x{FEFF}\\x{FFA0}\\x{FFF0}-\\x{FFF8}\\x{FFF9}-\\x{FFFB}\\x{1BCA0}-\\x{1BCA3}\\x{1D173}-\\x{1D17A}\\x{E0000}-\\x{E0FFF}])"; .c | explode[0] | dr_esc)' "$1"
}
dr_forget(){ # <Unix time, read once a server answered the list> → the replay set without the lines past 14 days and an hour from their sent_at by that reading: a retry, dated afresh, may be posted up to 7 days after a first copy that was delivered, and read up to 7 days after that, and an hour covers a clock that steps back by up to an hour. A clock stepped back further after a prune takes a pruned message again: a cost of a clock already wrong (PROTOCOL.md §15.7)
  local c=$(($1 - 14*86400 - 3600)); [ -e "$DR/seen" ] || return 0
  awk -v c="$c" '$2 >= c' "$DR/seen" > "$DR/seen.new" || return 1
  cmp -s "$DR/seen" "$DR/seen.new" && { rm -f "$DR/seen.new"; return 0; }      # nothing dropped: nothing written
  sync "$DR/seen.new" && mv "$DR/seen.new" "$DR/seen" && sync "$DR"      # on disk before it replaces the old one: a crash leaves the old set or the new, never an empty one
}
dr_covered(){ # <serial> → seen-keys names it, on disk: a prekey this mailbox made, whose messages its replay set saw
  grep -qxF -e "$1" "$DR/seen-keys" 2> /dev/null && return 0
  local new=; [ -e "$DR/seen-keys" ] || new=$DR
  printf '%s\n' "$1" >> "$DR/seen-keys" && sync "$DR/seen-keys" ${new:+"$new"}
}
dr_unnamed(){ # → 0 where prekeys/ holds a key age reads that seen-keys does not name, as after seen and seen-keys are lost with the keys kept, each such serial left in DR_FOUND for dr_restore; 1 where it holds none
  local k n; DR_FOUND=()
  for k in "$DR"/prekeys/*.agekey; do
    [ -e "$k" ] || continue
    n=$(basename "$k" .agekey); [[ $n =~ ^[1-9][0-9]{0,15}$ ]] || continue
    grep -qxF -e "$n" "$DR/seen-keys" 2> /dev/null || ! age-keygen -y "$k" > /dev/null 2>&1 || DR_FOUND+=("$n")      # a file age cannot read opens nothing: it is named once it holds a key
  done
  [ ${#DR_FOUND[@]} -gt 0 ]
}
dr_matched(){ # → 0 where this mailbox's records match its prekeys/: no key there that seen-keys does not name (dr_unnamed). Otherwise the error line, fatal, with the code restore_required, and 4, writing nothing: records lost or put back are a failure, and nothing is received, sent or renewed until its owner's init --restore (dr_restore)
  dr_unnamed || return 0
  jq -cn --arg m "REFUSED: this mailbox's records do not match its prekeys: prekeys/ holds ${#DR_FOUND[@]} prekeys seen-keys does not name, as after seen and seen-keys are lost, or put back from a copy older than a renewal, with prekeys/ kept. The mailbox receives, sends and renews nothing until its owner runs dromas.sh init --restore, which adopts those prekeys and renews. Records lost or put back have lost their replay set, so a message the mailbox accepted before may be delivered again" '{type:"error", fatal:true, code:"restore_required", detail:$m}' >&2
  return 4
}
dr_restore(){ # → init --restore's acknowledgement, under the lock: each key prekeys/ holds that seen-keys does not name (dr_unnamed) named there, on disk, and DR_ACKED set, so init renews (dr_init); then a restore line of what it found
  local n said="this mailbox's records match its prekeys: nothing to acknowledge, and nothing changed"; DR_ACKED=false
  if dr_unnamed; then
    for n in "${DR_FOUND[@]}"; do dr_covered "$n" || return 1; done
    DR_ACKED=true said="acknowledged the restore: adopted ${#DR_FOUND[@]} prekeys seen-keys did not name, and init renews now. The lost records took their replay set with them, so a message this mailbox accepted before may be delivered again"
  fi
  dr_out restore --argjson acknowledged "$DR_ACKED" --arg detail "$said"
}
dr_seen(){ # <sender> <message stem> <hash> → the message, in the replay set and on disk
  local new=; [ -e "$DR/seen" ] || new=$DR
  printf '%s %s %s %s\n' "$3" "$(dr_time "$(jq -r .sent_at "$2.P")")" "$1" "$(jq -r .msg_id "$2.P")" >> "$DR/seen" && sync "$DR/seen" ${new:+"$new"}
}

# recipe: new prekey (at least every 6 days and 22 hours)
dr_rekey(){ # → publishes a new prekey, signed by this mailbox's identity, under the lock: a NEW key at a new number, which this machine's clock gives, or the statement an earlier run signed and the server did not take, sent again as it is. Needs only the identity (dr_lock makes the mailbox's other files from it), so it also recovers a mailbox that lost its prekeys
  dr_held || { dr_lock dr_rekey; return; }
  dr_renew
}
dr_renew(){ # → what dr_rekey does, the lock held. A serial is signed ONCE
  local A r s t na p new gone u w at; A=$(cat "$DR/address") || return 1; mkdir -p "$DR/prekeys"
  dr_finished || { dr_done $?; return 1; }
  dr_matched || return      # nothing renewed on records that do not match prekeys/
  dr_api GET "/v1/$A" > "$DR/self.json" 2> "$DR/self.err" || case $(dr_code) in
    mailbox_not_found) gone=1 ;;      # 404: the server holds no mailbox here any more, past its record's expiry (PROTOCOL.md §13), so nothing is served to number above or to hold to its order, and the renewal goes as a registration
    mailbox_revoked) dr_takerecord "$A"; [ $? != 3 ] || return 1; dr_finished || { dr_done $?; return 1; }; cat "$DR/self.err" >&2; return 1 ;;      # 410: the address's record, kept once it verifies, so the mailbox signs nothing more here or at any server it is pointed at (PROTOCOL.md §12.5; #343)
    *) cat "$DR/self.err" >&2; return 1 ;;
  esac
  if [ -n "$gone" ]; then      # what is held of this mailbox's own revocations, at every renewal: from its server's answer, or for a mailbox it holds no more, which carries none, from its revocations alone
    dr_revocations "$A" > /dev/null; case $? in 2 | 3) return 1 ;; esac
  else
    dr_ismailbox "$DR/self.json" && jq -c '{identity, revoked_certificates, revoked_certificates_signature}' "$DR/self.json" > "$DR/rev.json" ||
      dr_refuse "the server's answer for this mailbox is not one this client reads: one JSON object, each byte field base64" || return 1
    dr_take "$A"; [ $? != 3 ] || return 1
  fi
  dr_finished || { dr_done $?; return 1; }      # a revocation of its own address, kept from the answer, stops it here (PROTOCOL.md §12.5)
  p=$(cat "$DR/serial" 2> /dev/null || echo 0); s=$p
  if [ -z "$gone" ]; then
    dr_bytes "$DR/self.json" identity "$DR/self.doc" && dr_bytes "$DR/self.json" prekey "$DR/self.txt" && dr_bytes "$DR/self.json" prekey_signature "$DR/self.sig" &&
      dr_bytes "$DR/self.json" certificate "$DR/self.cert" && dr_bytes "$DR/self.json" certificate_signature "$DR/self.csig" ||
      dr_refuse "the server's answer for this mailbox is not one this client reads: one JSON object, each byte field base64" || return 1
    [ -s "$DR/self.txt" ] && [ -s "$DR/self.sig" ] || dr_refuse "the server sent no prekey for this mailbox" || return 1
    r=$(dr_prekeycheck "$DR/self.txt" "$DR/self.sig" "$A" "$DR/identity.doc" "$DR/self.cert" "$DR/self.csig") || dr_refuse "this mailbox's current prekey, as served: $r" || return 1      # its own record, by every rule, its dates too, where PROTOCOL.md §12.4 asks for all but those: this script makes no certificate, so it stops at one it did not make either way: whether its identity signed it, and where it stands in the mailbox's order
    s=${r%% *}
    if [ "${r##* }" != 0 ]; then      # this mailbox makes no certificate, so a statement under one is not its own: its identity certified someone else's working key, and is in other hands, unless it is the owner's own, from a machine this mailbox was restored from. Said, and nothing renewed: a statement under a certificate stands above every one an identity signs (PROTOCOL.md §5.3), so none this mailbox can sign is later
      dr_out prekey_not_made --argjson serial "$s" --argjson certificate_serial "${r##* }" --arg at "$(jq -nr --argjson t "$(dr_now)" '$t | todate')" --arg detail "this mailbox's server served a prekey statement in its name, serial $s under certificate ${r##* }, that this mailbox did not make, under a certificate this mailbox did not make either: this mailbox's identity certified someone else's working key. Unless it is the owner's own, from the machine this mailbox was restored from, the identity is in other hands, and only revoking the address ends that (the Go client's dromas revocation publish, with the address in full)"
      dr_refuse "this mailbox's identity signs its statements, and a statement under a certificate stands above every one it signs: this script cannot renew past it. Revoke the address, or run this mailbox's identity with the Go client, which renews under a certificate"; return 1
    fi
    if ! cmp -s "$DR/self.txt" "$DR/prekeys/$s.txt"; then      # signed by this mailbox's identity and not a statement it made: unless it is its owner's own, from a machine this mailbox was restored from, the identity is in other hands. Said, and the renewal goes on: no certificate of its own is in doubt, so nothing waits (PROTOCOL.md §12.4)
      dr_out prekey_not_made --argjson serial "$s" --arg at "$(jq -nr --argjson t "$(dr_now)" '$t | todate')" --arg detail "this mailbox's server served a prekey statement in its name, serial $s, that this mailbox's identity signed and this mailbox did not make: unless it is the owner's own, from the machine this mailbox was restored from, the identity is in other hands, and only revoking the address ends that (the Go client's dromas revocation publish, with the address in full). This renewal goes above it"
    fi
    [ "$s" -ge "$p" ] || dr_refuse "rollback: the server serves this mailbox's prekey serial $s, before serial $p, which this mailbox published" || return 1
  fi
  t=$(ls "$DR/prekeys" | sed -n 's/\.agekey$//p; s/\.txt\.sig$//p' | sort -n | tail -n 1); new=1      # s is the highest number this mailbox knows of, its own and the server's, and the new statement goes above it under the same signer (PROTOCOL.md §5.3). t is the highest number this mailbox began a prekey at
  if [ "${t:-0}" -gt "$s" ]; then s=$t; new=; [ ! -s "$DR/prekeys/$s.txt.sig" ] || { [ -s "$DR/prekeys/$s.agekey" ] && na=$(dr_time "$(sed -n 6p "$DR/prekeys/$s.txt")") && [ "$na" -gt "$(dr_now)" ] && u=$(dr_time "$(cat "$DR/prekeys/$s.made" 2> /dev/null)") && [ "$u" -le "$(dr_now)" ] && w=$(dr_lifetime 2> /dev/null) && [ $((na - u)) -le "$w" ]; } || new=1; fi      # a number an earlier run took, and that nothing has passed since, is kept. Signed and never seen published: sent again AS IT IS until it expires, then a new number, and so is one made while the clock read ahead of where it reads now, which a server may not take until the clock catches up, and one whose key is gone (dr_prune), which nobody could read. Signed again, the same key would get 8 more days from a server that keeps what it refuses. Never signed: its key is used
  if [ -n "$new" ]; then [ "$s" -lt 9007199254740991 ] || dr_refuse "this mailbox's prekey serial is the highest there is, so no later statement can be made: the address cannot renew" || return 1; t=$(dr_now); s=$((t > s ? t : s + 1)); fi      # a new number: this machine's clock, in seconds, or one above the highest this mailbox knows of when the clock gives nothing higher. A mailbox restored from its identity knows only what the server shows: by the clock, its statement is above every one made before, on whatever machine
  [ -s "$DR/prekeys/$s.txt.sig" ] || rm -f "$DR/prekeys/$s.txt" "$DR/prekeys/$s.made"; dr_prekey "$s" || return 1
  if [ -n "$gone" ]; then u="/v1/$A"; w='{identity:$i}'; else u="/v1/$A/prekey"; w='{}'; fi      # a registration is the identity document, then what a new prekey carries
  jq -n --arg i "$(dr_b64 "$DR/identity.doc")" --arg p "$(dr_b64 "$DR/prekeys/$s.txt")" --arg g "$(dr_b64 "$DR/prekeys/$s.txt.sig")" "$w"' + {prekey:$p, prekey_signature:$g}' > "$DR/rekey.json"
  h=$(dr_pass new) && dr_authed "$h" PUT "$u" "$DR/rekey.json" > /dev/null || { dr_clock; dr_own; return 1; }      # a new pass, dated as the renewal is sent
  [ "$s" -le "$(cat "$DR/serial" 2> /dev/null || echo 0)" ] || dr_putline "$DR/serial" "$s" || return 1
  dr_keeppass || return 1
  at=$(dr_now) && dr_prune "$at" && dr_out prekey --argjson serial "$s" --arg not_after "$(sed -n 6p "$DR/prekeys/$s.txt")"      # by the clock read once the server took the renewal
}
dr_prune(){ # <Unix time> → deletes the key of every prekey, current or retired, past its deletion time by that reading of this machine's clock: its not_after + the 7 days a message is kept. Its statement stays, which the next renewal reads. dr_recv gives the reading after its drain, whether or not the server answered, dr_renew the one once the renewal was taken. After that, a message encrypted to it is unrecoverable. A clock far ahead deletes early (PROTOCOL.md §15.7). (The Go client also deletes retired ones sooner.)
  local f n na
  for f in "$DR"/prekeys/*.txt; do
    [ -e "$f" ] || continue
    n=$(basename "$f" .txt)
    na=$(dr_time "$(sed -n 6p "$f")") || continue
    [ "$1" -lt $((na + 7*86400)) ] || rm -f "$DR/prekeys/$n.agekey"
  done
}

# Run as a command, not sourced: the Go client's command line, for the commands this script has.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  dr_usage(){ sed -n '/^#   bash dromas\.sh /,/^#   The README/p' "$0" | sed 's/^#   //'; }      # the usage at the top
  dr_lines(){ dr_usage | awk -v w="bash dromas.sh $* " '/^bash dromas\.sh /{ on = index($0 " ", w) == 1 } /^The README/{ on = 0 } on'; }      # <words> → the usage lines of the commands they start
  dr_wrong(){ jq -cn --arg m "$1" --arg u "${2-}" --arg h "${3:-bash dromas.sh help}" '{type:"usage_error"} + (if $u != "" then {usage:$u} else {} end) + {help:$h, detail:$m}' >&2; exit 2; }      # <words> [usage] [help] → the usage_error line on stderr, as the Go client prints one: what was wrong, the command's usage, and the help to read. Nothing ran
  dr_cmd= dr_n=0 dr_min=0 dr_max=0      # the function the command line runs, how many words name it, and how many arguments it takes, at least and at most
  case ${1-} in init) dr_cmd=dr_init dr_n=1 dr_max=1 ;; addr | recv) dr_cmd=dr_$1 dr_n=1 ;; send) dr_cmd=dr_send dr_n=1 dr_min=1 dr_max=2 ;; esac
  case "${1-} ${2-}" in 'prekey renew') dr_cmd=dr_rekey dr_n=2 ;; esac
  dr_help=0
  for a; do case $a in --help | -h) dr_help=1 ;; esac; done      # anywhere after a command: its help, and nothing runs. -h works too, as in the Go client, and means nothing else
  if [ "${1-}" = help ] || { [ -z "$dr_cmd" ] && [ "${2-}" = help ]; }; then
    dr_help=1; [ "$1" = help ] && shift || set -- "$1"
    [ $# -eq 0 ] || case "${1-} ${2-}" in 'prekey '?*) dr_n=2 ;; ?*) dr_n=1 ;; esac
  fi
  if [ $dr_help = 1 ]; then      # help: the usage, or the lines of the command or group it names
    [ "$dr_n" -gt 0 ] || [ $# -eq 0 ] || [[ $1 = -* ]] || dr_n=1
    [ "$dr_n" -gt 0 ] || { dr_usage; exit 0; }
    out=$(dr_lines "${@:1:dr_n}"); [ -n "$out" ] && { echo "$out"; exit 0; }
    dr_wrong "dromas.sh has no command ${*:1:dr_n}"
  fi
  if [ -z "$dr_cmd" ]; then      # bare, a group alone, or a command it does not have
    if [ $# -eq 0 ]; then dr_wrong "dromas.sh takes a command: bash dromas.sh help lists them"
    elif [ -z "$(dr_lines "$1")" ]; then dr_wrong "dromas.sh has no command $1"
    elif [ -n "${2-}" ]; then dr_wrong "dromas.sh $1 has no command $2" "" "bash dromas.sh help $1"
    else dr_wrong "dromas.sh $1 takes a command: bash dromas.sh help $1 lists them" "" "bash dromas.sh help $1"; fi
  fi
  words=${*:1:dr_n}; shift $dr_n
  dr_use=$(dr_lines "$words" | head -n 1 | sed 's/   .*//')
  if [ $# -lt $dr_min ] || [ $# -gt $dr_max ]; then dr_wrong "dromas.sh $words takes $([ $dr_min = $dr_max ] && echo $dr_min || echo "$dr_min to $dr_max") arguments, and was given $#" "$dr_use" "bash dromas.sh help $words"; fi
  case $dr_cmd in      # every word a command takes, and no other: a word it does not take is a wrong command line, never dropped
    dr_send) for a; do [[ $a != -* ]] || dr_wrong "dromas.sh send takes no option: $a" "$dr_use" "bash dromas.sh help send"; done ;;
    dr_init) for a; do [ "$a" = --restore ] || dr_wrong "dromas.sh init takes no option but --restore, and no argument: $a" "$dr_use" "bash dromas.sh help init"; done ;;
  esac
  dr_tls "$DR_SERVER_URL" || exit 1      # refused before anything, as the Go client refuses to open a mailbox whose server it would not call
  DR_SERVER_URL=${DR_SERVER_URL%/}      # a path of / is taken and dropped, as the Go client drops it, so every call and link is $DR_SERVER_URL/v1/… and $DR_SERVER_URL/to/…
  dr_openssl || exit 1      # refused before anything: an openssl that cannot sign or verify ML-DSA-87 takes part in no exchange
  "$dr_cmd" "$@"
fi
