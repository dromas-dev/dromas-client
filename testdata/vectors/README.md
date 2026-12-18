# Dromas v1 test vectors

This directory holds files that any Dromas implementation can check itself against. Stock tools make every file: `generate.sh` uses `bash`, `od`, `base64`, `base32`, `fold`, `sha256sum`, `openssl` (OpenSSL 3.5 or later, for ML-DSA-87), and `age` and `age-keygen` 1.3 or later. It needs the GNU coreutils: it runs `head -c -1`, which BSD `head` refuses, and it writes the output of `wc -c` into vectors, which BSD `wc` pads with spaces. On every run, `age-keygen` checks the recipient of B's prekey, and `age` decrypts the ciphertext. `age` encrypts the ciphertext only when its file is missing.

Judge every vector at the time in `now`, with the revocations of certificates that a reader holds (PROTOCOL.md §5.1):

- **For mailbox A, the reader holds `a/revoked-certs.txt`.** This file revokes A's certificates through serial 1791590399, one less than 1791590400, the certificate serial that A's clock gives at `now`: `now` in seconds since 1970-01-01T00:00:00Z (PROTOCOL.md §7). A's certificates are numbered higher than that serial, starting from 1791590400, except `cert/bad-revoked` (serial 1791590399) and `cert/bad-serial-zero` (serial 0).
- **For mailbox B, the reader holds no revocation.**

A reader accepts each identity's own signature on a statement, a pass, or a message. A reader accepts a certificate's signature if the certificate is numbered higher than the revocation that the reader holds, and accepts every certificate if the reader holds no revocation. A signs its statements, its pass, and its messages under its certificate, except where a vector's name says otherwise, as in `prekey/signed-by-the-identity` and `plain/accept-signed-by-the-identity`, which A's identity signs. B signs its own with the identity. B's certificate signs the vectors that show that a reader accepts it.

Every signature is ML-DSA-87's, 4,627 bytes, with the empty context string (PROTOCOL.md §3.2). A certificate is two files, `<name>.cert`, its statement (PROTOCOL.md §7), and `<name>.cert.sig`, the identity's signature over it. A prekey statement under a certificate has that certificate beside it, as `<name>.cert` and `<name>.cert.sig` in the statement's directory, or `a/work.cert` and `b/work.cert` for the statements in `a/` and `b/`; a statement with none beside it has none.

## Keys

**The keys are public test keys.**

- **Every ML-DSA-87 key** is the seed of a NIST ACVP ML-DSA key generation test, in `mldsa/input/` (see [Keys](#keys-1) under `mldsa/`). A's identity is `a`, B's is `b`, their working keys are `a-work` and `b-work`, and a second working key of A's is `a-work-2`.
- **B's prekey** is the published test identity of the C2SP age testkit (CCTV `age/internal/testkit`). `input/b-1.pq.key` is its `TestHybridIdentity`, so the message decrypts with any age implementation that supports post-quantum keys, such as `age` 1.3 or later.
- **The other age recipients in `input/`** are public keys whose secret keys were discarded.

## Vectors

Each section names a path, what the files there hold, and the expected result.

### `a/`

Mailbox A:

- `identity.doc` and `address`.
- `work.cert` and `work.cert.sig`: the certificate that A's identity made for A's working key, serial 1791590400. It's valid for 45 days and one hour, starting one hour before `now`.
- `revoked-certs.txt` and `revoked-certs.sig`: A's revocation of its certificates, signed by the identity itself.
- The prekey statements `prekey-<serial>.txt`, each with its `.txt.sig`, signed by the working key under that certificate. Each statement therefore names that certificate's serial as the rank of its signer (PROTOCOL.md §6).
- `revoke.txt` and `revoke.sig`: A's revocation of its address, signed by the identity itself.
- `pass.txt`, `pass.sig`, and `pass.authorization`: a pass under A's certificate, at its serial, for a server that A calls `dromas.example`.

**Expected result:** all are valid when the reader holds A's revocation of certificates. What the identity signs itself is never ranked, and the certificate is numbered higher than the revocation. The pass expires an hour after `now`.

### `b/`

Mailbox B: `identity.doc`, `address`, `work.cert` and `work.cert.sig` (a certificate of B's working key, serial 1791590400), `prekey-1.txt` and `prekey-1.txt.sig`, and `pass.txt`, `pass.sig`, and `pass.authorization`. B signs its statement and its pass with the identity itself, at rank 0.

**Expected result:** all are valid.

### `cert/`

Certificates for mailbox A. Each `cert/<name>.cert` and `cert/<name>.cert.sig` is a certificate, and `cert/<name>.txt` a prekey statement of A's that names its serial as its signer's rank, with `cert/<name>.sig`, its working key's signature over it.

- `ok-begins-now` begins at `now`: a verifier accepts it, and the statement under it.
- Each `bad-*` breaks one rule of PROTOCOL.md §7: `bad-another-tag`, `bad-principal-another-mailbox`, `bad-serial-zero`, `bad-serial-above-2-53`, `bad-serial-leading-zero`, `bad-signed-by-b` (B's identity signed it), `bad-certifies-the-identity` (its working key is A's identity key, so the identity's own signature would read as a certificate's), `bad-ended` (it ends at `now`), `bad-not-begun` (it begins a second after `now`), `bad-runs-longer-than-the-maximum` (a second longer than 45 days and one hour), `bad-crlf`, `bad-no-final-newline`, `bad-a-seventh-line`, `bad-valid-after-not-a-time`, `bad-working-key-not-in-one-encoding` (line 6 with a `=` too many), and `bad-signature-flipped` (its signature with a bit flipped). `bad-revoked` breaks none, and its serial is the one A's revocation of certificates runs through.
- `bad-working-key-of-another-type` certifies an ML-DSA-65 key, a type that this version doesn't define, and that key signs the statement beside it.

**Expected result:** a verifier accepts `ok-begins-now` and refuses each `bad-*`, and the statement under it: `bad-revoked` by the revocation that the reader holds, `bad-ended` and `bad-not-begun` for their dates, `bad-working-key-of-another-type` as a key type that it doesn't support (`unsupported_key_type`), and each other for its form or its signature. The statement under `bad-working-key-of-another-type` is refused for its key type or for its signature's length: either is right.

### `revoke/bad-*.sig`

Signatures that every implementation must refuse as a revocation of mailbox A: `bad-by-a-working-key` (A's working key's, which is a good signature under A's certificate), `bad-by-another-identity` (B's identity's), `bad-over-another-statement` (A's identity's over A's revocation of certificates), `bad-flipped` (`a/revoke.sig` with a bit flipped), and `bad-of-another-mailbox` (A's identity's over the revocation of B's address).

**Expected result:** each is refused as a revocation of A.

### `revoked/ok-*`

Revocations of A's certificates, signed by A's identity: through serial 4, and through 2^53 − 1, the highest serial.

**Expected result:** each verifies, and revokes every certificate of A's at or below its revocation serial.

### `revoked/bad-*`

What isn't a revocation of A's certificates: `bad-by-a-working-key`, `bad-over-another-statement` (A's revocation of its address in place of the signature), `bad-another-address`, and `bad-flipped`, each a signature that isn't A's identity's over the statement; and statements that break the form, each signed by A's identity: no serial, a serial of 0, with a leading zero, of 19 digits or above 2^53 − 1, a range, a sign, a trailing space, a second serial, a blank line, a list, CRLF, no final newline, another tag, the address in capitals, and a NUL.

**Expected result:** each is refused.

### `message/`

- `a-to-b.line`: an envelope from A to B, as its one line, carrying A's identity document and A's certificate.
- `a-to-b.sig`: the signature of A's working key over the line, raw.
- `a-to-b.plain`: what is encrypted: the line, the signature, and the padding.
- `a-to-b.age`: `a-to-b.plain` encrypted to B's prekey.

**Expected result:** the line is byte-for-byte what a client makes from the same keys, and the signature what ML-DSA-87's deterministic variant makes. The age file is a whole number of blocks, and decrypts with B's prekey's published identity to exactly `a-to-b.plain`, which B delivers.

### `plain/accept-*`, `refuse-*`

What B decrypts, at `now`. Each `accept-*` is delivered, and each `refuse-*` is refused with the code that PROTOCOL.md §12.3 gives:

- The layout: `accept-no-padding`, `accept-padded`, and `accept-anything-after-the-signature` (the line again and B's signature over it, after A's signature, are padding and are never read); `refuse-no-line-feed`, `refuse-no-signature`, and `refuse-signature-a-byte-short` (`malformed_message`); `refuse-blank-line-before-the-signature` (the line feed is read as the signature's first byte: `invalid_signature`), and `refuse-signature-first` and `refuse-envelope-on-two-lines` (`invalid_envelope`).
- The signer: `accept-signed-by-the-identity` (A's identity, rank 0, with no certificate) and `accept-b-to-itself-under-its-certificate` (B's own, under B's certificate); `refuse-certificate-revoked` (under `cert/bad-revoked`: `certificate_revoked` at check 7), `refuse-certificate-ended`, `refuse-certificate-of-the-identity-key`, `refuse-certificate-without-its-signature`, `refuse-certificate-signature-without-its-certificate` (signed by A's identity, so only the rule that the two come together refuses it), `refuse-signed-by-a-working-key-with-no-certificate`, `refuse-line-changed-after-signing`, `refuse-signature-flipped`, and `refuse-another-mailbox-s-certificate` (A's document beside B's certificate, signed by B's working key) (`invalid_signature`); and `refuse-working-key-of-another-type` (`unsupported_key_type`, before the signature).
- The sender: `refuse-from-is-not-the-identity` and `refuse-from-null` (`sender_mismatch`); `refuse-from-is-not-the-identity-beside-a-certificate-without-its-signature` (`sender_mismatch`) and `refuse-identity-truncated-beside-a-certificate-without-its-signature` (`invalid_identity`), since check 4 judges the identity before the certificate pair; `refuse-no-identity`, `refuse-identity-not-base64`, `refuse-identity-ending-in-a-line-feed`, `refuse-identity-ending-in-a-nul`, `refuse-identity-truncated`, and `refuse-identity-with-null-parameters` (`invalid_identity`); `refuse-unsupported-key-type` (an ML-DSA-65 identity, `unsupported_key_type`) and `refuse-from-is-not-the-identity-of-an-unknown-type` (`sender_mismatch`).
- `refuse-to-another-mailbox` (`recipient_mismatch`), and `accept-every-field` and `accept-body-more-precise-than-binary64`.

**Expected result:** as the names and the list say.

### `prekey/`

Prekey statements of mailbox A, each signed by A's working key under A's certificate, beside it, unless its name says otherwise:

- `bad-*`: the signature or the form is refused. `bad-signature-over-another-statement` carries A's pass's signature, `bad-signed-by-b` B's working key's under B's certificate, and `bad-signed-by-a-working-key-with-no-certificate` A's working key's with no certificate beside it. Every other `bad-*` is well signed, and its form is what refuses it.
- `bad-rank-*`: good in every way but that its rank names another signer than the one that signed it (PROTOCOL.md §5.2): too high, too low, 0 under a certificate, a certificate's by the identity, missing, with a leading zero, 0 written twice, and `bad-rank-under-another-certificate`, `a/prekey-1.txt` shown under a later certificate of the same working key, whose serial isn't the statement's rank.
- `outlives-its-certificate`: valid, under a later certificate of A's second working key that ends 5 days after `now`. A sender reads the certificate's end apart from the statement's.
- `signed-by-the-identity`: valid, A's identity's own, rank 0, with no certificate, below every statement of A's under a certificate.
- `b-signed-under-its-certificate`: valid for B, under B's certificate.
- `expired`: valid, and expired at `now`, so a sender doesn't encrypt to it.
- `longest`: valid, and the longest that a server accepts, an hour past the 8 days that a client asks for. `too-long`: a second past that, so valid and not expired, but a server refuses to publish it.
- `unsupported-type` and `unsupported-type-x25519`: good in every other way, with a key that is a well-formed age recipient of a type that no client encrypts to (an RFC 7748 test key under the human-readable part `age1nosuchtype`, and an X25519 recipient). A sender refuses each as `unsupported_prekey_type`, never as a statement that doesn't verify.

### `envelope/accept-*`, `refuse-*`

Envelopes of a message whose signature by A verified, received by B. They're checked against `PROTOCOL.md` §12.3 checks 3 and 6 with A as the signer, so they carry no `identity`.

**Expected result:** accepted or refused, as the name says.

Keys match exactly, and no key can appear twice, so every reader reads the same values:

- In `accept-case-variant-key`, the body is `"benign"`. `BODY` is an unknown key, and is ignored.
- `accept-line-separators-raw-in-a-string-body` and `accept-line-separators-raw-in-a-member` hold U+2028 and U+2029 unescaped, as JSON allows a writer to leave them, in a string body, in a body's member name and value, and in the subject. A reader accepts them as any other character.
- `refuse-duplicate-key` has two `from` members.
- `refuse-version-string` has `"v":"1"`, which isn't the number 1.
- `refuse-not-utf8` and `refuse-two-objects` aren't one UTF-8 JSON object.

Readers are strict about what a loose reader lets through:

- `refuse-msg-id-newline` ends its `msg_id` with a newline.
- `refuse-msg-id-grouped-wrongly` has 36 characters and four hyphens, but not in the places that RFC 9562 gives.
- `refuse-subject-number` has a number where a string goes.
- `refuse-group-member-null` has `null` among the addresses of `group`: `null` stands for a member left out, never for an address.
- `refuse-sent-at-second-60` names a second that some date parsers carry into the next minute.

The envelope, including its body, is a JSON text as PROTOCOL.md §3.3 reads one. `accept-body-nested-to-32` is accepted. `refuse-body-nested-to-33`, `refuse-key-twice-in-the-body`, `refuse-nan-in-the-body`, `refuse-leading-zero-in-the-body`, `refuse-noncharacter-in-the-body`, `refuse-above-u10ffff-in-the-body`, and `refuse-byte-order-mark` are refused.

The window of `sent_at` has a vector on each side of each end:

- `accept-7-days-old`, and `refuse-7-days-and-1s-old`, which is refused as `message_expired`.
- `accept-1-hour-ahead`, and `refuse-1-hour-and-1s-ahead`, which is refused as `message_not_yet_valid`.

`v` is an integer member, written in digits only. The following are refused: `refuse-version-written-with-a-fraction` (`1.0`), `refuse-version-written-with-an-exponent` (`1e0`), `refuse-version-a-decimal-just-above-1`, and `refuse-nul-after-the-version` (a raw NUL, which jq drops).

`refuse-sent-at-ending-in-a-line-feed` and `refuse-sent-at-ending-in-a-nul` hold JSON escapes that a shell variable would drop.

To the Go client, every refusal is `invalid_envelope`, except for the following:

- `message_expired` and `message_not_yet_valid`.
- `sender_mismatch` for `refuse-from-not-signer` and `refuse-from-null`.
- `recipient_mismatch` for `refuse-to-another-mailbox`, `refuse-no-to`, and `refuse-to-null`, because a `to` that is left out names no recipient, as a null `from` names no sender.

An uppercase `from` or `to` (`refuse-from-uppercase`, `refuse-to-uppercase`) isn't an address, so it's `invalid_envelope`.

The stock script is held to every `accept-*` vector, and to the refusals that guard against a forgery or a replay (`envelopeFive` in `sh/sh_test.go`, and `message_expired` and `message_not_yet_valid` by name). The rest are for the Go client only (`AGENTS.md` § The shell client).

### `json/ok-*`, `json/bad-*`

JSON texts. Each `bad-*` text breaks one rule of PROTOCOL.md §3.3, and each `ok-*` text breaks none. The `bad-*` texts hold the following faults:

- A byte order mark.
- Bytes that aren't UTF-8, an overlong form, a surrogate, a code point greater than U+10FFFF, and a five-byte form.
- An escaped lone surrogate: high, low, and low in a name. jq reads a lone low surrogate as U+FFFD.
- A noncharacter: written, escaped, in plane 16, and in a name.
- A control character, a unit separator (jq 1.7.0 accepts it), and a NUL after a number (jq ends the number there and drops the NUL).
- A name twice: in a nested object, and through an escape.
- A second value, a bracket, or a brace after the object.
- An array, a string, and nothing.
- `NaN`, `nan`, `-Infinity`, `01`, `+1`, `.5`, and `1.`.
- A trailing comma, single quotes, and a vertical tab.
- Nesting to 33.

The `ok-*` texts hold what is allowed: whitespace, any JSON number, every escape, a surrogate pair, the code points beside the noncharacters, one name in two objects, and nesting to 32.

**Expected result:** every reader that the protocol defines accepts `ok-*` and refuses `bad-*`, whatever kind of text it expects. The stock script isn't held to these vectors (`AGENTS.md` § The shell client).

### `answer/<kind>-ok-*`, `answer/<kind>-bad-*`

Whole answers of a server, of each kind that a client reads as JSON: `mailbox` (the read of a mailbox), `list`, `record` (a revocation record), `receipt`, and `problem` (an error). A fetch answers with only a message's ciphertext, which isn't JSON, so fetches have no vectors here.

The `bad` vectors:

- A byte member that is a number, unpadded, wrapped, or has its unused bits set.
- A member twice, null after a value, `NaN` beside the record, a second value, nothing, and an array.
- An integer member that is negative, greater than 2^53 − 1, a fraction, written with a fraction, or written with an exponent (`list-bad-total-count-written-with-an-exponent`).
- A string or an object where another type goes, or a number where a string goes (`list-bad-id-a-number`).
- A listed ID that isn't a message ID, which is 64 lowercase hex digits (`list-bad-id-not-a-message-id`).
- A problem whose `code` comes before a member that breaks the problem. Such a problem carries no code.

The `ok` vectors: an empty object, null members beside a revocation (a null member is the same as an absent one), unknown members, and names in another case, which are unknown members. `record-ok-names-in-another-case` shows no revocation of certificates. `mailbox-ok` carries A's certificate beside A's prekey statement, and `mailbox-ok-an-unknown-member` a member that this version doesn't define.

**Expected result:** as the Go client reads each kind, `<kind>-ok-*` is accepted, and `<kind>-bad-*` isn't an answer. The stock script accepts every `ok` vector, and refuses the `bad` vectors whose broken member it reads (`answerRead` in `sh/sh_test.go`). A `2xx` revocations answer that isn't a record stops a drain, with the messages still on the server.

### `pass/ok-*`, `pass/bad-*`

`a/pass.authorization` in other forms. Each is an `Authorization` value with no line feed after it.

- The `ok` vectors: the scheme and the names in other cases, another order, whitespace around commas and `=`, the address and the rank as tokens, and empty list elements. `ok-as-long-as-a-pass-can-be` and `ok-spaces-around-commas-and-equals` are as long as a value can be: the form that a client writes with a rank of 16 digits and a signature of 4,627 bytes (PROTOCOL.md §8).
- The `bad` vectors, which aren't a pass: a tab after the scheme, a parameter that appears twice, is unknown, or is missing (`bad-no-rank` among them), a rank of another form, a backslash in a quoted value, `not_after` as a token, a space in the signature, an address in capitals, a value a byte longer than a pass can be, and others.

`ok-as-a-sender-writes-it` is the one form that a client writes (PROTOCOL.md §8).

**Expected result:** each `ok-*` vector is read as the same four values as `a/pass.authorization`, so each one verifies for mailbox A at `./now` as that pass does, under A's certificate. Each `bad-*` vector isn't a pass, and a server answers it with `401 invalid_pass`.

## ML-DSA-87 vectors: `mldsa/`

`mldsa/` holds the vectors of ML-DSA-87 (FIPS 204) itself: its keys, identity documents, addresses, key files, and signatures. OpenSSL 3.5 or later makes each file, in `generate.sh`. Its keys are every mailbox's keys: `a/` and `b/` hold the same documents as `mldsa/a/` and `mldsa/b/`.

### Keys

**The keys are published test keys:** the seeds of NIST's ACVP ML-DSA key generation tests (usnistgov/ACVP-Server, `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json`, commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`). Each `mldsa/input/<name>.ml-dsa-<n>` file holds the seed, and then the public key that ACVP gives for it, in hex. `generate.sh` and `TestMLDSAKeysAreACVPs` each check that the seed gives that public key.

- **Mailbox A's identity** is the ML-DSA-87 test case of ACVP `tcId` 51, in `mldsa/input/a.ml-dsa-87`.
- **Mailbox B's identity** is ML-DSA-87 `tcId` 52, in `mldsa/input/b.ml-dsa-87`.
- **Mailbox A's working key** is ML-DSA-87 `tcId` 53, in `mldsa/input/a-work.ml-dsa-87`, and **a second working key of A's** is `tcId` 55, in `mldsa/input/a-work-2.ml-dsa-87`.
- **Mailbox B's working key** is ML-DSA-87 `tcId` 54, in `mldsa/input/b-work.ml-dsa-87`.
- **The two keys of another type** are ML-DSA-65 `tcId` 26 and ML-DSA-44 `tcId` 1, in `mldsa/input/other.ml-dsa-65` and `mldsa/input/other.ml-dsa-44`.

### `mldsa/a/`, `mldsa/b/`

Each directory holds the following:

- `identity.doc`: `dromas-identity-v1`, a line feed, and then the DER `SubjectPublicKeyInfo` of the key (RFC 9881: `id-ml-dsa-87`, with no parameters). It's 2,633 bytes, and its first 41 bytes are the same in every document.
- `address`: `d_` and the SHA-384 of `identity.doc` in lowercase base32, without padding.
- `key.pem`: the key file, a PEM `PRIVATE KEY` block of the seed-only PKCS #8 (RFC 9881 §6), as `openssl genpkey -provparam ml-dsa.output_formats=seed-only` writes it. Go's `x509.MarshalPKCS8PrivateKey` writes the same bytes.

**Expected result:** each document and key file is valid, each address is its document's, and each key file holds its document's key.

### `mldsa/identity/*.doc`

Documents that a reader refuses:

- Each document whose name begins `unsupported-` is a well-formed document of another type, `other-spki` (PROTOCOL.md §4.1). A reader refuses each with its code for a key type that it doesn't support (`unsupported_key_type`), never as malformed:
  - `unsupported-ml-dsa-65.doc` and `unsupported-ml-dsa-44.doc`: the tag line and the `SubjectPublicKeyInfo` of a key of another ML-DSA parameter set.
  - `unsupported-parameters-not-der.doc`: ML-DSA-65's `SubjectPublicKeyInfo` with parameters, a BOOLEAN in BER (`01 01 01`). Only an algorithm defines the contents of its parameters, so a reader that doesn't know the algorithm doesn't read them.
  - `unsupported-oid-arc-2-64.doc`: an OID whose last arc is 2^64, in ten octets. An arc may be of any size.
- Each other document is malformed: `truncated` (A's document less its last byte), `trailing-byte` (with a zero byte after it), `no-tag` (the `SubjectPublicKeyInfo` alone), `wrong-tag` (`dromas-identity-v2`), `crlf` (a carriage return before the line feed), `pem` (the key in PEM, which `openssl pkey -pubout` writes by default, instead of DER), `parameters-null` (`id-ml-dsa-87` with NULL parameters, which RFC 9881 §2 says must be absent), `unused-bits` (the key's BIT STRING claims one unused bit), `oid-not-der` (`id-ml-dsa-87` with its arc 840 in one octet more than it needs), `element-after-the-key-of-another-type` (ML-DSA-65's `SubjectPublicKeyInfo` with a NULL after its BIT STRING), and `element-after-the-parameters-of-another-type` (ML-DSA-65's `AlgorithmIdentifier` with two NULL elements after its OID). Go's `x509.ParsePKIXPublicKey` reads `unused-bits` as another key, shifted one bit, so only a reader that holds the document to its one encoding refuses it.

### `mldsa/key/*.pem`

Key files that a client refuses, each naming its refusal in the setting that writes the one form (`ml-dsa.output_formats=seed-only`):

- `bad-seed-and-expanded.pem`: A's key as OpenSSL writes it by default, the seed and the expanded key. `openssl pkey -provparam ml-dsa.output_formats=seed-only` writes it again as `mldsa/a/key.pem`.
- `bad-expanded-only.pem`: A's expanded key, with no seed.
- `bad-ml-dsa-65.pem`: a seed-only key of ML-DSA-65.

### `mldsa/sig/`

Signatures, each the raw 4,627 bytes that FIPS 204 gives, with the empty context string, over one message, `text.txt`, a line. No message here is empty: Dromas signs none.

- `ok-<mailbox>-text.sig`: the signature of mailbox A or B over `text.txt`.
- Each `bad-*.sig` stands in place of A's signature over `text.txt`: `bad-short` is 4,626 bytes (`ok-a-text` less its last byte), `bad-long` is 4,628 bytes (a zero byte after it), `bad-flipped` has the low bit of byte 2,313 flipped, and `bad-context` is A's signature made with the context string `dromas`.

**Expected result:** each `ok-*` signature verifies under its mailbox's document, and under the other mailbox's not. Each `bad-*` signature is refused: `bad-short` and `bad-long` for their length, before they are verified.

### `mldsa/wycheproof/`

`mldsa_87_verify_test.json` holds the ML-DSA-87 verification tests of Wycheproof, as the repository `C2SP/wycheproof` holds the file at commit `20b256949ea8f21a11375619b1825027ca0668bd` in `testvectors_v1/`, under the Apache License 2.0. Its SHA-256 is `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`, which `TestMLDSAWycheproof` checks.

**Expected result:** each signature that the file calls valid and makes with no context string verifies. Each other signature is refused, including the ones that the file calls valid with a context string, because every signature of Dromas has the empty context string.

### Determinism and the tools that check `mldsa/`

OpenSSL makes every signature here with its deterministic variant (`-pkeyopt deterministic:1`, FIPS 204 §3.4), so each file regenerates byte for byte, and Go's `SignDeterministic` with the empty context gives the same bytes (`TestMLDSAVectorSignaturesAreGos`). A client signs with the hedged variant, so its signatures differ each time.

`TestMLDSAVectorsByOpenSSL` in `protocol` checks the files with OpenSSL 3.5 or later, and skips where `openssl` is older, or is LibreSSL, and says so:

- `openssl pkeyutl -verify -rawin` verifies each `ok-*` signature under the `SubjectPublicKeyInfo` of its mailbox's document, and refuses it with one byte flipped, and refuses each `bad-*` signature.
- `openssl pkey` reads each document's `SubjectPublicKeyInfo` as an ML-DSA-87 key and writes it back byte for byte, and `openssl dgst -sha384` gives each address.
- Each key file goes from OpenSSL to Go, and from Go to OpenSSL, as the same PKCS #8 byte for byte, and each side verifies what the other signs with it. OpenSSL writes that PKCS #8 as DER for the test: on Windows, it writes PEM with CRLF line ends.


## Determinism

OpenSSL makes every signature here with ML-DSA-87's deterministic variant (`-pkeyopt deterministic:1`, FIPS 204 §3.4), so every file but `message/a-to-b.age` regenerates byte for byte, with OpenSSL 3.5 and with later releases alike, and an implementation that signs these statements deterministically with these keys produces the same `.sig` files. A client signs with the hedged variant, so its signatures differ each time, and a verifier can't tell the two apart. `message/a-to-b.age` is made once and kept, because age encryption is randomized.

## Tools that check the vectors

**Tools that this project didn't write check the crypto and container vectors.** The `TestVectorsByToolsNotOurs` test in `protocol` runs them, and skips a tool that is missing, or an `openssl` older than 3.5, and says so:

- `age` decrypts `message/a-to-b.age` with B's prekey's published identity to exactly its `.plain`, and with another key not at all. The test uses the `age` on `PATH` if that `age` reads post-quantum files. Otherwise, it uses the `age` that `go.mod` names as a tool, which is the version that the client links.
- `head` and `tail` split the plaintext into its `.line` and the 4,627 bytes of its `.sig`.
- `openssl pkeyutl -verify -rawin` verifies each certificate under its identity's key, read from its identity document, and each statement, pass, revocation, and message under its signer's key: the identity's, or the working key on line 6 of the certificate. It refuses `revoke/bad-by-a-working-key` and `revoke/bad-flipped` under A's identity's key.
- `openssl dgst -sha384 -binary`, then the `base32` of GNU coreutils with its padding and line feeds removed, in lowercase and with `d_` before it, gives each address from its identity document.

So each of those vectors is in the standard's format, not in this code's reading of it.

**A second age implementation read the ciphertext once,** because the `age` in the preceding list is filippo.io/age, the library that this client encrypts with. That second implementation is typage (`age-encryption` 0.3.1 on npm, with `@noble/post-quantum` 0.5.4 on its own `@noble/curves` 2.0.1 and `@noble/hashes` 2.0.1, and `@noble/curves` 2.4.0, `@noble/hashes` 2.4.0, `@noble/ciphers` 2.4.0, and `@scure/base` 2.4.0, each tarball checked by npm against the registry's integrity hash). It decrypted `message/a-to-b.age` (sha256 `31ea6ee31eb5e15a481f156c8dbf4d090f76866bba470a6a00c61f5f892b85bd`) to exactly its `.plain`, and derived the prekey's recipient from its identity. With one byte flipped, it refused the file.

`generate.sh` keeps the file, so that result holds while its hash matches. The `TestTheCiphertextsAreTheOnesTypageRead` test in `protocol` checks the hash: if the file is made again, the test fails until a second implementation reads the new file and this page records its hash.

Every other vector is a conformance check of this project's own: an implementation passes it by giving the verdict that the vector names.
