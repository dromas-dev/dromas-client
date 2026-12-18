## dromas cert sign

certify a working key with the identity, where the identity is kept

### Synopsis

Certify the working key in the public key file, the request.pub that dromas
cert request names, with the identity key file that --identity-file names, and
print a "certificate_signed" line. Run it on the machine where the identity is
kept: it needs no mailbox, no config file and no server, so --identity-file is
required. A key file wrapped by age -p asks for its passphrase.

The command writes the certificate beside the public key file, as request.cert
and request.cert.sig for request.pub: dromas cert install takes the two files.
The certificate is for the address of the identity, numbered by this machine's
clock, in seconds since 1970, and begins an hour before this machine's clock.
It runs for 45d1h, or for --lifetime.

The certificate_request line gives lowest_serial, the lowest serial that
dromas cert install accepts, and max_certificate_lifetime_seconds, the longest
a certificate runs that the mailbox's server accepts. Where the clock gives a
lower serial, --serial sets it, and where the server accepts less, --lifetime
does. Serials are clock readings, so a lowest_serial far above this machine's
clock means a certificate or revocation was numbered by a clock that ran
ahead, or that someone else controls the mailbox: find out which before you
sign at that serial.

```
dromas cert sign --identity-file <file> <public key file>
```

### Options

```
      --help[=true|false]   print this help, and run nothing
      --lifetime time       how long the certificate is valid (valid before minus valid after): a time above 7d1h and at most 45d1h, as in 30d; --certificate-lifetime and $DROMAS_CERTIFICATE_LIFETIME do not set it
      --serial serial       the certificate's serial, in place of this machine's clock in seconds since 1970
```

### Options inherited from parent commands

```
      --base-dir directory                      the directory of the mailbox's state, and the default of each path below
      --ca-file file                            trust only the certificates in this PEM file for the server's TLS certificate, in place of the system's CAs: $DROMAS_CA_FILE
      --certificate-lifetime time               how long each certificate this mailbox makes is valid (valid before minus valid after): a time above 7d1h and at most 45d1h, as in 30d: $DROMAS_CERTIFICATE_LIFETIME, or the longest the server accepts
      --config file                             read this config file: $DROMAS_CONFIG, or --profile's
      --identity-file file                      the identity key file: <base-dir>/identity
      --inbox-dir directory                     the directory of inbox/, apart from the mailbox's other messages: <mail-dir>/inbox
      --mail-dir directory                      the directory of inbox/, held/, refused/ and sent/
      --no-prompt[=true|false]                  never ask at a terminal for the passphrase of an identity key file that age -p wrapped: $DROMAS_NO_PROMPT
      --prekey-lifetime time                    how long each new prekey is valid: a time, as dromas prekey lifetime --help describes
      --profile profile                         read this profile's config file, in the config directory: $DROMAS_PROFILE, or default
      --rotating-keys-dir directory             the directory of prekeys/, work/ and tls-ticket, which need no backup: <base-dir>/keys
      --server URL                              the server's URL: $DROMAS_SERVER_URL, or https://dromas.dev
      --unsafe-inbox-permissions[=true|false]   run on the mailbox even when others can write to its directories, its outbox entries or the messages inbox-dir and held/ keep, or another user owns one, although anyone who can write there can add a file the mailbox takes as its owner's, such as a message it signs and sends or one that reads as delivered: $DROMAS_UNSAFE_INBOX_PERMISSIONS
      --unsafe-state-permissions[=true|false]   open state, gate and partial even when others can access them, and the lists even when others can write to them, or another user owns one; never a private key: $DROMAS_UNSAFE_STATE_PERMISSIONS
```

### SEE ALSO

* [dromas cert](dromas_cert.md)	 - this mailbox's certificates: switch, request, sign, install, revoke-earlier, publish-revoked

