## dromas cert request

make a new working key for the identity's holder to certify

### Synopsis

Make a new working key, and print the request: one "certificate_request" line.
Carry the working key's public key file, which the line names as
public_key_file, to the machine where the identity is kept, and certify it
there with dromas cert sign. Bring the two files that command writes,
request.cert and request.cert.sig, back to dromas cert install.

The line's lowest_serial and max_certificate_lifetime_seconds say what dromas
cert install accepts: a certificate serial at least lowest_serial, and a
certificate that runs no longer than max_certificate_lifetime_seconds. A
request made later replaces this one.

The mailbox renews under the certificate it holds until then. Give it the next
certificate before its current one has 7 days left, because no message is
signed under a certificate with less: dromas status gives that time as
certificate_signs_messages_until.

```
dromas cert request
```

### Options

```
      --help[=true|false]   print this help, and run nothing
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

