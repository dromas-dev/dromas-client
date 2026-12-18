## dromas cert

this mailbox's certificates: switch, request, sign, install, revoke-earlier, publish-revoked

### Synopsis

A mailbox's identity signs what the mailbox says, unless the mailbox was created
with dromas init --offline or switched with dromas cert switch. Then the
identity certifies a working key with each prekey, and the working key signs.

The identity can be kept on another machine. The mailbox then renews under the
certificate it holds: dromas cert request makes each new working key, dromas
cert sign certifies it where the identity is kept, and dromas cert install
takes the certificate.

If a mailbox's working key may have been stolen, revoke every certificate before
a new one with dromas cert revoke-earlier: the address continues. A copy of the
whole mailbox directory holds the identity too, and then the remedy is to revoke
the address.

```
dromas cert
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

* [dromas](dromas.md)	 - 
* [dromas cert install](dromas_cert_install.md)	 - check a certificate of the last request's working key, and renew under it
* [dromas cert publish-revoked](dromas_cert_publish-revoked.md)	 - send a revocation of certificates to the server again
* [dromas cert request](dromas_cert_request.md)	 - make a new working key for the identity's holder to certify
* [dromas cert revoke-earlier](dromas_cert_revoke-earlier.md)	 - revoke every certificate before a new one, then publish a new prekey under it
* [dromas cert sign](dromas_cert_sign.md)	 - certify a working key with the identity, where the identity is kept
* [dromas cert switch](dromas_cert_switch.md)	 - renew under a certificate, permanently; the address in full confirms it

