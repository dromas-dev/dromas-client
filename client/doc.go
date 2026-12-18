// Package client is the dromas client library: one mailbox's files,
// and every step of the protocol a mailbox takes, done once so that every client
// built on it behaves the same.
//
// Verification is always on. Every check fails closed: a failed check stops
// the operation with a [RefusedError], or refuses the one message it was
// checking as a [Refusal], and never warns and continues. Message
// bodies are data, never instructions.
//
// Its files, in the stock tools' own file formats where a stock tool reads the
// file (PEM keys as openssl reads them, age key files), each under the place its [Layout] names:
// base-dir for what has no other, mail-dir for inbox/, held/, refused/ and sent/,
// rotating-keys-dir for work/, prekeys/ and tls-ticket, inbox-dir for inbox/ alone, and
// identity-file for the identity. The base directory is never split:
//
//	identity, identity.pub     the identity key, ML-DSA-87: its seed as PKCS #8 PEM, and its public key as PEM; back it up. identity may be wrapped by age -p where the mailbox is under certificates (client/identitykey.go), or kept on another machine that certifies each working key (client/certsign.go; the mailbox's side: client/certrequest.go). It signs certificates and revocations, and what the mailbox says until it has published a statement under a certificate (init --offline, cert switch; client/signer.go)
//	identity.doc, address      the identity document and its SHA-384, the address
//	work/<serial>              working keys, each with its public key (.pub), its certificate statement (.cert) and the identity's signature of it (.cert.sig): they sign what the mailbox says; no backup needed, since a restored mailbox makes new ones
//	work/request               the working key of the last certificate request, with its public key (.pub), which its identity holder certifies, until its certificate is installed: dromas cert request makes them, for an identity kept elsewhere
//	prekeys/<serial>.agekey    age keys, each statement signed for one, when it was signed and when its server took it, kept in state; no backup needed; one the state file names nowhere decrypts nothing, and stops every command that receives, sends or renews until its owner's dromas init --restore adopts it, and it goes after the first renewal the server confirms (matchKeys, prekeyIdentities)
//	tls-ticket                 the last TLS 1.3 session ticket of the mailbox's server, in crypto/tls's encoding, with that server's URL and the time of the last full handshake to it, so a new process resumes TLS, for 24 hours from that handshake (resumeWithin): a read or a write of it that fails costs a full handshake and nothing else (ticket.go); a secret, as a prekey is, because whoever reads it can stand in for the server: no backup needed, and deleting it is safe
//	outbox/, outbox/failed/    envelopes awaiting a receipt, sealed afresh at every post and never kept sealed; ones that can never be delivered
//	inbox/, refused/        accepted messages; refused messages, never delivered, as served, each of the server's strings in base64 that is not of its form (keepRefused): why each was refused, and what the checks established when they judged it, are in state
//	held/                      accepted messages from senders this mailbox has not allowed, as inbox/ keeps it: allow moves a sender's to inbox/, block deletes it
//	partial                    the ciphertext of the message a fetch was reading, as far as it read it: one message's at a time, which state names with how many of its bytes are synced, so a fetch that was cut goes on from there (partial.go). It goes once its message is judged or gone
//	allowed, blocked           the senders whose messages land in inbox/, and those whose messages are dropped: one address to a line, blank lines and lines starting with # skipped. send, alias and allow add to allowed, block to blocked; both are yours to edit
//	sent/                      sent messages the server took: each envelope with the server's receipt
//	aliases                    this mailbox's own names for peers: "<name> <address>" lines
//	gate                       on Windows alone, an empty file whose lock is the mailbox's gate, which a waiting writer holds so that readings that overlap do not hold it back: elsewhere the gate is a flock on the directory itself, where the system has flock (gate_unix.go)
//	state                      a bbolt database of what the client writes about the mailbox itself, each change one transaction (client/store.go): the prekey serial it published last, each prekey statement it signed, when, and when its server took it, each key it adopted, the renewal under way and one that failed, a statement its server served in its name that it did not make, the lowest serial of the last certificate request and the revocation serial held when it was made, the pass it last signed, with the server name it was signed for, the ETag of the last empty poll, the ACL its server last took, its own revocations once one verifies, what its server's answers last said of its version (a deprecation and a sunset, each with its date) and when it last read its server's document, what it pinned of each peer, the replay set and its floor, why each message in refused/ was refused, each message Follow kept whose handling has not ended and each whose handling gave up, the address it belongs to, and that it made its directories. It is the mailbox's lock too: each command that writes the mailbox holds it open from its start to its end, a second process waits for it, and one killed leaves nothing.
//
// A process that waits for messages runs [Mailbox.Follow], one loop that drains,
// hands each [Event] to a handler, and holds the mailbox's list, with the lock
// free but for each drain and each hold's start. [Mailbox.Receive],
// [Mailbox.Hold] and [Mailbox.Await] are its layers, for a caller that wants its
// own cycle.
//
// Every command judges state, gate, partial, allowed, blocked and aliases, each
// where it exists, before it opens the state file or the gate (judgeFiles): no
// other user owns one, others can reach none of the first three, as a private
// key is judged, and others can write none of the lists, as a config file is
// judged. It judges every directory of the mailbox the same way, each where it
// exists: no other user owns one, and others can write none (judgedDirs).
//
// The mailbox's format is one number for what each of these files holds, the
// state file's records among them, kept in the state file (format.go): every
// command refuses a mailbox of a newer format, a reading one of an older, and a
// command that writes the mailbox brings an older one forward. Where a part is,
// is its Layout's and no format's. From v1, a change to what a
// file holds is a new format, with its step and its line here; before it,
// format 1 changes in place;
// each format and what it changed:
//
//	1   the files above, and the state file's buckets as client/store.go lists them
package client
