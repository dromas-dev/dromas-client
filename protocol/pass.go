package protocol

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A mailbox proves itself to a server with a pass: a short statement of who is
// calling, under which signer, which server, and until when, signed by that
// signer. It says nothing of what a call does, so the pass hands a server no
// proof of any send (PROTOCOL.md §8).

const (
	// PassTag is line 1 of every pass statement.
	PassTag = "dromas-pass-v1" //nolint:gosec // G101: a protocol tag, public, no credential
	// PassScheme is the Authorization scheme a pass travels under.
	PassScheme = "dromas-pass"
	// PassLifetime is how long a client makes a pass good for: an hour.
	PassLifetime = time.Hour
	// PassSkew is the room a pass leaves for clocks that differ, in place of
	// MaxSkew: 5 minutes, which a server adds to PassLifetime for the pass's
	// end (MaxPassLifetime), and the most a client lets its clock differ from
	// the Date of its server's answer (PROTOCOL.md §8, §12.1).
	PassSkew = 5 * time.Minute
	// MaxPassLifetime is the longest a pass may still have to run when a
	// server takes it: PassLifetime and PassSkew (PROTOCOL.md §8). A pass
	// carries only its end, so a server takes a pass from a clock less than
	// PassLifetime behind its own; a client stops when its clock and its
	// server's differ by more than PassSkew, either way (PROTOCOL.md §12.1).
	MaxPassLifetime = PassLifetime + PassSkew
	// MaxSkew is the skew allowance, an hour, that whoever makes a
	// time-limited thing other than a pass leaves for clocks that differ;
	// every check is exact at the verifier's own clock. A certificate starts
	// MaxSkew before it is made (NewCertificate), a server takes a prekey
	// that ends up to MaxSkew past PrekeyLifetime (MaxPrekeyLifetime), and a
	// reader takes a sent_at up to MaxSkew ahead (OpenEnvelope). A client
	// that checks its server's Date runs only while its clock is within
	// PassSkew of its server's (PROTOCOL.md §12.1), so any two such clients of
	// one server are within twice PassSkew of each other, which MaxSkew
	// covers. PROTOCOL.md §3.4.
	MaxSkew = time.Hour
)

// Every pass error wraps one of these. ErrPass: it is not a pass of this mailbox
// for this server, or it breaks its format. ErrPassExpired: it has run out,
// and the mailbox signs another.
var (
	ErrPass        = errors.New("bad pass")
	ErrPassExpired = errors.New("the pass has expired")
)

// serverNameGrammar is a server name's form (PROTOCOL.md §8, server-name): a
// host, either a lowercase DNS name of labels (an IPv4 address is one) or an
// IPv6 address in brackets, then a port with no leading zero if there is one.
// CheckServerName holds what a pattern cannot: the name to maxDNSName, the
// bracketed text to an IPv6 address, and the port to 65535.
var serverNameGrammar = regexp.MustCompile(`\A(?:(` + dnsLabel + `(?:\.` + dnsLabel + `)*)|\[([0-9a-f:.]+)\])(?::([1-9][0-9]{0,4}))?\z`)

// dnsLabel is a label of a host name (RFC 1123 §2.1), in lowercase: letters,
// digits and hyphens, at most 63, neither first nor last a hyphen. maxDNSName
// is the longest a name of labels may be (RFC 1035 §2.3.4, less its final dot).
const (
	dnsLabel   = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	maxDNSName = 253
)

// ServerName writes the host and port of a URL, or of a request's Host, as a
// server name (PROTOCOL.md §8): lowercase in ASCII, the port as a number, and
// no port when it is 80 or 443 or is empty. Which of the two a request came by
// is no part of a name, so a pass never rests on its scheme. A port that is no
// number stays as it is written, for CheckServerName to refuse.
func ServerName(hostport string) string {
	name := LowerASCII(hostport)
	i := strings.LastIndexByte(name, ':')
	if i <= strings.LastIndexByte(name, ']') { // an IPv6 address ends in ], so a colon there begins no port
		return name
	}
	if i == len(name)-1 {
		return name[:i]
	}
	port, err := strconv.ParseUint(name[i+1:], 10, 16)
	switch {
	case err != nil:
		return name
	case port == 80 || port == 443:
		return name[:i]
	}
	return name[:i+1] + strconv.FormatUint(port, 10)
}

// CheckServerName checks that s can stand in a pass as the server's name: the
// host of the server's URL, lowercase, with a port that is neither 80 nor 443,
// where it has one (PROTOCOL.md §8). ServerName writes one from a URL or a Host.
func CheckServerName(s string) error {
	m := serverNameGrammar.FindStringSubmatch(s)
	ok := m != nil && len(m[1]) <= maxDNSName
	if ok && m[2] != "" {
		a, err := netip.ParseAddr(m[2])
		ok = err == nil && a.Is6()
	}
	if ok && m[3] != "" {
		port, err := strconv.Atoi(m[3])
		ok = err == nil && port <= 65535 && port != 80 && port != 443
	}
	if !ok {
		return fmt.Errorf("%w: the server's name is its host, lowercase, with a port only when that is neither 80 nor 443", ErrPass)
	}
	return nil
}

// PassStatement is the text a pass signs: the tag, the mailbox's address, its
// signer's rank, the server's name as the mailbox calls it, and the moment the
// pass runs out, each line ending in LF.
func PassStatement(a Address, rank uint64, server string, notAfter time.Time) []byte {
	return []byte(PassTag + "\n" + a.String() + "\n" + strconv.FormatUint(rank, 10) + "\n" + server + "\n" + notAfter.UTC().Format(TimeLayout) + "\n")
}

// Pass is what an Authorization header carries: whose pass it is, its
// signer's rank, when it runs out, and its signer's signature on the
// statement.
type Pass struct {
	Address   Address
	Rank      uint64
	NotAfter  time.Time
	signature []byte
}

// MaxPassAuthorization is the longest an Authorization value carrying a pass
// can be in the one form a sender writes: its fixed parts, an address, a rank
// of 16 digits, a time, and the standard base64 of a signature of
// SignatureSize bytes. ParsePass refuses a longer value, in any form, before it
// reads it, so before it knows the mailbox (PROTOCOL.md §8), and whitespace a
// sender adds counts toward it.
const MaxPassAuthorization = len(PassScheme+` address="", rank="", not_after="", signature=""`) + AddressLen + 16 + len(TimeLayout) + (SignatureSize+2)/3*4

// passSignature is the form of a pass's signature value: standard base64,
// padded, with nothing else in it (Go's decoder would skip a line break).
var passSignature = regexp.MustCompile(`\A[A-Za-z0-9+/]+={0,2}\z`)

// NewPass makes mailbox a's pass for server, by its signer key of rank rank,
// good for PassLifetime from now, and returns it as the Authorization header's
// value. key is the identity's, at rank 0, or the working key of the
// certificate whose serial is rank.
func NewPass(key *mldsa.PrivateKey, a Address, rank uint64, server string, now time.Time) (authorization string, notAfter time.Time, err error) {
	if err := CheckServerName(server); err != nil {
		return "", time.Time{}, err
	}
	notAfter = now.UTC().Truncate(time.Second).Add(PassLifetime)
	sig, err := Sign(key, PassStatement(a, rank, server, notAfter))
	if err != nil {
		return "", time.Time{}, err
	}
	return (&Pass{Address: a, Rank: rank, NotAfter: notAfter, signature: sig}).Authorization(), notAfter, nil
}

// Authorization is the pass in the one form a client writes it (PROTOCOL.md
// §8), whatever form it was read from: a server that remembers passes
// remembers each by this. ML-DSA is strongly unforgeable, so two signatures
// of one statement are two passes (§3.2).
func (p *Pass) Authorization() string {
	return PassScheme + ` address="` + p.Address.String() + `", rank="` + strconv.FormatUint(p.Rank, 10) +
		`", not_after="` + p.NotAfter.UTC().Format(TimeLayout) + `", signature="` + base64.StdEncoding.EncodeToString(p.signature) + `"`
}

// ParsePass parses an Authorization header's value, read as RFC 9110 §11
// lets a recipient read credentials (PROTOCOL.md §8): the scheme in any
// case and one space or more, then the four parameters, address, rank,
// not_after and signature, in any order, each name in any case and given once, with
// optional whitespace around each comma and each "=", empty list elements
// skipped (§5.6.1.2), and each value a token or a quoted-string. A
// quoted-string holding a backslash is refused: no value's alphabet holds a
// character that needs one. Each value is then held to its own form: an
// address, a rank of 0 or a serial, a time as TimeLayout writes it, and
// padded standard base64 of the signature. A sender writes the one form NewPass makes. Nothing
// is verified yet.
func ParsePass(authorization string) (*Pass, error) {
	if len(authorization) > MaxPassAuthorization {
		return nil, fmt.Errorf("%w: it is longer than a pass can be", ErrPass)
	}
	values, err := passParams(strings.Trim(authorization, " \t"))
	if err != nil {
		return nil, fmt.Errorf(`%w: %s; a pass is %s address="…", rank="…", not_after="…", signature="…"`, ErrPass, err, PassScheme)
	}
	a, err := ParseAddress(values["address"])
	if err != nil {
		return nil, fmt.Errorf("%w: its address is not an address", ErrPass)
	}
	var rank uint64
	if values["rank"] != "0" {
		var ok bool
		if rank, ok = parseSerial([]byte(values["rank"])); !ok {
			return nil, fmt.Errorf("%w: its rank is neither 0 nor a serial", ErrPass)
		}
	}
	notAfter, err := ParseTime(values["not_after"])
	if err != nil {
		return nil, fmt.Errorf("%w: its not_after is not a time", ErrPass)
	}
	if !passSignature.MatchString(values["signature"]) {
		return nil, fmt.Errorf("%w: its signature is not base64", ErrPass)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(values["signature"])
	if err != nil {
		return nil, fmt.Errorf("%w: its signature is not base64", ErrPass)
	}
	return &Pass{Address: a, Rank: rank, NotAfter: notAfter, signature: sig}, nil
}

// passParams reads credentials = auth-scheme 1*SP #auth-param (RFC 9110
// §11.4), where the scheme is PassScheme and the list's elements are
// address, rank, not_after and signature, each once. It returns the four
// values by their names in lowercase.
func passParams(v string) (map[string]string, error) {
	scheme, rest, ok := strings.Cut(v, " ")
	if len(scheme) != len(PassScheme) || LowerASCII(scheme) != PassScheme {
		return nil, errors.New("its scheme is not " + PassScheme)
	}
	if !ok {
		return nil, errors.New("it has no parameters")
	}
	rest = strings.TrimLeft(rest, " ")
	if r := trimOWS(rest); r != "" && r[0] == ',' { // an empty first element: OWS "," (§5.6.1.2; #268)
		rest = r
	}
	values := make(map[string]string, 4)
	// #element is [ element ] *( OWS "," OWS [ element ] ) (§5.6.1.2).
	for {
		if rest != "" && rest[0] != ',' {
			name, value, after, err := authParam(rest)
			if err != nil {
				return nil, err
			}
			name = LowerASCII(name)
			if name != "address" && name != "rank" && name != "not_after" && name != "signature" {
				return nil, errors.New("it has a parameter a pass has not")
			}
			if _, twice := values[name]; twice {
				return nil, errors.New("it names a parameter twice")
			}
			values[name] = value
			rest = after
		}
		rest = trimOWS(rest)
		if rest == "" {
			break
		}
		if rest[0] != ',' {
			return nil, errors.New("its parameters are not a list")
		}
		rest = trimOWS(rest[1:])
	}
	if len(values) != 4 {
		return nil, errors.New("it lacks a parameter")
	}
	return values, nil
}

// authParam reads one auth-param = token BWS "=" BWS ( token / quoted-string )
// from the start of s, and returns its name, its value and what follows.
func authParam(s string) (name, value, rest string, err error) {
	n := tokenLength(s)
	if n == 0 {
		return "", "", "", errors.New("a parameter's name is not a token")
	}
	name, rest = s[:n], trimOWS(s[n:])
	if rest == "" || rest[0] != '=' {
		return "", "", "", errors.New("a parameter has no value")
	}
	rest = trimOWS(rest[1:])
	if rest == "" || rest[0] != '"' {
		n = tokenLength(rest)
		if n == 0 {
			return "", "", "", errors.New("a value is neither a token nor a quoted-string")
		}
		return name, rest[:n], rest[n:], nil
	}
	for i := 1; i < len(rest); i++ {
		switch c := rest[i]; {
		case c == '"':
			return name, rest[1:i], rest[i+1:], nil
		case c == '\\':
			return "", "", "", errors.New("a quoted value holds a backslash")
		case c != '\t' && (c < ' ' || c == 0x7f):
			return "", "", "", errors.New("a quoted value holds a control character")
		}
	}
	return "", "", "", errors.New("a quoted value is not closed")
}

// tokenLength is how many bytes at the start of s are tchar (RFC 9110 §5.6.2).
func tokenLength(s string) int {
	for i := 0; i < len(s); i++ {
		if !tchar(s[i]) {
			return i
		}
	}
	return len(s)
}

// tchar reports whether c may be in a token: a letter, a digit, or one of
// the visible characters RFC 9110 §5.6.2 does not count as delimiters.
func tchar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// LowerASCII is s with A to Z made lowercase, and nothing else changed: the
// one fold every comparison of a protocol token in any case makes, in both
// repositories. A token is ASCII (RFC 9110 §5.6.2), and Unicode's case
// folding, strings.EqualFold's and strings.ToLower's, takes characters that
// are no token's for ASCII letters (U+017F folds to s, the Kelvin sign to
// k), so a value a token would refuse would read as one. The linter refuses
// EqualFold, ToLower, ToUpper and ToTitle of strings and bytes
// (.golangci.yml; #268, #405).
func LowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// trimOWS drops optional whitespace, spaces and tabs, from the start of s.
func trimOWS(s string) string { return strings.TrimLeft(s, " \t") }

// Verify checks the pass at now: that it is the pass of the mailbox whose
// identity is id, made for server, not run out, running out at most
// MaxPassLifetime from now, and signed by the signer its rank names: the
// identity at rank 0, and otherwise the working key of cert, a certificate of
// that identity its caller has checked, whose serial must be the rank and
// which must be valid at now. A pass of a rank above 0 with no cert, or whose
// rank is not cert's serial, is ErrCertificate: the pass is by a certificate
// the caller does not take a pass by. It makes one signature check at most. It
// returns the signer: a server takes a pass only by the identity or by the
// certificate the call takes a pass by, and only for a name that is the
// server's own, which are the caller's to check (PROTOCOL.md §8).
func (p *Pass) Verify(id *Identity, cert *Certificate, server string, now time.Time) (*Signer, error) {
	if p.Address != id.Address() {
		return nil, fmt.Errorf("%w: it is another mailbox's", ErrPass)
	}
	if err := CheckServerName(server); err != nil {
		return nil, err
	}
	if !now.Before(p.NotAfter) {
		return nil, ErrPassExpired
	}
	if p.NotAfter.After(now.Add(MaxPassLifetime)) {
		return nil, fmt.Errorf("%w: it runs out more than %d minutes from now", ErrPass, MaxPassLifetime/time.Minute)
	}
	key, signer := id.PublicKey(), IdentitySigner()
	if p.Rank != 0 {
		if cert == nil || cert.Serial() != p.Rank {
			return nil, fmt.Errorf("%w: the pass is not by the certificate this call takes a pass by", ErrCertificate)
		}
		if err := cert.ValidAt(now); err != nil {
			return nil, err
		}
		key, signer = cert.WorkingKey(), CertificateSigner(cert)
	}
	if err := Verify(key, PassStatement(p.Address, p.Rank, server, p.NotAfter), p.signature); err != nil {
		return nil, fmt.Errorf("%w: its signature does not verify", ErrPass)
	}
	return signer, nil
}
