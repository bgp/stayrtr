package e2e

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/bgp/stayrtr/rtr"
)

// vrp is one IPv4 or IPv6 Prefix PDU payload as a router stores it
// (bis §5.9, §5.10): the record is {prefix, maxLength, asn}.
type vrp struct {
	Prefix netip.Prefix
	MaxLen uint8
	ASN    uint32
}

func (v vrp) String() string {
	return fmt.Sprintf("%s-%d AS%d", v.Prefix, v.MaxLen, v.ASN)
}

// routerKey is one Router Key PDU payload (bis §5.11).
type routerKey struct {
	SKI  string
	ASN  uint32
	SPKI string
}

func (k routerKey) String() string {
	return fmt.Sprintf("key %x AS%d", k.SKI, k.ASN)
}

// router is a simulated RTR router: the data it has applied and the
// session and serial of the End of Data that completed it.
type router struct {
	version uint8
	synced  bool // has completed at least one exchange
	session uint16
	serial  uint32
	vrps    map[vrp]bool
	keys    map[routerKey]bool
}

func newRouter(version uint8) *router {
	return &router{version: version, vrps: map[vrp]bool{}, keys: map[routerKey]bool{}}
}

func (r *router) clone() *router {
	c := *r
	c.vrps = copyMap(r.vrps)
	c.keys = copyMap(r.keys)
	return &c
}

func copyMap[K comparable](m map[K]bool) map[K]bool {
	c := make(map[K]bool, len(m))
	for k := range m {
		c[k] = true
	}
	return c
}

// answer is how the cache answered a query.
type answer int

const (
	answerData       answer = iota // Cache Response, payload PDUs, End of Data
	answerCacheReset               // Cache Reset (bis §5.6)
	answerNoData                   // Error Report code 2, No Data Available (bis §8.4)
)

// exchange is one query and every PDU the cache sent back, kept for
// failure reports.
type exchange struct {
	query  rtr.PDU
	pdus   []rtr.PDU
	answer answer
}

func (ex *exchange) String() string {
	if ex == nil {
		return "    (no exchange)\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "    > %v\n", ex.query)
	for _, p := range ex.pdus {
		fmt.Fprintf(&b, "    < %v\n", p)
	}
	return b.String()
}

// resetQuery asks for the full data set (bis §5.4) and replaces what
// the router has with it.
func (r *router) resetQuery(addr string) (*exchange, error) {
	return r.exchange(addr, &rtr.PDUResetQuery{Version: r.version}, false)
}

// serialQuery asks for the changes since the router's serial (bis §5.3)
// and applies them to what the router has.
func (r *router) serialQuery(addr string) (*exchange, error) {
	q := &rtr.PDUSerialQuery{Version: r.version, SessionId: r.session, SerialNumber: r.serial}
	return r.exchange(addr, q, true)
}

// exchange sends one query on a new connection and reads PDUs until
// End of Data, Cache Reset or Error Report. The router's state changes
// only when End of Data arrives and nothing was wrong (bis §8.2).
// The returned error describes a protocol violation or a transport
// failure; the exchange is returned either way.
func (r *router) exchange(addr string, query rtr.PDU, incremental bool) (*exchange, error) {
	ex := &exchange{query: query}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return ex, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// The server decodes one PDU per read, so send the query in one write.
	if _, err := conn.Write(query.Bytes()); err != nil {
		return ex, err
	}

	vrps := map[vrp]bool{}
	keys := map[routerKey]bool{}
	if incremental {
		vrps = copyMap(r.vrps)
		keys = copyMap(r.keys)
	}
	started := false // saw Cache Response
	var session uint16

	rd := bufio.NewReader(conn)
	for {
		pdu, err := rtr.Decode(rd)
		if err != nil {
			return ex, fmt.Errorf("reading PDU: %w", err)
		}
		ex.pdus = append(ex.pdus, pdu)
		if pdu.GetVersion() != r.version {
			return ex, fmt.Errorf("PDU version %d, router speaks %d", pdu.GetVersion(), r.version)
		}
		switch p := pdu.(type) {
		case *rtr.PDUSerialNotify:
			// Unsolicited and harmless (bis §5.2).
		case *rtr.PDUCacheResponse:
			if started {
				return ex, fmt.Errorf("second Cache Response")
			}
			if incremental && p.SessionId != r.session {
				return ex, fmt.Errorf("Cache Response session %d, router has session %d", p.SessionId, r.session)
			}
			started = true
			session = p.SessionId
		case *rtr.PDUIPv4Prefix:
			if !started {
				return ex, fmt.Errorf("prefix before Cache Response")
			}
			if err := apply(vrps, vrp{p.Prefix, p.MaxLen, p.ASN}, p.Flags); err != nil {
				return ex, err
			}
		case *rtr.PDUIPv6Prefix:
			if !started {
				return ex, fmt.Errorf("prefix before Cache Response")
			}
			if err := apply(vrps, vrp{p.Prefix, p.MaxLen, p.ASN}, p.Flags); err != nil {
				return ex, err
			}
		case *rtr.PDURouterKey:
			if !started {
				return ex, fmt.Errorf("router key before Cache Response")
			}
			k := routerKey{string(p.SubjectKeyIdentifier), p.ASN, string(p.SubjectPublicKeyInfo)}
			if err := apply(keys, k, p.Flags); err != nil {
				return ex, err
			}
		case *rtr.PDUEndOfData:
			if !started {
				return ex, fmt.Errorf("End of Data before Cache Response")
			}
			// bis §5.7: same Session ID as the Cache Response.
			if p.SessionId != session {
				return ex, fmt.Errorf("End of Data session %d, Cache Response session %d", p.SessionId, session)
			}
			if r.synced && session == r.session && p.SerialNumber < r.serial {
				return ex, fmt.Errorf("End of Data serial %d is lower than serial %d the router already has", p.SerialNumber, r.serial)
			}
			r.synced = true
			r.session = session
			r.serial = p.SerialNumber
			r.vrps = vrps
			r.keys = keys
			ex.answer = answerData
			return ex, nil
		case *rtr.PDUCacheReset:
			if started || !incremental {
				return ex, fmt.Errorf("Cache Reset is only an answer to a Serial Query (bis §5.6)")
			}
			ex.answer = answerCacheReset
			return ex, nil
		case *rtr.PDUErrorReport:
			if p.ErrorCode == rtr.PDU_ERROR_NODATA && !started {
				ex.answer = answerNoData
				return ex, nil
			}
			return ex, fmt.Errorf("Error Report code %d: %q", p.ErrorCode, p.ErrorMsg)
		default:
			return ex, fmt.Errorf("unexpected %s PDU", rtr.TypeToString(pdu.GetType()))
		}
	}
}

// apply adds or removes one record. bis §5.3: a withdrawal of a record
// the router does not have is error code 6, an announcement of a
// record it already has is error code 7.
func apply[K comparable](set map[K]bool, k K, flags uint8) error {
	if flags&1 == rtr.FLAG_ADDED {
		if set[k] {
			return fmt.Errorf("duplicate announcement of %v (bis §5.3, error code 7)", k)
		}
		set[k] = true
		return nil
	}
	if !set[k] {
		return fmt.Errorf("withdrawal of unknown record %v (bis §5.3, error code 6)", k)
	}
	delete(set, k)
	return nil
}

func sameSet[K comparable](a, b map[K]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// setString prints a set sorted, so equal sets print the same.
func setString[K comparable](set map[K]bool) string {
	s := make([]string, 0, len(set))
	for k := range set {
		s = append(s, fmt.Sprint(k))
	}
	sort.Strings(s)
	return "{" + strings.Join(s, ", ") + "}"
}

// setDiff prints what got is missing and what it has extra, compared
// to want.
func setDiff[K comparable](want, got map[K]bool) string {
	missing := map[K]bool{}
	extra := map[K]bool{}
	for k := range want {
		if !got[k] {
			missing[k] = true
		}
	}
	for k := range got {
		if !want[k] {
			extra[k] = true
		}
	}
	return fmt.Sprintf("missing %s, extra %s", setString(missing), setString(extra))
}
