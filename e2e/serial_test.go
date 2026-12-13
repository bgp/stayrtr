package e2e

import (
	"flag"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	seedFlag  = flag.Int64("e2e.seed", 1, "first random seed")
	seedsFlag = flag.Int("e2e.seeds", 1, "number of seeds to run, starting at -e2e.seed")
	gensFlag  = flag.Int("e2e.gens", 15, "number of data sets (generations) per seed")
)

// keptSerials is how many past serials the server can answer a Serial
// Query from (KeepDifference in cmd/stayrtr). From further back it may
// answer Cache Reset.
const keptSerials = 3

// pool is what generations are drawn from: distinct {prefix, maxLength,
// asn}, host bits zero, prefix length <= maxLength <= address length.
var pool = []vrp{
	{netip.MustParsePrefix("192.0.2.0/24"), 24, 64496},
	{netip.MustParsePrefix("192.0.2.0/24"), 24, 64497},
	{netip.MustParsePrefix("192.0.2.0/24"), 25, 64496},
	{netip.MustParsePrefix("198.51.100.0/24"), 24, 64498},
	{netip.MustParsePrefix("203.0.113.0/24"), 26, 64499},
	{netip.MustParsePrefix("10.0.0.0/8"), 16, 64500},
	{netip.MustParsePrefix("2001:db8::/32"), 48, 64496},
	{netip.MustParsePrefix("2001:db8::/32"), 32, 64497},
	{netip.MustParsePrefix("2001:db8:1::/48"), 48, 64498},
	{netip.MustParsePrefix("2001:db8:2::/48"), 64, 64499},
	{netip.MustParsePrefix("2001:db8:3::/48"), 48, 64500},
	{netip.MustParsePrefix("2001:db8:3::/48"), 48, 64501},
}

// makeGenerations draws n data sets of 0-8 VRPs from pool. The sequence
// always holds an empty set and a set identical to the one before it.
func makeGenerations(rng *rand.Rand, n int) [][]vrp {
	gens := make([][]vrp, n)
	for i := range gens {
		switch {
		case i > 0 && rng.Intn(6) == 0:
			gens[i] = gens[i-1]
		case rng.Intn(6) == 0:
			gens[i] = nil
		default:
			for _, j := range rng.Perm(len(pool))[:rng.Intn(9)] {
				gens[i] = append(gens[i], pool[j])
			}
		}
	}
	if n < 4 {
		return gens
	}
	emptyAt := 1 + rng.Intn(n-1)
	gens[emptyAt] = nil
	for {
		repeatAt := 1 + rng.Intn(n-1)
		if repeatAt != emptyAt && repeatAt-1 != emptyAt {
			gens[repeatAt] = gens[repeatAt-1]
			return gens
		}
	}
}

func toSet(vrps []vrp) map[vrp]bool {
	set := map[vrp]bool{}
	for _, v := range vrps {
		set[v] = true
	}
	return set
}

// TestSerialQueryDeltas feeds stayrtr a random sequence of data sets
// through its JSON file and SIGHUP, and after each one checks what
// simulated routers see over RTR:
//
//   - A Reset Query returns exactly the current set (bis §5.4, §8.1).
//     An empty set may be answered with No Data instead (bis §8.4; see
//     issue #170).
//   - The serial changes when, and only when, the served set changes,
//     never goes down, and never names two different sets (bis §2,
//     "Serial Number").
//   - A router frozen at any serial seen before sends a Serial Query
//     (bis §5.3). Applying the answer must give the current set, with
//     no duplicate announcement or unknown withdrawal (bis §5.3, error
//     codes 6 and 7), and End of Data must carry the current serial
//     (bis §5.7, §8.2). Cache Reset is accepted only from more than
//     keptSerials serials back (bis §5.6, §8.3).
//
// Replay a failure with the -e2e.seed and -e2e.gens it prints.
func TestSerialQueryDeltas(t *testing.T) {
	bin := buildStayRTR(t)
	for _, version := range []uint8{1, 0} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			for seed := *seedFlag; seed < *seedFlag+int64(*seedsFlag); seed++ {
				t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
					runSeed(t, bin, version, seed, *gensFlag)
				})
			}
		})
	}
}

func runSeed(t *testing.T, bin string, version uint8, seed int64, n int) {
	gens := makeGenerations(rand.New(rand.NewSource(seed)), n)
	srv := startServer(t, bin)

	// One router per (serial, set) a Reset Query returned, frozen there.
	var routers []*router
	// What the Reset Query returned for the previous generation, nil
	// if it was No Data.
	var prev *router
	setAtSerial := map[uint32]string{}
	var highest uint32
	var emptyNoData, emptyData, deltas, cacheResets int

	for g, vrps := range gens {
		want := toSet(vrps)
		var failures []string
		fail := func(format string, args ...any) {
			failures = append(failures, fmt.Sprintf(format, args...))
		}

		srv.load(vrps)
		fresh, ex, err := pollReset(srv.addr, version, want)
		switch {
		case err != nil:
			fail("Reset Query: %v\n%s", err, ex)
		case ex.answer == answerNoData && len(want) != 0:
			fail("Reset Query: No Data, want %s\n%s", setString(want), ex)
		case ex.answer == answerNoData:
			emptyNoData++
		case !sameSet(fresh.vrps, want) || len(fresh.keys) != 0:
			fail("Reset Query: got %s %s, want %s: %s\n%s",
				setString(fresh.vrps), setString(fresh.keys), setString(want), setDiff(want, fresh.vrps), ex)
		default:
			if len(want) == 0 {
				emptyData++
			}
			s := fresh.serial
			key := setString(fresh.vrps)
			if old, ok := setAtSerial[s]; ok && old != key {
				fail("serial %d reused: first served with %s, now with %s (bis §2)", s, old, key)
			}
			if _, ok := setAtSerial[s]; !ok {
				setAtSerial[s] = key
			}
			if s < highest {
				fail("serial went down from %d to %d (bis §2)", highest, s)
			}
			highest = max(highest, s)
			if prev != nil {
				same := sameSet(prev.vrps, fresh.vrps)
				if same && s != prev.serial {
					fail("set unchanged but serial moved from %d to %d (bis §2)", prev.serial, s)
				}
				if !same && s == prev.serial {
					fail("set changed but serial stayed %d (bis §2)", s)
				}
			}
		}
		if len(failures) > 0 {
			t.Fatal(report(seed, version, gens, g, failures, srv))
		}
		resetAnswer := ex.answer

		var kept []*router
		for _, old := range routers {
			r := old.clone()
			ex, err := r.serialQuery(srv.addr)
			where := fmt.Sprintf("router at serial %d with %s", old.serial, setString(old.vrps))
			switch {
			case err != nil:
				fail("%s: Serial Query: %v\n  want %s\n%s", where, err, setString(want), ex)
			case ex.answer == answerNoData:
				if resetAnswer != answerNoData {
					fail("%s: Serial Query answered No Data, Reset Query did not\n%s", where, ex)
				}
				kept = append(kept, old)
			case ex.answer == answerCacheReset:
				if resetAnswer == answerData && int64(fresh.serial)-int64(old.serial) <= keptSerials {
					fail("%s: Cache Reset, but the serial is only %d behind %d\n%s",
						where, int64(fresh.serial)-int64(old.serial), fresh.serial, ex)
				}
				cacheResets++
				// Reset this router; it then sits at the current
				// serial, which the new router below covers.
				r = newRouter(version)
				if ex, err := r.resetQuery(srv.addr); err != nil || ex.answer != resetAnswer || !sameSet(r.vrps, want) {
					fail("%s: Reset Query after Cache Reset: %v, got %s, want %s\n%s",
						where, err, setString(r.vrps), setString(want), ex)
				}
			default:
				if !sameSet(r.vrps, want) || len(r.keys) != 0 {
					fail("%s: after Serial Query: got %s %s, want %s: %s\n%s",
						where, setString(r.vrps), setString(r.keys), setString(want), setDiff(want, r.vrps), ex)
				}
				if resetAnswer == answerData && r.serial != fresh.serial {
					fail("%s: End of Data serial %d, Reset Query serial %d\n%s", where, r.serial, fresh.serial, ex)
				}
				deltas++
				kept = append(kept, old)
			}
		}
		if len(failures) > 0 {
			t.Fatal(report(seed, version, gens, g, failures, srv))
		}
		routers = kept

		prev = nil
		if resetAnswer == answerData {
			prev = fresh
			if !hasRouter(routers, fresh) {
				routers = append(routers, fresh.clone())
			}
		}
	}
	t.Logf("seed %d: %d generations, %d Serial Queries answered with End of Data, %d with Cache Reset; empty set answered No Data %d times, empty Cache Response %d times (issue #170)",
		seed, len(gens), deltas, cacheResets, emptyNoData, emptyData)
}

// pollReset sends Reset Queries until the answer is want, or for three
// seconds, and returns the last one.
func pollReset(addr string, version uint8, want map[vrp]bool) (*router, *exchange, error) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		r := newRouter(version)
		ex, err := r.resetQuery(addr)
		if err != nil {
			return r, ex, err
		}
		done := ex.answer == answerNoData && len(want) == 0 ||
			ex.answer == answerData && sameSet(r.vrps, want) && len(r.keys) == 0
		if done || time.Now().After(deadline) {
			return r, ex, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func hasRouter(routers []*router, r *router) bool {
	for _, o := range routers {
		if o.serial == r.serial && sameSet(o.vrps, r.vrps) {
			return true
		}
	}
	return false
}

// report prints everything needed to understand and replay a failure.
func report(seed int64, version uint8, gens [][]vrp, at int, failures []string, srv *server) string {
	var b strings.Builder
	fmt.Fprintf(&b, "seed %d, protocol version %d, failed at generation %d\n", seed, version, at)
	fmt.Fprintf(&b, "replay: go test ./e2e/ -count=1 -v -run 'TestSerialQueryDeltas/v%d/seed=%d$' -e2e.seed=%d -e2e.gens=%d\n",
		version, seed, seed, len(gens))
	b.WriteString("generations:\n")
	for g, vrps := range gens {
		mark := ""
		if g == at {
			mark = "   <-- here"
		}
		fmt.Fprintf(&b, "  %2d: %s%s\n", g, setString(toSet(vrps)), mark)
	}
	b.WriteString("failures:\n")
	for _, f := range failures {
		fmt.Fprintf(&b, "- %s\n", f)
	}
	fmt.Fprintf(&b, "stayrtr log (tail):\n%s\n", srv.logTail(40))
	return b.String()
}
