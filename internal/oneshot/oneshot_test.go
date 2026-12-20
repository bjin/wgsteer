package oneshot

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bjin/wgsteer/internal/nftable"
	"github.com/bjin/wgsteer/internal/wgdev"
)

var (
	r1     = netip.MustParseAddrPort("10.0.1.1:40001")
	r2     = netip.MustParseAddrPort("10.0.2.1:40002")
	r3     = netip.MustParseAddrPort("[fd00::3]:40003")
	alias  = netip.MustParseAddrPort("10.0.2.11:40002")
	server = wgtypes.Key{1}
	other  = wgtypes.Key{2}
)

const hold = 3 * time.Second

type setCall struct {
	peer      wgtypes.Key
	ep        netip.AddrPort
	keepalive time.Duration
	kick      bool
}

// fakeDev mirrors wgdev's netlink calls on an in-memory device.
type fakeDev struct {
	h    *harness
	dev  wgdev.Device
	sets []setCall
	// failStep makes the next SetEndpoint fail at that netlink call
	// (1-based), with the calls before it applied.
	failStep int
}

func (f *fakeDev) Get(name string) (*wgdev.Device, error) {
	d := f.dev
	d.Peers = slices.Clone(f.dev.Peers)
	return &d, nil
}

func (f *fakeDev) peer(k wgtypes.Key) *wgdev.Peer {
	for i := range f.dev.Peers {
		if f.dev.Peers[i].PublicKey == k {
			return &f.dev.Peers[i]
		}
	}
	return nil
}

func (f *fakeDev) SetEndpoint(name string, peer wgtypes.Key, ep netip.AddrPort, keepalive time.Duration, kick bool) error {
	f.h.events = append(f.h.events, "set "+ep.String())
	f.sets = append(f.sets, setCall{peer, ep, keepalive, kick})
	type call struct {
		ep netip.AddrPort
		ka *time.Duration
	}
	calls := []call{{ep: ep}}
	switch {
	case kick && keepalive > 0:
		calls = []call{{ep, new(time.Duration(0))}, {ka: new(keepalive)}}
	case kick:
		calls = []call{{ep, new(time.Duration(0))}, {ka: new(time.Second)}, {ka: new(time.Duration(0))}}
	}
	p := f.peer(peer)
	for i, c := range calls {
		if f.failStep == i+1 {
			f.failStep = 0
			return fmt.Errorf("fake netlink call %d failed", i+1)
		}
		if c.ep.IsValid() {
			p.Endpoint = c.ep
		}
		if c.ka != nil {
			p.Keepalive = *c.ka
		}
	}
	return nil
}

type fakeNFT struct {
	h       *harness
	applies []nftable.Ruleset
	errs    []error // returned by the next Apply calls, in order
	closed  bool
}

func (f *fakeNFT) Info() nftable.TableInfo {
	return nftable.TableInfo{Name: "wgsteer_wg0", Chain: "input", OwnerFlag: true, Owner: 7}
}

func (f *fakeNFT) Apply(rs nftable.Ruleset) ([]nftable.Counter, error) {
	f.h.events = append(f.h.events, "apply")
	f.applies = append(f.applies, rs)
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		return nil, err
	}
	return nil, nil
}

func (f *fakeNFT) Counters() ([]nftable.Counter, error) { return nil, nil }

func (f *fakeNFT) Close() error {
	f.h.events = append(f.h.events, "close")
	f.closed = true
	return nil
}

// harness runs a runner on a fake clock: every wait advances it, and every
// hold poll then calls tick, which plays the outside world (roaming,
// resets).
type harness struct {
	cfg     config
	dev     *fakeDev
	nft     *fakeNFT
	openErr error
	events  []string
	clock   time.Time
	base    time.Time
	tick    func(h *harness)
	// interrupt reports whether a signal arrives during the wait for d
	// that starts now.
	interrupt func(h *harness, d time.Duration) bool
	log       bytes.Buffer
}

func newHarness() *harness {
	h := &harness{
		cfg:   config{device: "wg0", target: r2, hold: hold, table: "wgsteer_wg0", kick: true},
		clock: time.Unix(1_000_000, 0),
	}
	h.base = h.clock
	h.dev = &fakeDev{h: h, dev: wgdev.Device{
		Name: "wg0", Type: "kernel", ListenPort: 51820,
		Peers: []wgdev.Peer{{PublicKey: server, Endpoint: r1, Keepalive: 25 * time.Second, RxBytes: 100}},
	}}
	h.nft = &fakeNFT{h: h}
	return h
}

func (h *harness) run() error {
	r := &runner{
		cfg: h.cfg,
		log: slog.New(slog.NewTextHandler(&h.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		dev: h.dev,
		openNFT: func(string) (firewall, error) {
			if h.openErr != nil {
				return nil, h.openErr
			}
			h.events = append(h.events, "open")
			return h.nft, nil
		},
		now: func() time.Time { return h.clock },
		wait: func(d time.Duration) os.Signal {
			if h.interrupt != nil && h.interrupt(h, d) {
				return os.Interrupt
			}
			h.clock = h.clock.Add(d)
			if h.tick != nil && d == pollInterval {
				h.tick(h)
			}
			return nil
		},
	}
	return r.run()
}

func (h *harness) elapsed() time.Duration { return h.clock.Sub(h.base) }

func (h *harness) peer() wgdev.Peer { return *h.dev.peer(server) }

func (h *harness) sets() int {
	n := 0
	for _, e := range h.events {
		if strings.HasPrefix(e, "set ") {
			n++
		}
	}
	return n
}

func (h *harness) logged(msg string) bool {
	return strings.Contains(h.log.String(), "msg=\""+msg+"\"")
}

// wantFailure asserts that err is a failure of step whose error contains part.
func wantFailure(t *testing.T, err error, step, part string) {
	t.Helper()
	var f *failure
	if !errors.As(err, &f) || f.step != step || !strings.Contains(f.err.Error(), part) {
		t.Fatalf("err = %v, want a %q failure containing %q", err, step, part)
	}
}

func TestSwitchBlocksSetsHoldsThenReleases(t *testing.T) {
	h := newHarness()
	h.tick = func(h *harness) {
		if h.nft.closed {
			t.Fatalf("table closed during the hold at +%v", h.elapsed())
		}
	}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"open", "apply", "set " + r2.String(), "close"}; !slices.Equal(h.events, want) {
		t.Fatalf("events = %v, want %v", h.events, want)
	}
	if want := (nftable.Ruleset{ListenPort: 51820, Denied: []netip.AddrPort{r1}}); !h.nft.applies[0].Equal(want) {
		t.Fatalf("rules = %+v, want %+v", h.nft.applies[0], want)
	}
	if want := (setCall{server, r2, 25 * time.Second, true}); h.dev.sets[0] != want {
		t.Fatalf("set = %+v, want %+v", h.dev.sets[0], want)
	}
	// Released at the first read at the end of the hold, which starts
	// after the 1 ms drain and the write.
	if got, want := h.elapsed(), time.Millisecond+hold; got != want {
		t.Fatalf("released after %v, want %v", got, want)
	}
	if p := h.peer(); p.Endpoint != r2 || p.Keepalive != 25*time.Second {
		t.Fatalf("peer = %+v", p)
	}
	if !h.logged("oneshot done") || !h.logged("oneshot nft table deleted") {
		t.Fatalf("log:\n%s", h.log.String())
	}
}

// --endpoints only resolves and labels: the deny-list is the endpoint left
// alone, also after a listen-port rebuild, and a listed endpoint is no more
// special during the hold than any other.
func TestEndpointsListIsOnlyAReference(t *testing.T) {
	h := newHarness()
	h.cfg.endpoints = writeList(t, r1.String(), r2.String(), r3.String())
	h.tick = func(h *harness) {
		h.dev.dev.ListenPort = 40000
		if h.elapsed() < 2*pollInterval {
			h.dev.peer(server).Endpoint = r3
		}
	}
	wantFailure(t, h.run(), "verify", "device is on "+r3.String()+", neither the target nor the endpoint left")
	if len(h.nft.applies) != 2 {
		t.Fatalf("applies = %+v, want the switch and one rebuild", h.nft.applies)
	}
	for _, rs := range h.nft.applies {
		if want := []netip.AddrPort{r1}; !slices.Equal(rs.Denied, want) {
			t.Fatalf("denied = %v, want %v", rs.Denied, want)
		}
	}
	if h.sets() != 1 {
		t.Fatalf("a listed endpoint was fought: %v", h.events)
	}
}

func writeList(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "endpoints")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSwitchByNameOrIndex(t *testing.T) {
	list := []string{r1.String() + " # one", r2.String() + " # two", r3.String()}
	for _, c := range []struct {
		arg, ref string
		want     netip.AddrPort
		label    string
	}{
		{"two", "two", r2, "#two"},
		{"#1", "1", r2, "#two"}, // 0-based: the second entry; a named endpoint keeps its label
		{"2", "2", r3, "#2"},    // unnamed: its label is its index
	} {
		t.Run(c.arg, func(t *testing.T) {
			h := newHarness()
			h.cfg.target, h.cfg.targetRef, h.cfg.targetArg = netip.AddrPort{}, c.ref, c.arg
			h.cfg.endpoints = writeList(t, list...)
			if err := h.run(); err != nil {
				t.Fatal(err)
			}
			if h.dev.sets[0].ep != c.want || h.peer().Endpoint != c.want {
				t.Fatalf("set %v, peer %v; want %v", h.dev.sets[0].ep, h.peer().Endpoint, c.want)
			}
			if want := "from=" + r1.String() + " from_label=#one to=" + c.want.String() + " to_label=" + c.label + " "; !strings.Contains(h.log.String(), want) {
				t.Fatalf("labels missing:\n%s", h.log.String())
			}
		})
	}
}

func TestUnknownReferenceFails(t *testing.T) {
	for _, c := range []struct{ ref, err string }{
		{"nope", `no endpoint named "nope"`},
		{"3", "no endpoint #3: the list has 3, indexed from 0"},
	} {
		h := newHarness()
		h.cfg.target, h.cfg.targetRef = netip.AddrPort{}, c.ref
		h.cfg.endpoints = writeList(t, r1.String()+" # one", r2.String(), r3.String())
		wantFailure(t, h.run(), "endpoints", c.err)
		if len(h.events) > 0 {
			t.Fatalf("%s: lock taken or device touched: %v", c.ref, h.events)
		}
	}
}

func TestRefusedWhileTableOwned(t *testing.T) {
	h := newHarness()
	h.openErr = fmt.Errorf("%w: table inet wgsteer_wg0, owner netlink port 42", nftable.ErrOwnedElsewhere)
	err := h.run()
	wantFailure(t, err, "nft", "a wgsteer daemon or another --switch manages wg0")
	if !errors.Is(err, nftable.ErrOwnedElsewhere) || len(h.events) > 0 || h.peer().Endpoint != r1 {
		t.Fatalf("err %v, events %v, peer %+v", err, h.events, h.peer())
	}
}

func TestAbortWhenDenyListNotCommitted(t *testing.T) {
	h := newHarness()
	h.nft.errs = []error{fmt.Errorf("%w: EINVAL", nftable.ErrRejected)}
	wantFailure(t, h.run(), "nft", "device untouched")
	if want := []string{"open", "apply", "close"}; !slices.Equal(h.events, want) {
		t.Fatalf("events = %v, want %v", h.events, want)
	}
	if h.peer().Endpoint != r1 {
		t.Fatalf("device touched: %+v", h.peer())
	}
}

func TestAlreadyOnTarget(t *testing.T) {
	h := newHarness()
	h.cfg.target = r1
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"open", "close"}; !slices.Equal(h.events, want) {
		t.Fatalf("events = %v, want %v", h.events, want)
	}
	if !h.logged("oneshot already on target") {
		t.Fatalf("log:\n%s", h.log.String())
	}
}

func TestPeerSelection(t *testing.T) {
	addPeer := func(h *harness) {
		h.dev.dev.Peers = append(h.dev.dev.Peers, wgdev.Peer{PublicKey: other, Endpoint: r3, Keepalive: 0})
	}
	t.Run("several peers need --peer", func(t *testing.T) {
		h := newHarness()
		addPeer(h)
		wantFailure(t, h.run(), "peer", "wg0 has 2 peers; choose one with --peer")
		if h.sets() > 0 || len(h.nft.applies) > 0 {
			t.Fatalf("events = %v", h.events)
		}
	})
	t.Run("--peer picks it", func(t *testing.T) {
		h := newHarness()
		addPeer(h)
		h.cfg.peer, h.cfg.hasPeer = other, true
		if err := h.run(); err != nil {
			t.Fatal(err)
		}
		if want := (setCall{other, r2, 0, true}); h.dev.sets[0] != want {
			t.Fatalf("set = %+v, want %+v", h.dev.sets[0], want)
		}
		if want := []netip.AddrPort{r3}; !slices.Equal(h.nft.applies[0].Denied, want) {
			t.Fatalf("denied = %v, want %v", h.nft.applies[0].Denied, want)
		}
		if h.peer().Endpoint != r1 {
			t.Fatalf("other peer touched: %+v", h.peer())
		}
	})
	t.Run("unknown --peer", func(t *testing.T) {
		h := newHarness()
		h.cfg.peer, h.cfg.hasPeer = other, true
		wantFailure(t, h.run(), "peer", "not found on wg0")
	})
}

func TestRoamBackIsReasserted(t *testing.T) {
	h := newHarness()
	roamed := false
	h.tick = func(h *harness) {
		if !roamed {
			roamed = true
			h.dev.peer(server).Endpoint = r1 // late old-path packets
		}
	}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if want := []setCall{{server, r2, 25 * time.Second, true}, {server, r2, 25 * time.Second, true}}; !slices.Equal(h.dev.sets, want) {
		t.Fatalf("sets = %+v, want %+v", h.dev.sets, want)
	}
	if !h.logged("oneshot re-assert") || h.peer().Endpoint != r2 {
		t.Fatalf("peer %+v, log:\n%s", h.peer(), h.log.String())
	}
}

func TestGivesUpAtTwiceTheHold(t *testing.T) {
	h := newHarness()
	h.tick = func(h *harness) { h.dev.peer(server).Endpoint = r1 } // roamed back on every read
	wantFailure(t, h.run(), "verify", "within twice --switch-hold")
	if got, want := h.elapsed(), time.Millisecond+2*hold; got != want {
		t.Fatalf("gave up after %v, want %v", got, want)
	}
	if h.events[len(h.events)-1] != "close" {
		t.Fatalf("events = %v", h.events)
	}
}

func TestOtherEndpointIsNotFoughtAndFails(t *testing.T) {
	h := newHarness()
	h.tick = func(h *harness) {
		if h.elapsed() < 2*pollInterval {
			h.dev.peer(server).Endpoint = alias
		}
	}
	wantFailure(t, h.run(), "verify", "device is on "+alias.String()+", neither the target nor the endpoint left")
	if h.sets() != 1 || !h.logged("oneshot other endpoint") {
		t.Fatalf("other endpoint fought or not logged: %v\n%s", h.events, h.log.String())
	}
	if got, want := h.elapsed(), time.Millisecond+hold; got != want {
		t.Fatalf("failed after %v, want %v", got, want)
	}
}

func TestFailedWriteIsRedoneWithOriginalKeepalive(t *testing.T) {
	for _, c := range []struct {
		name      string
		keepalive time.Duration
		failStep  int           // the keepalive restoration
		left      time.Duration // keepalive the failed write leaves
	}{
		{"keepalive 25s", 25 * time.Second, 2, 0},
		{"keepalive off", 0, 3, time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness()
			h.dev.peer(server).Keepalive = c.keepalive
			h.dev.failStep = c.failStep
			if err := h.run(); err != nil {
				t.Fatal(err)
			}
			if len(h.dev.sets) != 2 || h.dev.sets[1].keepalive != c.keepalive {
				t.Fatalf("sets = %+v, want a redo with keepalive %v", h.dev.sets, c.keepalive)
			}
			if p := h.peer(); p.Endpoint != r2 || p.Keepalive != c.keepalive {
				t.Fatalf("peer = %+v", p)
			}
			if !h.logged("oneshot write resumed") {
				t.Fatalf("log:\n%s", h.log.String())
			}
		})
	}
}

func TestKeepaliveChangedDuringHoldFails(t *testing.T) {
	h := newHarness()
	h.tick = func(h *harness) { h.dev.peer(server).Keepalive = 10 * time.Second }
	wantFailure(t, h.run(), "verify", "keepalive is 10s, not the original 25s")
}

func TestListenPortChangeRebuildsRules(t *testing.T) {
	h := newHarness()
	h.tick = func(h *harness) { h.dev.dev.ListenPort = 40000 }
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	if len(h.nft.applies) != 2 || h.nft.applies[1].ListenPort != 40000 || !slices.Equal(h.nft.applies[1].Denied, []netip.AddrPort{r1}) {
		t.Fatalf("applies = %+v", h.nft.applies)
	}
}

// A recreated device on a new port, roamed back to the denied endpoint
// meanwhile: nothing is written until the rules for the new port commit,
// and the re-assert waits for the read after that commit.
func TestFailedPortRebuildBlocksWrites(t *testing.T) {
	rejected := fmt.Errorf("%w: EBUSY", nftable.ErrRejected)
	h := newHarness()
	h.nft.errs = []error{nil, rejected, rejected} // the switch, then two failed rebuilds
	moved := false
	h.tick = func(h *harness) {
		if !moved {
			moved = true
			h.dev.dev.ListenPort = 40000
			h.dev.peer(server).Endpoint = r1
		}
	}
	if err := h.run(); err != nil {
		t.Fatal(err)
	}
	want := []string{"open", "apply", "set " + r2.String(), "apply", "apply", "apply", "set " + r2.String(), "close"}
	if !slices.Equal(h.events, want) {
		t.Fatalf("events = %v, want %v", h.events, want)
	}
	if rs := h.nft.applies[3]; rs.ListenPort != 40000 || !slices.Equal(rs.Denied, []netip.AddrPort{r1}) {
		t.Fatalf("rebuild = %+v", rs)
	}
	if n := strings.Count(h.log.String(), `msg="oneshot nft error"`); n != 1 {
		t.Fatalf("%d nft error records, want one per failure series:\n%s", n, h.log.String())
	}
	if p := h.peer(); p.Endpoint != r2 || p.Keepalive != 25*time.Second {
		t.Fatalf("peer = %+v", p)
	}
}

func TestPortRebuildNeverCommittedFails(t *testing.T) {
	rejected := fmt.Errorf("%w: EBUSY", nftable.ErrRejected)
	h := newHarness()
	h.nft.errs = append([]error{nil}, slices.Repeat([]error{rejected}, 100)...)
	h.tick = func(h *harness) {
		h.dev.dev.ListenPort = 40000
		h.dev.peer(server).Endpoint = r1
	}
	wantFailure(t, h.run(), "nft", "deny-list not rebuilt for listen port 40000")
	if h.sets() != 1 {
		t.Fatalf("wrote without the rules for the new port: %v", h.events)
	}
	if got, want := h.elapsed(), time.Millisecond+2*hold; got != want {
		t.Fatalf("gave up after %v, want %v", got, want)
	}
}

func TestInterrupt(t *testing.T) {
	t.Run("before the switch", func(t *testing.T) {
		h := newHarness()
		h.interrupt = func(*harness, time.Duration) bool { return true }
		wantFailure(t, h.run(), "interrupted", "device untouched")
		if want := []string{"open", "close"}; !slices.Equal(h.events, want) {
			t.Fatalf("events = %v, want %v", h.events, want)
		}
	})
	t.Run("during the hold", func(t *testing.T) {
		h := newHarness()
		h.interrupt = func(h *harness, d time.Duration) bool { return h.elapsed() >= time.Second }
		wantFailure(t, h.run(), "interrupted", "deny-list removed early")
		if h.peer().Endpoint != r2 || h.events[len(h.events)-1] != "close" {
			t.Fatalf("peer %+v, events %v", h.peer(), h.events)
		}
	})
	t.Run("with a pending write", func(t *testing.T) {
		h := newHarness()
		h.dev.failStep = 2
		h.interrupt = func(h *harness, d time.Duration) bool { return d == pollInterval }
		wantFailure(t, h.run(), "interrupted", "deny-list removed early")
		if p := h.peer(); p.Keepalive != 25*time.Second {
			t.Fatalf("keepalive left at %v", p.Keepalive)
		}
	})
}
