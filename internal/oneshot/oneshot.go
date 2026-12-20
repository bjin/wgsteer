package oneshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bjin/wgsteer/internal/daemon"
	"github.com/bjin/wgsteer/internal/endpoints"
	"github.com/bjin/wgsteer/internal/nftable"
	"github.com/bjin/wgsteer/internal/wgdev"
)

// pollInterval is how often the device is read during the hold.
const pollInterval = 100 * time.Millisecond

// device is the live WireGuard device (*wgdev.Client).
type device interface {
	Get(name string) (*wgdev.Device, error)
	SetEndpoint(name string, peer wgtypes.Key, ep netip.AddrPort, keepalive time.Duration, kick bool) error
}

// firewall is the owner-flag nft table (*nftable.Manager).
type firewall interface {
	Info() nftable.TableInfo
	Apply(rs nftable.Ruleset) ([]nftable.Counter, error)
	Counters() ([]nftable.Counter, error)
	Close() error
}

// Run runs switch mode on the parsed command line and returns the exit
// code: 0 when a read at the end of the hold showed the target with the
// peer's original keepalive (or the peer already was on the target), 1
// otherwise. The result describes local state only: whether the server
// follows is not observable here.
func (f *Flags) Run(stderr io.Writer) int {
	c, err := f.config()
	if err != nil {
		fmt.Fprintln(stderr, "wgsteer:", err)
		return 1
	}
	// Signals are checked between steps, never inside an endpoint write:
	// an interrupted kick would leave its temporary keepalive behind.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: c.level}))
	if start(c, log, sigs) != nil {
		return 1
	}
	return 0
}

func start(c config, log *slog.Logger, sigs <-chan os.Signal) error {
	attrs := []any{"version", daemon.Version(), "device", c.device, "target", c.targetArg}
	if c.hasPeer {
		attrs = append(attrs, "peer", c.peer.String())
	}
	log.Info("oneshot start", append(attrs, "switch_hold", c.hold, "endpoints", c.endpoints,
		"nft_table", c.table, "kick", c.kick)...)
	if len(c.ignored) > 0 {
		log.Info("oneshot ignored flags", "flags", strings.Join(c.ignored, ","))
	}
	if err := daemon.ReportPrivileges(log); err != nil {
		return logFailure(log, &failure{step: "privileges", err: err})
	}
	wg, err := wgdev.Open()
	if err != nil {
		return logFailure(log, &failure{step: "wgctrl", err: err})
	}
	defer wg.Close()
	r := &runner{cfg: c, log: log, dev: wg, openNFT: openNFT, now: time.Now, wait: signalWait(sigs)}
	return r.run()
}

func openNFT(table string) (firewall, error) {
	m, err := nftable.Open(table)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// signalWait sleeps d (d <= 0 only polls) and returns the first signal
// received instead, or nil.
func signalWait(sigs <-chan os.Signal) func(time.Duration) os.Signal {
	return func(d time.Duration) os.Signal {
		if d <= 0 {
			select {
			case s := <-sigs:
				return s
			default:
				return nil
			}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case s := <-sigs:
			return s
		case <-t.C:
			return nil
		}
	}
}

// failure is a failed step; run logs it once the table is gone.
type failure struct {
	step  string
	err   error
	attrs []any
}

func (f *failure) Error() string { return f.step + ": " + f.err.Error() }

func (f *failure) Unwrap() error { return f.err }

func logFailure(log *slog.Logger, f *failure) error {
	log.Error("oneshot failed", append([]any{"step", f.step, "error", f.err}, f.attrs...)...)
	return f
}

// runner is one switch: lock, block, set, hold, verify, release.
type runner struct {
	cfg     config
	log     *slog.Logger
	dev     device
	openNFT func(table string) (firewall, error)
	now     func() time.Time
	// wait sleeps d, or returns the first interrupting signal instead;
	// d <= 0 only checks for one.
	wait func(d time.Duration) os.Signal

	fw         firewall             // nil until the table exists
	list       []endpoints.Endpoint // --endpoints, if given
	target     netip.AddrPort       // the literal --switch, or the entry it refers to
	peer       wgtypes.Key
	before     wgdev.Peer      // the peer as read before the switch
	keepalive  time.Duration   // before.Keepalive: every write restores it
	from       netip.AddrPort  // the endpoint left: the only one denied
	rules      nftable.Ruleset // in force
	last       *wgdev.Peer     // latest successful read
	readFailed bool
	portErr    error // the rules for the device's listen port are not in force
	pending    bool  // the latest endpoint write failed
	failures   int   // failed writes since the last successful one
	reasserts  int
	result     []any // "oneshot done" keys
}

// run executes the switch, deletes the table (whatever happened) and logs
// the outcome.
func (r *runner) run() error {
	f := r.execute()
	if r.fw != nil {
		if err := r.fw.Close(); err != nil {
			r.log.Warn("oneshot nft error", "op", "close", "error", err)
		} else {
			r.log.Info("oneshot nft table deleted", "table", r.cfg.table)
		}
	}
	if f != nil {
		return logFailure(r.log, f)
	}
	if r.result != nil {
		r.log.Info("oneshot done", r.result...)
	}
	return nil
}

// execute follows the daemon's switch order (docs/switching.md): take the
// table, which is also the lock against a daemon or another one-shot for
// the device; read the device under it; commit the deny-list; drain; set
// the endpoint with the kick; hold.
func (r *runner) execute() *failure {
	r.target = r.cfg.target
	if r.cfg.endpoints != "" {
		list, err := endpoints.Load(r.cfg.endpoints)
		if err != nil {
			return &failure{step: "endpoints", err: err}
		}
		r.list = list
		if r.cfg.targetRef != "" {
			if r.target, err = lookup(list, r.cfg.targetRef); err != nil {
				return &failure{step: "endpoints", err: fmt.Errorf("--switch %s: %s: %w", r.cfg.targetArg, r.cfg.endpoints, err)}
			}
		}
	}
	fw, err := r.openNFT(r.cfg.table)
	if err != nil {
		if errors.Is(err, nftable.ErrOwnedElsewhere) {
			err = fmt.Errorf("%w: a wgsteer daemon or another --switch manages %s", err, r.cfg.device)
		}
		return &failure{step: "nft", err: daemon.PrivilegeHint(err)}
	}
	r.fw = fw
	dev, err := r.dev.Get(r.cfg.device)
	if err != nil {
		return &failure{step: "device", err: daemon.PrivilegeHint(err)}
	}
	peer, err := r.pickPeer(dev)
	if err != nil {
		return &failure{step: "peer", err: err}
	}
	r.peer, r.before, r.keepalive = peer.PublicKey, peer, peer.Keepalive
	from := peer.Endpoint
	r.log.Info("oneshot device", "device", dev.Name, "type", dev.Type, "peer", peer.PublicKey.String(),
		"peers", len(dev.Peers), "listen_port", dev.ListenPort, "endpoint", epAttr(from),
		"keepalive", peer.Keepalive, "last_handshake", timeAttr(peer.LastHandshake))
	if from == r.target {
		r.log.Info("oneshot already on target", r.labelled("endpoint", from)...)
		return nil
	}
	if s := r.wait(0); s != nil {
		return &failure{step: "interrupted", err: fmt.Errorf("%v before the switch; device untouched", s)}
	}

	r.from = from
	r.rules = r.desired(uint16(dev.ListenPort))
	t0 := r.now()
	if _, err := r.fw.Apply(r.rules); err != nil {
		return &failure{step: "nft", err: fmt.Errorf("deny-list not committed, device untouched: %w", err)}
	}
	t1 := r.now()
	// Old-path packets accepted before the commit may still be queued in
	// kernel WireGuard's receive path; the hold re-asserts the target if
	// they roam the device back anyway.
	if s := r.wait(daemon.DrainDelay); s != nil {
		return &failure{step: "interrupted", err: fmt.Errorf("%v before the switch; device untouched", s)}
	}
	setErr := r.write()
	t2 := r.now()
	info := r.fw.Info()
	attrs := append(r.labelled("from", from, "to", r.target), "keepalive", r.keepalive, "kick", r.cfg.kick,
		"table", info.Name, "owner", info.Owner, "replaced_stale", info.ReplacedStale,
		"listen_port", r.rules.ListenPort, "denied", epsAttr(r.rules.Denied),
		"nft_ms", msAttr(t1.Sub(t0)), "block_set_gap_ms", msAttr(t2.Sub(t1)))
	if setErr != nil {
		attrs = append(attrs, "error", setErr)
	}
	r.log.Info("oneshot switch", attrs...)
	return r.hold(t2)
}

// lookup resolves a --switch reference: a 0-based list index (the `index`
// of the daemon's endpoint records; an unnamed endpoint's label is #index)
// or a configured name.
func lookup(list []endpoints.Endpoint, ref string) (netip.AddrPort, error) {
	if isIndex(ref) {
		i, err := strconv.Atoi(ref)
		if err != nil || i >= len(list) {
			return netip.AddrPort{}, fmt.Errorf("no endpoint #%s: the list has %d, indexed from 0", ref, len(list))
		}
		return list[i].Addr, nil
	}
	if i := slices.IndexFunc(list, func(e endpoints.Endpoint) bool { return e.Name == ref }); i >= 0 {
		return list[i].Addr, nil
	}
	return netip.AddrPort{}, fmt.Errorf("no endpoint named %q", ref)
}

// labelled returns key, endpoint pairs for a record, each followed by
// key_label when --endpoints is given: the endpoint's label (#name, or
// #index when unnamed), "unlisted", or "none".
func (r *runner) labelled(kv ...any) []any {
	out := make([]any, 0, 2*len(kv))
	for i := 0; i < len(kv); i += 2 {
		key, ap := kv[i].(string), kv[i+1].(netip.AddrPort)
		out = append(out, key, epAttr(ap))
		if r.list == nil {
			continue
		}
		label := "none"
		if ap.IsValid() {
			label = "unlisted"
			if j := slices.IndexFunc(r.list, func(e endpoints.Endpoint) bool { return e.Addr == ap }); j >= 0 {
				label = endpoints.Label(r.list[j].Name, j)
			}
		}
		out = append(out, key+"_label", label)
	}
	return out
}

// desired is the deny-list on port: the endpoint being left and nothing
// else; --endpoints only resolves and labels. A peer that had no endpoint
// leaves it empty.
func (r *runner) desired(port uint16) nftable.Ruleset {
	return nftable.Desired([]netip.AddrPort{r.from}, r.target, nil, port)
}

func (r *runner) pickPeer(dev *wgdev.Device) (wgdev.Peer, error) {
	if r.cfg.hasPeer {
		if p, ok := dev.Peer(r.cfg.peer); ok {
			return p, nil
		}
		return wgdev.Peer{}, fmt.Errorf("peer %s not found on %s", r.cfg.peer, dev.Name)
	}
	switch len(dev.Peers) {
	case 1:
		return dev.Peers[0], nil
	case 0:
		return wgdev.Peer{}, fmt.Errorf("%s has no peers", dev.Name)
	}
	return wgdev.Peer{}, fmt.Errorf("%s has %d peers; choose one with --peer", dev.Name, len(dev.Peers))
}

// hold keeps the deny-list in force for --switch-hold and reads the device
// every pollInterval, like the daemon's reconcile: a failed write is redone
// with the original keepalive (its result is judged on a later read); a
// device back on the endpoint left (late old-path packets) or on none is
// re-asserted; any other endpoint, listed in --endpoints or not, is left
// alone (an alias of the target or of the endpoint left, or an external
// change, which cannot be told apart locally).
//
// Success is the first read at or after the end of the hold that shows the
// target with the original keepalive and no pending write. A read then
// showing another endpoint or another keepalive fails at once; re-asserts
// and write retries go on until twice the hold.
func (r *runner) hold(start time.Time) *failure {
	end, limit := start.Add(r.cfg.hold), start.Add(2*r.cfg.hold)
	var other netip.AddrPort
	for {
		if s := r.wait(pollInterval); s != nil {
			if r.pending {
				r.redo() // best effort: restore the original keepalive
			}
			return r.fail("interrupted", fmt.Errorf("%v during the hold; deny-list removed early", s))
		}
		now := r.now()
		over := !now.Before(end)
		if peer, ok := r.read(); ok && r.pending {
			r.redo()
		} else if ok {
			ep := peer.Endpoint
			switch {
			case ep == r.target && !over:
			case ep == r.target && peer.Keepalive == r.keepalive:
				r.succeed(peer, now.Sub(start))
				return nil
			case ep == r.target:
				return r.fail("verify", fmt.Errorf("keepalive is %v, not the original %v", peer.Keepalive, r.keepalive))
			case !ep.IsValid() || ep == r.from:
				r.reassert(ep)
			case over:
				return r.fail("verify", fmt.Errorf("device is on %v, neither the target nor the endpoint left", ep))
			case ep != other:
				other = ep
				r.log.Warn("oneshot other endpoint", "observed", ep, "target", r.target)
			}
		}
		if !now.Before(limit) {
			if r.portErr != nil {
				return r.fail("nft", r.portErr)
			}
			if r.pending {
				return r.fail("write", fmt.Errorf("endpoint write still failing after %d attempts", r.failures))
			}
			return r.fail("verify", errors.New("no read showed the target with the original keepalive within twice --switch-hold"))
		}
	}
}

// read reads the managed peer and follows a listen-port change. It reports
// whether the hold may act on the read: not when it failed (the first
// failure of a series is logged), and not while the rules are not known to
// be in force on the device's listen port (syncPort).
func (r *runner) read() (wgdev.Peer, bool) {
	dev, err := r.dev.Get(r.cfg.device)
	if err == nil {
		if p, ok := dev.Peer(r.peer); ok {
			r.readFailed, r.last = false, &p
			return p, r.syncPort(uint16(dev.ListenPort))
		}
		err = fmt.Errorf("peer %s missing on %s", r.peer, dev.Name)
	}
	if !r.readFailed {
		r.readFailed = true
		r.log.Warn("oneshot device read failed", "error", err)
	}
	return wgdev.Peer{}, false
}

// syncPort rebuilds the rules for a new listen port (device recreated):
// every rule matches the device's port, so until the rebuild commits
// nothing is denied on the new one. It reports whether the rules are in
// force on port for the whole read: false while the rebuild fails (retried
// on every read) and right after it commits, so that no write precedes the
// new rules (block, then set) and only a read taken under them is judged.
func (r *runner) syncPort(port uint16) bool {
	if port == r.rules.ListenPort {
		return true
	}
	rs := r.desired(port)
	if _, err := r.fw.Apply(rs); err != nil {
		if r.portErr == nil {
			r.log.Warn("oneshot nft error", "op", "apply", "reason", "listen-port", "listen_port", port, "error", err)
		}
		r.portErr = fmt.Errorf("deny-list not rebuilt for listen port %d: %w", port, err)
		return false
	}
	r.log.Info("oneshot listen port changed", "old", r.rules.ListenPort, "new", port, "denied", epsAttr(rs.Denied))
	r.rules, r.portErr = rs, nil
	return false
}

// write points the peer at the target with the kick. It always restores the
// keepalive read before the switch, never one a failed write left behind
// (the kick's temporary 0 or 1 s).
func (r *runner) write() error {
	err := r.dev.SetEndpoint(r.cfg.device, r.peer, r.target, r.keepalive, r.cfg.kick)
	r.pending = err != nil
	if err != nil {
		r.failures++
	} else {
		r.failures = 0
	}
	return err
}

// redo repeats a failed write, whole.
func (r *runner) redo() {
	attempts := r.failures + 1
	if err := r.write(); err != nil {
		level := slog.LevelDebug
		if r.failures == 2 {
			level = slog.LevelWarn
		}
		r.log.Log(context.Background(), level, "oneshot write retry failed", "target", r.target,
			"keepalive", r.keepalive, "failures", r.failures, "error", err)
		return
	}
	r.log.Info("oneshot write resumed", "target", r.target, "keepalive", r.keepalive, "attempts", attempts)
}

// reassert points the device back at the target.
func (r *runner) reassert(observed netip.AddrPort) {
	r.reasserts++
	if err := r.write(); err != nil {
		r.log.Warn("oneshot re-assert failed", "observed", epAttr(observed), "target", r.target, "error", err)
		return
	}
	r.log.Info("oneshot re-assert", "observed", epAttr(observed), "target", r.target, "kick", r.cfg.kick)
}

// succeed records the "oneshot done" keys. Drops, rx and the handshake are
// informational: drop counters count unauthenticated packets, and rx is
// the peer's, not a path's.
func (r *runner) succeed(peer wgdev.Peer, held time.Duration) {
	r.result = []any{"endpoint", peer.Endpoint, "keepalive", peer.Keepalive, "held", held.Round(time.Millisecond),
		"reasserts", r.reasserts}
	if cs, err := r.fw.Counters(); err != nil {
		r.result = append(r.result, "drops_error", err)
	} else {
		r.result = append(r.result, "drops", countersAttr(cs))
	}
	r.result = append(r.result, "rx_bytes", peer.RxBytes-r.before.RxBytes,
		"handshake_unchanged", peer.LastHandshake.Equal(r.before.LastHandshake))
}

// fail builds a failure with the latest device state.
func (r *runner) fail(step string, err error) *failure {
	var attrs []any
	if r.last != nil {
		attrs = append(attrs, "observed", epAttr(r.last.Endpoint), "observed_keepalive", r.last.Keepalive)
	}
	return &failure{step: step, err: err, attrs: append(attrs, "write_pending", r.pending, "reasserts", r.reasserts)}
}

// Value formats follow docs/observability.md (Logging basics).

func epAttr(ap netip.AddrPort) string {
	if !ap.IsValid() {
		return "none"
	}
	return ap.String()
}

func epsAttr(l []netip.AddrPort) string {
	if len(l) == 0 {
		return "none"
	}
	parts := make([]string, len(l))
	for i, ap := range l {
		parts[i] = ap.String()
	}
	return strings.Join(parts, ",")
}

func countersAttr(cs []nftable.Counter) string {
	if len(cs) == 0 {
		return "none"
	}
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = c.Addr.String() + "=" + strconv.FormatUint(c.Packets, 10) + "/" + strconv.FormatUint(c.Bytes, 10)
	}
	return strings.Join(parts, ",")
}

func timeAttr(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Format(time.RFC3339Nano)
}

func msAttr(d time.Duration) float64 {
	return math.Round(float64(d)/1e3) / 1e3
}
