// Package oneshot implements switch mode (--switch): point a WireGuard
// device's peer at one endpoint once, behind a temporary nft deny-list
// against roaming back, then exit. It shares the daemon's command line and
// switching primitives (internal/nftable, internal/wgdev) but none of the
// daemon's state; removing this package and its hook in cmd/wgsteer
// removes the mode.
package oneshot

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bjin/wgsteer/internal/daemon"
	"github.com/bjin/wgsteer/internal/endpoints"
)

// defaultHold is the --switch-hold default, about the daemon's switch
// verification window (three 1 s reconcile ticks).
const defaultHold = 3 * time.Second

// Flags are the switch-mode flags, registered on the daemon's flag set.
type Flags struct {
	fs     *flag.FlagSet
	target string
	peer   string
	hold   time.Duration
}

// AddFlags registers --switch, --peer and --switch-hold on fs, the daemon's
// flag set (daemon.NewFlags).
func AddFlags(fs *flag.FlagSet) *Flags {
	f := &Flags{fs: fs}
	fs.StringVar(&f.target, "switch", "", "switch mode: point --device's peer at this endpoint (ip:port, [ipv6]:port, or from --endpoints: name, #name, or 0-based index N, #N) once and exit; "+
		"needs only --device, also reads --peer, --switch-hold, --endpoints, --nft-table, --kick and --log-level, ignores the other flags; "+
		"refuses while a wgsteer instance owns --nft-table")
	fs.StringVar(&f.peer, "peer", "", "switch mode: public key (base64) of the peer to switch; required when the device has more than one peer")
	fs.DurationVar(&f.hold, "switch-hold", defaultHold, "switch mode: how long the original endpoint stays denied after the switch")
	return f
}

// used are the flags switch mode reads; every other flag given with
// --switch is ignored and logged.
var used = map[string]bool{
	"switch": true, "peer": true, "switch-hold": true,
	"device": true, "endpoints": true, "nft-table": true, "kick": true, "log-level": true,
}

// Requested reports whether --switch was given, after the flag set was
// parsed. --peer or --switch-hold without it is an error.
func (f *Flags) Requested() (bool, error) {
	set := map[string]bool{}
	f.fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	if set["switch"] {
		return true, nil
	}
	var stray []string
	for _, n := range []string{"peer", "switch-hold"} {
		if set[n] {
			stray = append(stray, "--"+n)
		}
	}
	if len(stray) > 0 {
		return false, fmt.Errorf("%s needs --switch", strings.Join(stray, ", "))
	}
	return false, nil
}

// config is the validated switch-mode configuration.
type config struct {
	device    string
	targetArg string         // --switch as given
	target    netip.AddrPort // a literal --switch
	targetRef string         // a name or 0-based index, resolved through --endpoints
	peer      wgtypes.Key
	hasPeer   bool
	hold      time.Duration
	endpoints string // optional --endpoints file: resolves a --switch name or index and labels endpoints; never denied
	table     string
	kick      bool
	level     slog.Level
	ignored   []string // other flags given, as --name
}

// targetRef reports whether a --switch value that is not an endpoint refers
// to an --endpoints entry, and returns the reference without its '#': "#x"
// always, a bare word only without ':' and when it is no IP address (an
// address without a port stays an endpoint error). Names and indexes never
// contain ':', so they cannot be taken for endpoints.
func targetRef(s string) (string, bool) {
	if ref, ok := strings.CutPrefix(s, "#"); ok {
		return ref, true
	}
	if s == "" || strings.Contains(s, ":") {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	return s, true
}

// isIndex reports whether ref is all digits: a 0-based list index (the
// `index` of the daemon's endpoint records, also the label of an unnamed
// endpoint). Configured names are never all digits.
func isIndex(ref string) bool {
	return ref != "" && strings.Trim(ref, "0123456789") == ""
}

// value reads a daemon flag by name.
func (f *Flags) value(name string) any {
	return f.fs.Lookup(name).Value.(flag.Getter).Get()
}

func (f *Flags) config() (config, error) {
	if f.fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(f.fs.Args(), " "))
	}
	c := config{
		device:    f.value("device").(string),
		hold:      f.hold,
		endpoints: f.value("endpoints").(string),
		table:     f.value("nft-table").(string),
		kick:      f.value("kick").(bool),
	}
	if c.device == "" {
		return config{}, errors.New("missing required flag: --device")
	}
	if len(c.device) > 15 {
		return config{}, fmt.Errorf("--device %q: interface names are at most 15 bytes", c.device)
	}
	c.targetArg = f.target
	var err error
	if c.target, err = endpoints.ParseOne(f.target); err != nil {
		ref, ok := targetRef(f.target)
		if !ok {
			return config{}, fmt.Errorf("--switch: %w", err)
		}
		if isIndex(ref) {
			if _, err := strconv.Atoi(ref); err != nil {
				return config{}, fmt.Errorf("--switch: endpoint index %s out of range", ref)
			}
		} else if err := endpoints.CheckName(ref); err != nil {
			return config{}, fmt.Errorf("--switch: %w", err)
		}
		if c.endpoints == "" {
			return config{}, fmt.Errorf("--switch %q: endpoint names and indexes need --endpoints", f.target)
		}
		c.targetRef = ref
	}
	if f.peer != "" {
		if c.peer, err = wgtypes.ParseKey(f.peer); err != nil {
			return config{}, fmt.Errorf("--peer: %w", err)
		}
		c.hasPeer = true
	}
	if c.hold <= 0 {
		return config{}, errors.New("--switch-hold must be positive")
	}
	if f.value("dry-run").(bool) {
		return config{}, errors.New("--dry-run cannot be combined with --switch")
	}
	if c.table == "" {
		c.table = daemon.DefaultNftTable(c.device)
	}
	if len(c.table) > 255 {
		return config{}, errors.New("--nft-table must be 1-255 bytes")
	}
	if err := c.level.UnmarshalText([]byte(f.value("log-level").(string))); err != nil {
		return config{}, fmt.Errorf("--log-level: %w", err)
	}
	f.fs.Visit(func(fl *flag.Flag) {
		if !used[fl.Name] {
			c.ignored = append(c.ignored, "--"+fl.Name)
		}
	})
	return c, nil
}
