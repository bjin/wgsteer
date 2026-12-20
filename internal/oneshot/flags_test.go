package oneshot

import (
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bjin/wgsteer/internal/daemon"
)

// parse parses args on the daemon's flag set plus the switch-mode flags,
// as cmd/wgsteer does.
func parse(t *testing.T, args ...string) *Flags {
	t.Helper()
	f := daemon.NewFlags(daemon.DefaultConfig(), io.Discard)
	sw := AddFlags(f.Set)
	if err := f.Set.Parse(args); err != nil {
		t.Fatalf("parse %q: %v", args, err)
	}
	return sw
}

const zeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestRequested(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
		err  string
	}{
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:51820"}, true, ""},
		{[]string{"--device", "wg0", "--endpoints", "e"}, false, ""},
		{[]string{"--device", "wg0", "--peer", zeroKey}, false, "--peer needs --switch"},
		{[]string{"--device", "wg0", "--peer", zeroKey, "--switch-hold", "1s"}, false, "--peer, --switch-hold needs --switch"},
	} {
		got, err := parse(t, c.args...).Requested()
		if got != c.want || (err == nil) != (c.err == "") || (err != nil && err.Error() != c.err) {
			t.Errorf("%q: Requested = %v, %v; want %v, %q", c.args, got, err, c.want, c.err)
		}
	}
}

func TestConfigOnlyDeviceRequired(t *testing.T) {
	c, err := parse(t, "--device", "wg0", "--switch", "198.51.100.1:51820").config()
	if err != nil {
		t.Fatal(err)
	}
	want := config{
		device: "wg0", target: netip.MustParseAddrPort("198.51.100.1:51820"), hold: 3 * time.Second,
		table: "wgsteer_wg0", kick: true, level: slog.LevelInfo,
	}
	if c.device != want.device || c.target != want.target || c.hold != want.hold || c.table != want.table ||
		c.kick != want.kick || c.level != want.level || c.hasPeer || c.endpoints != "" || len(c.ignored) > 0 {
		t.Fatalf("config = %+v, want %+v", c, want)
	}
}

func TestConfigIPv6TargetNormalized(t *testing.T) {
	c, err := parse(t, "--device=wg0", "--switch=[2001:DB8::1]:443").config()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.target.String(); got != "[2001:db8::1]:443" {
		t.Fatalf("target = %s", got)
	}
}

func TestConfigReadsSharedFlagsAndListsIgnored(t *testing.T) {
	c, err := parse(t, "--device", "wg0", "--switch", "198.51.100.1:51820",
		"--probe-config", "p.conf", "--endpoints", "eps", "--probe-addr", "192.0.2.3", "--target", "192.0.2.1",
		"--probe-interval", "100ms", "--log-dir", "/var/log/wgsteer",
		"--nft-table", "custom", "--kick=false", "--log-level", "debug",
		"--peer", zeroKey, "--switch-hold", "5s").config()
	if err != nil {
		t.Fatal(err)
	}
	if c.endpoints != "eps" || c.table != "custom" || c.kick || c.level != slog.LevelDebug || !c.hasPeer || c.hold != 5*time.Second {
		t.Fatalf("config = %+v", c)
	}
	want := []string{"--log-dir", "--probe-addr", "--probe-config", "--probe-interval", "--target"}
	if !slices.Equal(c.ignored, want) {
		t.Fatalf("ignored = %v, want %v", c.ignored, want)
	}
}

func TestConfigEndpointReferences(t *testing.T) {
	for _, c := range []struct{ arg, ref string }{
		{"us", "us"}, {"#us", "us"}, {"Fra_1.b", "Fra_1.b"}, {"1", "1"}, {"#1", "1"}, {"#0", "0"},
	} {
		got, err := parse(t, "--device", "wg0", "--endpoints", "eps", "--switch", c.arg).config()
		if err != nil || got.targetRef != c.ref || got.target.IsValid() || got.targetArg != c.arg {
			t.Errorf("--switch %q: config = %+v, %v; want reference %q", c.arg, got, err, c.ref)
		}
	}
	for _, c := range []struct{ arg, err string }{
		{"us", `--switch "us": endpoint names and indexes need --endpoints`},
		{"#1", `--switch "#1": endpoint names and indexes need --endpoints`},
	} {
		if _, err := parse(t, "--device", "wg0", "--switch", c.arg).config(); err == nil || err.Error() != c.err {
			t.Errorf("--switch %q without --endpoints: err = %v, want %q", c.arg, err, c.err)
		}
	}
	for _, c := range []struct{ arg, err string }{
		{"#", "--switch: empty endpoint name"},
		{"us east", "only letters, digits"},
		{"#198.51.100.1:51820", "only letters, digits"},
		{"198.51.100.1", "--switch: invalid endpoint"}, // an address without a port is no name
		{"99999999999999999999", "--switch: endpoint index 99999999999999999999 out of range"},
	} {
		if _, err := parse(t, "--device", "wg0", "--endpoints", "eps", "--switch", c.arg).config(); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("--switch %q: err = %v, want %q", c.arg, err, c.err)
		}
	}
}

func TestConfigRejects(t *testing.T) {
	for _, c := range []struct {
		args []string
		err  string
	}{
		{[]string{"--switch", "198.51.100.1:51820"}, "missing required flag: --device"},
		{[]string{"--device", "wg0-with-a-long-name", "--switch", "198.51.100.1:51820"}, "at most 15 bytes"},
		{[]string{"--device", "wg0", "--switch", ""}, "--switch: invalid endpoint"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1"}, "--switch: invalid endpoint"},
		{[]string{"--device", "wg0", "--switch", "vpn.example.com:443"}, "hostnames are not supported"},
		{[]string{"--device", "wg0", "--switch", "2001:db8::1:443"}, "--switch: invalid endpoint"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:0"}, "port 0"},
		{[]string{"--device", "wg0", "--switch", "[::ffff:198.51.100.1]:443"}, "IPv4-mapped"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:51820", "--dry-run"}, "--dry-run cannot be combined with --switch"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:51820", "--peer", "nope"}, "--peer:"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:51820", "--switch-hold", "0s"}, "--switch-hold must be positive"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:51820", "--log-level", "loud"}, "--log-level:"},
		{[]string{"--device", "wg0", "--switch", "198.51.100.1:51820", "extra"}, "unexpected arguments: extra"},
	} {
		_, err := parse(t, c.args...).config()
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%q: err = %v, want %q", c.args, err, c.err)
		}
	}
}
