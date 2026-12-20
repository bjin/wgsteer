"""Scenarios: switch mode (`wgsteer --device wg0 --switch ENDPOINT`) in the namespace topology.

Run after `make build` (part of `make integration`):

    python3 tests/integration/test_switch.py -v

Host requirements are those of test_topology.py. Every test builds a fresh
topology (wg0 on relay1, 25 s persistent keepalive, BASE_DELAY_MS per
direction on every path) and runs the one-shot like the daemon, with exactly
CAP_NET_ADMIN (DAEMON_PRIVILEGES). The default --switch-hold is HOLD; a run
gives up at twice the hold. A failed test prints the tail of every process
log (see test_daemon.py).
"""

import ipaddress
import os
import signal
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framework import setup_userns  # noqa: E402
from test_daemon import (  # noqa: E402
    SLACK,
    Daemon,
    DaemonTestBase,
    Timing,
)
from topology import (  # noqa: E402
    DAEMON_BIN,
    DAEMON_PRIVILEGES,
    DEVICE,
    NFT_TABLE,
    PATH_NAMES,
    PATHS,
    SCALED_FLAGS,
    wait_until,
)

R1, R2, R3, DIRECT = (PATHS[n].endpoint for n in PATH_NAMES)
HOLD = 3.0  # --switch-hold default
RUN_LIMIT = 2 * HOLD + 5  # the one-shot gives up at twice the hold
ROAM_BACK_S = 0.3  # late old-path packets may roam wg0 back only right after the switch
POLL = 0.1  # the one-shot reads wg0 every 100 ms during the hold


def denied(rec):
    return set(rec["denied"].split(",")) - {"none"}


def drops(rec):
    """`drops` of an "oneshot done" record -> {endpoint: packets}."""
    out = {}
    for part in rec["drops"].split(","):
        if part != "none":
            ep, counts = part.rsplit("=", 1)
            out[ep] = int(counts.split("/")[0])
    return out


class SwitchTestBase(DaemonTestBase):
    def oneshot(self, target, *args):
        """Starts `wgsteer --device=wg0 --switch=target args...` in the client namespace."""
        if not os.path.exists(DAEMON_BIN):
            raise FileNotFoundError(f"{DAEMON_BIN} not found; run `make build` (or set WGSTEER_BIN)")
        cmd = [*DAEMON_PRIVILEGES, str(DAEMON_BIN), f"--device={DEVICE}", f"--switch={target}", *args]
        d = Daemon(self.topo.spawn("client", cmd, name=f"oneshot{len(self.daemons)}"), Timing({}))
        self.daemons.append(d)
        return d

    def switch(self, target, *args, rc=0):
        """Runs the one-shot to completion and checks its exit code."""
        d = self.oneshot(target, *args)
        self.assertEqual(d.proc.wait(RUN_LIMIT), rc, d.proc.output())
        return d

    def assert_released(self, d):
        """The table was deleted before the outcome was logged, and is gone."""
        gone = d.record("oneshot nft table deleted")
        outcome = d.records("oneshot done") + d.records("oneshot failed") + d.records("oneshot already on target")
        self.assertEqual(len(outcome), 1, d.proc.output())
        self.assertIsNone(self.topo.nft_table())
        return gone, outcome[0]


class Scenarios:
    """Scenario table; mixed into the kernel and userspace test classes."""

    def test_switch_ipv6_and_back(self):
        """relay1 -> relay3 (IPv6, spelled expanded and upper case) -> relay1: an ip rule, then an ip6 rule
        while each hold runs; wg0 on the target with its keepalive and the server following each time."""
        t = self.topo
        port = t.wg0().listen_port
        p3 = PATHS["relay3"]
        spelled = f"[{ipaddress.IPv6Address(p3.addr).exploded.upper()}]:{p3.port}"
        for target, left, family, sees in ((spelled, R1, "ip", f"[{p3.server_sees}]"), (R1, R3, "ip6", PATHS["relay1"].server_sees)):
            d = self.oneshot(target)
            sw = d.wait("oneshot switch", 5)
            tab = t.nft_table()  # still within the hold
            self.assertEqual(d.proc.wait(RUN_LIMIT), 0, d.proc.output())
            want = R3 if target == spelled else target
            self.assertEqual((sw["from"], sw["to"], denied(sw), sw["listen_port"]), (left, want, {left}, str(port)), sw)
            self.assertTrue(tab.owned, tab.flags)
            self.assertEqual(tab.progname, "wgsteer")
            self.assertEqual([(r.family, r.endpoint, r.dport) for r in tab.drop_rules()], [(family, left, port)])
            _, done = self.assert_released(d)
            self.assertEqual((done["msg"], done["endpoint"], done["keepalive"]), ("oneshot done", want, "25s"), done)
            self.assertEqual(t.wg0_peer().keepalive, 25)
            self.assert_traffic(settle=10)
            self.assertEqual(t.wg0_endpoint(), want)
            self.assertEqual(t.server_peer_endpoint().rsplit(":", 1)[0], sees)

    def test_roam_back_reasserted(self):
        """wg0 put back on relay1 (denied; emulates late old-path packets) right after the switch: re-asserted
        at the next read, exit 0 on relay2."""
        t = self.topo
        d = self.oneshot(R2)
        sw = d.wait("oneshot switch", 5)
        t.wg_set_endpoint(PATHS["relay1"])
        t_set = time.time()
        ra = d.wait("oneshot re-assert", 2, sw["_i"])
        self.assertEqual((ra["observed"], ra["target"]), (R1, R2), ra)
        self.assertLessEqual(ra["t"] - t_set, POLL + SLACK / 4)
        self.assertEqual(d.proc.wait(RUN_LIMIT), 0, d.proc.output())
        _, done = self.assert_released(d)
        self.assertEqual((done["endpoint"], done["keepalive"]), (R2, "25s"), done)
        self.assertGreaterEqual(int(done["reasserts"]), 1)
        self.assertEqual(t.wg0_endpoint(), R2)
        self.assert_traffic()


class KernelSwitchTest(Scenarios, SwitchTestBase):
    """Every scenario with wg0 as kernel WireGuard."""

    def test_switch_under_load(self):
        """
        iperf3 (TCP, both directions) via wg0 while the one-shot moves wg0 from relay1 to relay2, run
        with the daemon's whole command line plus --switch. While it holds: an owned table denies only
        relay1 at wg0's port (--endpoints is a reference only), and wg0 stays on relay2 (late old-path packets may
        roam it back only right after the switch, and are then re-asserted). Afterwards: exit 0, the
        table is gone, the handshake never changed, late packets hit relay1's rule, the server follows,
        wg0 stays on relay2, and no 1 s iperf3 interval stalls.
        """
        t = self.topo
        port = t.wg0().listen_port
        hs = t.wg0_handshake()
        run = t.iperf3(duration=10, interval=1, bidir=True)
        rx0 = t.wg0_transfer()[0]
        wait_until(lambda: t.wg0_transfer()[0] > rx0 + 4_000_000, timeout=5, desc="iperf3 load")
        daemon_flags = t.daemon_args()[len(DAEMON_PRIVILEGES) + 2 :]  # without the binary and --device
        d = self.oneshot(R2, *daemon_flags)
        samples = []
        while d.proc.running():
            t_a = time.time()
            ep, tab = t.wg0_endpoint(), t.nft_table()
            samples.append((t_a, time.time(), ep, tab))
            time.sleep(max(0.0, t_a + 0.05 - time.time()))
        self.assertEqual(d.proc.wait(5), 0, d.proc.output())

        ignored = sorted({"probe-config", "probe-addr", "target", *SCALED_FLAGS})
        self.assertEqual(d.record("oneshot ignored flags")["flags"], ",".join(f"--{f}" for f in ignored))
        self.assertEqual(d.record("privileges")["capabilities"], "cap_net_admin")
        sw = d.record("oneshot switch")
        self.assertEqual((sw["from"], sw["to"], sw["listen_port"]), (R1, R2, str(port)), sw)
        self.assertEqual(denied(sw), {R1})
        gone, done = self.assert_released(d)
        held = [s for s in samples if sw["t"] < s[0] and s[1] < gone["t"]]
        self.assertGreater(len(held), 10, "too few samples during the hold")
        for t_a, _, ep, tab in held:
            self.assertIsNotNone(tab, f"no table at {t_a:.3f}")
            self.assertTrue(tab.owned)
            self.assertEqual((tab.denied_endpoints(), tab.dports()), ({R1}, {port}))
            if ep != R2:
                self.assertLessEqual(t_a - sw["t"], ROAM_BACK_S, f"wg0 on {ep} at {t_a:.3f}")
                self.assertTrue(d.records("oneshot re-assert", where=lambda r, ep=ep: r["observed"] == ep), ep)
        self.assertEqual((done["msg"], done["endpoint"], done["keepalive"]), ("oneshot done", R2, "25s"), done)
        self.assertEqual(done["handshake_unchanged"], "true")
        self.assertGreater(drops(done).get(R1, 0), 0, "no late packet hit the deny-list under load")
        self.assertEqual(t.server_peer_endpoint().rsplit(":", 1)[0], PATHS["relay2"].server_sees)
        self.assert_wg0_stays(R2, 2)
        report = run.wait(timeout=15)
        self.assertEqual(t.wg0_handshake(), hs)
        ivs = [iv for iv in report["intervals"] if iv["sum"]["seconds"] >= 0.5]
        fwd = [iv["sum"]["bits_per_second"] for iv in ivs]
        rev = [iv["sum_bidir_reverse"]["bits_per_second"] for iv in ivs]
        self.assertGreater(min(fwd), 0, fwd)
        self.assertGreater(min(rev), 0, rev)
        self.metric("drops_relay1", drops(done)[R1])
        self.metric("block_set_gap_ms", float(sw["block_set_gap_ms"]))
        self.metric("iperf_min_mbps", min(min(fwd), min(rev)) / 1e6)

    def test_switch_by_name_or_index(self):
        """--switch resolved through --endpoints (relay1..relay3 named, direct unnamed): `#relay2` by name,
        `2` by 0-based index (relay3, IPv6), `#3` (direct's label); the switch record labels both ends and
        only the endpoint left is denied. An unknown name fails at step endpoints before the lock; a name
        without --endpoints is a flag error."""
        t = self.topo
        self.write_endpoints([f"{PATHS[n].endpoint} # {n}" for n in ("relay1", "relay2", "relay3")] + [DIRECT])
        eps = f"--endpoints={t.endpoints_file}"
        for arg, target, label, left, left_label in (
            ("#relay2", R2, "#relay2", R1, "#relay1"),
            ("2", R3, "#relay3", R2, "#relay2"),
            ("#3", DIRECT, "#3", R3, "#relay3"),
        ):
            d = self.switch(arg, eps)
            sw = d.record("oneshot switch")
            self.assertEqual(
                (sw["to"], sw["to_label"], sw["from"], sw["from_label"]), (target, label, left, left_label), sw
            )
            self.assertEqual(denied(sw), {left})
            self.assertEqual(self.assert_released(d)[1]["endpoint"], target)
            self.assertEqual(t.wg0_endpoint(), target)
        self.assert_traffic(settle=10)

        d = self.switch("nope", eps, rc=1)
        fail = d.record("oneshot failed")
        self.assertEqual(fail["step"], "endpoints", fail)
        self.assertIn('no endpoint named "nope"', fail["error"])
        self.assertEqual(d.records("oneshot nft table deleted"), [], "the lock must not be taken")
        d = self.switch("relay1", rc=1)
        self.assertIn('--switch "relay1": endpoint names and indexes need --endpoints', d.proc.output())
        self.assertEqual(t.wg0_endpoint(), DIRECT)

    def test_already_on_target(self):
        """--switch to wg0's current endpoint: exit 0, nothing written, no table left."""
        t = self.topo
        before = t.wg0_peer()
        d = self.switch(R1)
        _, rec = self.assert_released(d)
        self.assertEqual((rec["msg"], rec["endpoint"]), ("oneshot already on target", R1))
        self.assertEqual(d.records("oneshot switch"), [])
        after = t.wg0_peer()
        self.assertEqual((after.endpoint, after.keepalive), (before.endpoint, before.keepalive))

    def test_other_endpoint_not_fought(self):
        """wg0 moved to direct during the hold: neither the target nor the endpoint left, so left alone even
        though --endpoints lists it (it may be an alias); the run fails at the end of the hold (exit 1) and
        wg0 stays there."""
        t = self.topo
        d = self.oneshot(R2, f"--endpoints={t.endpoints_file}")
        d.wait("oneshot switch", 5)
        t.wg_set_endpoint(PATHS["direct"])
        self.assertEqual(d.proc.wait(RUN_LIMIT), 1, d.proc.output())
        self.assertEqual(d.record("oneshot other endpoint")["observed"], DIRECT)
        _, fail = self.assert_released(d)
        self.assertEqual((fail["msg"], fail["step"], fail["observed"]), ("oneshot failed", "verify", DIRECT), fail)
        self.assertIn("neither the target nor the endpoint left", fail["error"])
        self.assertEqual(d.records("oneshot re-assert"), [])
        self.assertEqual(t.wg0_endpoint(), DIRECT)

    def test_refused_while_daemon_runs(self):
        """A running daemon owns the table: the one-shot exits 1 at step nft; the daemon, its table and wg0
        are untouched."""
        t = self.topo
        daemon = self.start()
        handle = [x for x in t.nft_tables() if x["name"] == NFT_TABLE][0]["handle"]
        before = t.nft_table().denied_endpoints()
        d = self.switch(R2, rc=1)
        fail = d.record("oneshot failed")
        self.assertEqual(fail["step"], "nft", fail)
        self.assertIn("owned by another process", fail["error"])
        self.assertIn(f"manages {DEVICE}", fail["error"])
        self.assertEqual(d.records("oneshot device"), [], "the device must not be read without the lock")
        self.assertTrue(daemon.proc.running())
        self.assertEqual([x for x in t.nft_tables() if x["name"] == NFT_TABLE][0]["handle"], handle)
        self.assertEqual(t.nft_table().denied_endpoints(), before)
        self.assertEqual(t.wg0_endpoint(), R1)

    def test_daemon_refused_during_switch(self):
        """The one-shot's table is the lock: a daemon started during the hold exits 1 at step nft; the
        one-shot completes."""
        t = self.topo
        d = self.oneshot(R2, "--switch-hold=8s")
        d.wait("oneshot switch", 5)
        daemon = self.start(name="daemon", ready=False)
        self.assertEqual(daemon.proc.wait(15), 1)
        fail = daemon.record("startup failed")
        self.assertEqual(fail["step"], "nft")
        self.assertIn("owned by another process", fail["error"])
        self.assertTrue(d.proc.running(), "the daemon's failed start must not end the hold")
        self.assertEqual(d.proc.wait(RUN_LIMIT + 5), 0, d.proc.output())
        self.assertEqual(self.assert_released(d)[1]["endpoint"], R2)
        self.assertEqual(t.wg0_endpoint(), R2)

    def test_peer_selection(self):
        """wg0 with a second peer: without --peer the one-shot refuses (exit 1, nothing touched); with
        --peer it switches only that peer."""
        t = self.topo
        c = t.client
        pub = c.check(["wg", "pubkey"], input=c.check(["wg", "genkey"])).strip()
        c.check(["wg", "set", DEVICE, "peer", pub, "allowed-ips", "10.99.0.0/24"])
        d = self.switch(R2, rc=1)
        fail = d.record("oneshot failed")
        self.assertEqual(fail["step"], "peer", fail)
        self.assertIn("has 2 peers; choose one with --peer", fail["error"])
        self.assertEqual(d.records("oneshot switch"), [])
        self.assertEqual(t.wg0_endpoint(), R1)

        d = self.switch(R2, f"--peer={t.keys.server_pub}")
        self.assertEqual(self.assert_released(d)[1]["endpoint"], R2)
        self.assertEqual(t.wg0_endpoint(), R2)
        self.assertIsNone(t.wg0().peers[pub].endpoint)
        self.assert_traffic()

    def test_interrupt_during_hold(self):
        """SIGINT during the hold: the deny-list is removed early, exit 1 (step interrupted); wg0 stays on
        the target with its keepalive."""
        t = self.topo
        d = self.oneshot(R2, "--switch-hold=20s")
        d.wait("oneshot switch", 5)
        time.sleep(0.5)
        self.assertIsNotNone(t.nft_table())
        d.signal(signal.SIGINT)
        self.assertEqual(d.proc.wait(5), 1, d.proc.output())
        _, fail = self.assert_released(d)
        self.assertEqual((fail["msg"], fail["step"]), ("oneshot failed", "interrupted"), fail)
        peer = t.wg0_peer()
        self.assertEqual((peer.endpoint, peer.keepalive), (R2, 25))


class UserspaceSwitchTest(Scenarios, SwitchTestBase):
    """The scenario table with wg0 as wireguard-go (wgctrl's UAPI socket path)."""

    topo_kwargs = {"userspace": True}


if __name__ == "__main__":
    setup_userns()
    unittest.main()
