# Switch mode (`--switch`)

```sh
wgsteer --device wg0 --switch 198.51.100.20:51820
wgsteer --device wg0 --switch '[2001:db8::30]:443' --peer 'base64 public key'
wgsteer --device wg0 --endpoints /etc/wgsteer/endpoints --switch us      # or --switch '#us'
wgsteer --device wg0 --endpoints /etc/wgsteer/endpoints --switch '#1'    # or --switch 1: the second entry
```

Quote the `#` forms: as a separate unquoted word, `#1` starts a shell comment, so `--switch` gets no value (`--switch=#1` is not affected).

Points one WireGuard peer at one endpoint, once, behind a temporary nft deny-list against roaming back, then exits. It refuses while a wgsteer daemon (or another `--switch`) manages the device. It is separate from the daemon: code in `internal/oneshot`, hooked into `cmd/wgsteer`, sharing only the command line and the switching primitives (`internal/nftable`, `internal/wgdev`).

## Flags

Only `--device` is required. The daemon's flags keep their "(required)" label in `-h`; switch mode does not need them.

| Flag | In switch mode |
|---|---|
| `--switch` | Target endpoint, in the `--endpoints` line syntax: `a.b.c.d:port` or `[ipv6]:port`; no hostnames, zones, link-local, IPv4-mapped, unspecified or multicast addresses, no port 0. With `--endpoints`, also an entry of that list: its configured name (`us` or `#us`) or its 0-based index among the entries (`1` or `#1` is the second endpoint entry; blank lines and comment-only lines are not entries), the `index` of the daemon's endpoint records and the label of an unnamed endpoint (`#3`). Names are never all digits, so the two cannot collide; a bare IP address without a port is an endpoint error, not a name |
| `--device` | Required |
| `--peer` | Public key (base64) of the peer to switch; required when the device has more than one peer (one peer is chosen automatically) |
| `--switch-hold` | How long the original endpoint stays denied after the switch (default `3s`, about the daemon's switch verification window) |
| `--endpoints` | Optional, a reference only: resolves a `--switch` name or index and labels the switch's two ends in the log (`from_label`, `to_label`). Its endpoints are never denied and get no special treatment during the hold; the deny-list is only the endpoint being left. Parsed like the daemon's list: an invalid line or name fails the run at step `endpoints`, as does a name or index not in it, before the table is taken |
| `--nft-table` | The table, which is also the lock; default `wgsteer_<device>`. **Must match a running daemon's**, or the daemon is not detected |
| `--kick` | As in the daemon (default true). With `--kick=false` the server learns the new endpoint only from the device's next packet |
| `--log-level` | As in the daemon; records always go to stderr |
| `--dry-run` | Rejected |
| every other daemon flag | Accepted and ignored, listed once in `oneshot ignored flags`: the daemon's command line plus `--switch` works, which keeps `--device`, `--nft-table` and `--endpoints` consistent with the daemon |

`--peer` and `--switch-hold` without `--switch` are an error.

## Procedure

```mermaid
sequenceDiagram
  participant S as wgsteer --switch
  participant NF as nft (own lasting socket)
  participant WG as device
  S->>S: privileges (CAP_NET_ADMIN), --endpoints
  S->>NF: create the owner-flag table: the lock
  alt owned by another socket
    S->>S: exit 1 (step nft), device not even read
  end
  S->>WG: read under the lock: peer, original endpoint O, keepalive K, listen port
  alt O is the target
    S->>NF: delete the table, exit 0
  end
  S->>NF: deny O only, wait for the ACK
  alt commit failed
    S->>NF: delete the table, exit 1, device untouched
  end
  S->>S: wait 1 ms (DrainDelay)
  S->>WG: set target, kick, restore K
  loop --switch-hold, a read every 100 ms
    S->>WG: on O or none: re-assert (kick, K)
    S->>WG: failed write: redo it whole with K
  end
  S->>WG: read at the end of the hold: target with K?
  S->>NF: delete the table (lock released)
  S->>S: exit 0 if that read matched, else 1
```

- **Lock.** The table is the daemon's own table (same name, owner flag, one lasting netlink socket). While a daemon owns it, creating it fails and switch mode exits before reading the device. While switch mode owns it, a daemon starting up fails at step `nft` (the same error as a second daemon). Either way the kernel enforces it, and the table disappears when its socket closes, however the process exits. An unowned stale table of that name is replaced, as at daemon startup.
- **Block, then set**, as in a daemon switch ([switching.md](switching.md#switch-procedure)): one transaction denies the endpoint being left and nothing else (`udp dport <listen port> ip|ip6 saddr A udp sport p counter drop`), then 1 ms for packets already queued in kernel WireGuard's receive path, then the endpoint write with the kick. A failed commit aborts with the device untouched.
- **Keepalive.** Every write (the switch, re-asserts, retries) restores the keepalive read before the switch, never a temporary 0 or 1 s that a failed kick left behind.
- **Hold.** The deny-list stays for exactly `--switch-hold`, whatever the traffic does. Every 100 ms the device is read, like the daemon's reconcile: a failed write is redone and judged on a later read; a device back on the endpoint left (late packets) or on none is re-asserted; any other endpoint, listed in `--endpoints` or not, is left alone and logged (an alias of the target or of the endpoint left, or an external change, which cannot be told apart locally). A listen-port change (device recreated) rebuilds the rules for the new port; until that commit succeeds (retried on every read) and on the read that committed it, nothing is written and nothing is judged, so no write precedes the rules (block, then set) and only reads taken under them count.
- **Result.** The first read at or after the end of the hold decides, with the rules still in force: the target with the original keepalive and no pending write is success. Another endpoint or another keepalive then fails at once; while the device is being re-asserted, a write retried or the rules rebuilt for a new port, reads go on until twice the hold, then fail (step `nft` while the rebuild still fails). The table is deleted before the outcome is logged.
- **Signals.** `SIGINT`, `SIGTERM` and `SIGHUP` are handled between steps, never inside an endpoint write. Before the switch: exit 1, device untouched. During the hold: a pending write is redone once, then the table is deleted early and the run exits 1.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | A read at the end of the hold showed the target with the original keepalive, or the peer was already on the target |
| 1 | Invalid flags (`wgsteer: <error>`, including a `--switch` name or index without `--endpoints`), or `oneshot failed` with its `step`: `privileges`, `wgctrl`, `endpoints` (unreadable list, unknown name or index), `nft` (lock held, commit failed, rules never rebuilt for a new listen port), `device`, `peer`, `interrupted`, `write`, `verify` |

## What it does not tell

The result describes the device only. Drop counters count unauthenticated packets, and the peer's rx bytes are the peer's, not a path's, so neither proves that the server moved to the target; `oneshot done` logs them for information only.

- **Exit 0 says nothing about the path.** A dead target still exits 0: the device is on it with its keepalive.
- **A lost kick is not detected.** If the server never got a packet through the target and sends through the old endpoint after the table is deleted, the device roams back. No daemon re-asserts it afterwards. A hold at least as long as the peer's persistent keepalive makes the device send at least once more through the target while the old path is still denied.
- **Not sticky.** wg-quick or netifd re-applying a configuration undoes it, as does a server that never moved.
- **Any endpoint but the target at the end of the hold exits 1**, even the target's legitimate alias (a relay replying from another address).
- **Only the endpoint left is denied.** Late packets from a path used before it (an earlier switch moments ago) can still move the device during the hold; that shows as another endpoint and fails the run.
- **The lock goes by table name.** A daemon with a custom `--nft-table` is detected only with the same `--nft-table`. A daemon in `--dry-run` has no table, and one still waiting for its device has not created it yet; neither is detected (a dry-run daemon only observes; its recorded data then shows the external change).
- **A daemon starting during the hold exits 1** at step `nft`; its restart policy brings it back.
- **SIGKILL during the endpoint write** can leave the kick's temporary keepalive (0 or 1 s); nothing redoes the write afterwards.
- **Privileges** are the daemon's: `CAP_NET_ADMIN` only (WireGuard genetlink and nftables); a userspace device needs wireguard-go's uid ([design.md](design.md#privileges)).
