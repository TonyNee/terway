package netkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/AliyunContainerService/terway/plugin/driver/utils"
)

// Margins are resolved by cilium-agent, including any encryption overhead.
type Margins struct{ Headroom, Tailroom uint16 }

// AgentMargins verifies the running agent's mode before creating a fail-closed
// peer. The chainer performs the same validation before attaching its programs.
func AgentMargins(ctx context.Context) (Margins, error) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/cilium/cilium.sock")
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/v1/config", nil)
	if err != nil {
		return Margins{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Margins{}, fmt.Errorf("query Cilium netkit configuration: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Margins{}, fmt.Errorf("query Cilium configuration: HTTP %d", resp.StatusCode)
	}
	return decodeMargins(resp.Body)
}

func decodeMargins(r io.Reader) (Margins, error) {
	var conf struct {
		Status *struct {
			DatapathMode string `json:"datapathMode"`
			Headroom     int64  `json:"deviceHeadroom"`
			Tailroom     int64  `json:"deviceTailroom"`
		} `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&conf); err != nil {
		return Margins{}, err
	}
	if conf.Status == nil || conf.Status.DatapathMode != "netkit" {
		return Margins{}, fmt.Errorf("cilium must be running with datapath-mode=netkit")
	}
	if conf.Status.Headroom < 0 || conf.Status.Headroom > 65535 || conf.Status.Tailroom < 0 || conf.Status.Tailroom > 65535 {
		return Margins{}, fmt.Errorf("invalid Cilium netkit buffer margins")
	}
	return Margins{uint16(conf.Status.Headroom), uint16(conf.Status.Tailroom)}, nil
}

// Setup creates a primary on the host and a blackhole peer in the pod namespace.
// No packets can leave the pod before the Cilium chainer attaches its program.
func Setup(ctx context.Context, hostName, peerName string, mtu int, margins Margins, netNS ns.NetNS) (err error) {
	if old, e := netlink.LinkByName(hostName); e == nil {
		if e = utils.LinkDel(ctx, old); e != nil {
			return e
		}
	} else if _, missing := e.(netlink.LinkNotFoundError); !missing {
		return e
	}
	temp, err := ip.RandomVethName()
	if err != nil {
		return err
	}
	primary := newPair(hostName, temp, mtu, margins)
	primary.SetPeerAttrs(&netlink.LinkAttrs{Name: temp, MTU: mtu, Namespace: netlink.NsFd(netNS.Fd())})
	if err = netlink.LinkAdd(primary); err != nil {
		return fmt.Errorf("create netkit pair: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, netlink.LinkDel(primary))
		}
	}()
	host, err := netlink.LinkByName(hostName)
	if err != nil {
		return err
	}
	if err = Validate(host, true, margins); err != nil {
		return err
	}
	return netNS.Do(func(_ ns.NetNS) error {
		peer, e := netlink.LinkByName(temp)
		if e != nil {
			return e
		}
		if e = Validate(peer, false, margins); e != nil {
			return e
		}
		if peer.Attrs().ParentIndex != host.Attrs().Index || host.Attrs().ParentIndex != peer.Attrs().Index {
			return fmt.Errorf("netkit pair indices do not match")
		}
		_, e = utils.EnsureLinkName(ctx, peer, peerName)
		return e
	})
}

func newPair(host, peer string, mtu int, margins Margins) *netlink.Netkit {
	link := &netlink.Netkit{
		LinkAttrs: netlink.LinkAttrs{Name: host, MTU: mtu, TxQLen: 1000},
		Mode:      netlink.NETKIT_MODE_L3,
		Policy:    netlink.NETKIT_POLICY_FORWARD, PeerPolicy: netlink.NETKIT_POLICY_BLACKHOLE,
		Scrub: netlink.NETKIT_SCRUB_NONE, PeerScrub: netlink.NETKIT_SCRUB_DEFAULT,
		DesiredHeadroom: margins.Headroom, DesiredTailroom: margins.Tailroom,
	}
	link.SetPeerAttrs(&netlink.LinkAttrs{Name: peer, MTU: mtu})
	return link
}

// Validate checks attributes read back from the kernel, rather than accepting
// kernels that silently ignore unsupported netkit attributes.
func Validate(link netlink.Link, primary bool, margins Margins) error {
	n, ok := link.(*netlink.Netkit)
	if !ok || n.Mode != netlink.NETKIT_MODE_L3 || n.IsPrimary() != primary {
		return fmt.Errorf("%s is not the expected L3 netkit device", link.Attrs().Name)
	}
	if !n.SupportsScrub() {
		return fmt.Errorf("netkit scrub support is required with endpoint routes")
	}
	policy, scrub := netlink.NETKIT_POLICY_BLACKHOLE, netlink.NETKIT_SCRUB_DEFAULT
	if primary {
		policy, scrub = netlink.NETKIT_POLICY_FORWARD, netlink.NETKIT_SCRUB_NONE
	}
	if n.Policy != policy || n.Scrub != scrub {
		return fmt.Errorf("unexpected netkit policy or scrub on %s", n.Name)
	}
	if n.Headroom < margins.Headroom || n.Tailroom < margins.Tailroom {
		return fmt.Errorf("insufficient netkit buffer margins on %s", n.Name)
	}
	return nil
}

// Probe checks link creation and scrub support in an isolated network namespace.
// Cilium additionally checks BPF netkit/TCX attachment and host routing at startup.
func Probe() error {
	netNS, err := ns.GetCurrentNS()
	if err != nil {
		return err
	}
	defer netNS.Close()
	return netNS.Do(func(_ ns.NetNS) error {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			return err
		}
		pair := newPair("twprobe0", "twprobe1", 1500, Margins{})
		if err := netlink.LinkAdd(pair); err != nil {
			return err
		}
		defer func() { _ = netlink.LinkDel(pair) }()
		link, err := netlink.LinkByName("twprobe0")
		if err != nil {
			return err
		}
		return Validate(link, true, Margins{})
	})
}
