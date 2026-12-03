//go:build privileged

package netkit

import (
	"context"
	"errors"
	"testing"

	"github.com/agiledragon/gomonkey/v2"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

func TestNetkitPairLifecycle(t *testing.T) {
	host, err := testutils.NewNS()
	require.NoError(t, err)
	defer host.Close()
	defer testutils.UnmountNS(host)
	pod, err := testutils.NewNS()
	require.NoError(t, err)
	defer pod.Close()
	defer testutils.UnmountNS(pod)
	require.NoError(t, host.Do(func(ns.NetNS) error {
		// Probe is isolated: it must leave the caller's network namespace unchanged.
		probeErr := Probe()
		links, err := netlink.LinkList()
		require.NoError(t, err)
		require.Len(t, links, 1)
		err = Setup(context.Background(), "cali01234567890", "eth0", 1400, Margins{}, pod)
		if probeErr != nil {
			require.Error(t, err)
			_, err = netlink.LinkByName("cali01234567890")
			require.Error(t, err)
			t.Logf("kernel lacks required netkit capabilities; verified fail-closed cleanup: %v", probeErr)
			return nil
		}
		require.NoError(t, err)
		primary, err := netlink.LinkByName("cali01234567890")
		require.NoError(t, err)
		require.NoError(t, Validate(primary, true, Margins{}))
		require.Empty(t, primary.Attrs().HardwareAddr)
		require.NoError(t, pod.Do(func(ns.NetNS) error {
			peer, err := netlink.LinkByName("eth0")
			require.NoError(t, err)
			require.NoError(t, Validate(peer, false, Margins{}))
			require.Equal(t, 1400, peer.Attrs().MTU)
			require.Equal(t, primary.Attrs().Index, peer.Attrs().ParentIndex)
			return netlink.LinkDel(peer)
		}))
		_, err = netlink.LinkByName("cali01234567890")
		require.Error(t, err)
		return nil
	}))
}

func TestNetkitSetupRollback(t *testing.T) {
	host, err := testutils.NewNS()
	require.NoError(t, err)
	defer host.Close()
	defer testutils.UnmountNS(host)
	pod, err := testutils.NewNS()
	require.NoError(t, err)
	defer pod.Close()
	defer testutils.UnmountNS(pod)
	require.NoError(t, host.Do(func(ns.NetNS) error {
		// Fail after kernel pair creation; both ends must be deleted.
		injected := errors.New("validation failed")
		patches := gomonkey.ApplyFunc(Validate, func(netlink.Link, bool, Margins) error { return injected })
		defer patches.Reset()
		err := Setup(context.Background(), "cali01234567890", "eth0", 1400, Margins{}, pod)
		require.ErrorIs(t, err, injected)
		_, err = netlink.LinkByName("cali01234567890")
		require.Error(t, err)
		require.NoError(t, pod.Do(func(ns.NetNS) error {
			links, err := netlink.LinkList()
			require.NoError(t, err)
			require.Len(t, links, 1)
			return nil
		}))
		return nil
	}))
}
