//go:build privileged

package datapath

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/AliyunContainerService/terway/plugin/driver/netkit"
	"github.com/AliyunContainerService/terway/plugin/driver/nic"
	"github.com/AliyunContainerService/terway/plugin/driver/types"
	"github.com/AliyunContainerService/terway/plugin/driver/utils"
	terwayTypes "github.com/AliyunContainerService/terway/types"
	cniTypes "github.com/containernetworking/cni/pkg/types"

	"github.com/agiledragon/gomonkey/v2"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/containernetworking/plugins/pkg/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestDataPathPolicyRoute(t *testing.T) {
	testPolicyRouteVLAN(t, false, false)
}

func TestDataPathPolicyRouteLegacyVLAN(t *testing.T) {
	testPolicyRouteVLAN(t, true, false)
}

func TestDataPathPolicyRouteCiliumVLAN(t *testing.T) {
	testPolicyRouteVLAN(t, true, true)
}

func testPolicyRouteVLAN(t *testing.T, trunk, ciliumDatapath bool) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var err error
	hostNS, err := testutils.NewNS()
	assert.NoError(t, err)

	containerNS, err := testutils.NewNS()
	assert.NoError(t, err)

	err = hostNS.Set()
	assert.NoError(t, err)

	// Route preferred sources must already exist on the dual-stack host.
	setupTestHostIPs(t)

	defer func() {
		err := containerNS.Close()
		assert.NoError(t, err)

		err = testutils.UnmountNS(containerNS)
		assert.NoError(t, err)

		err = hostNS.Close()
		assert.NoError(t, err)

		err = testutils.UnmountNS(hostNS)
		assert.NoError(t, err)
	}()

	err = netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: "eni"},
	})
	assert.NoError(t, err)
	eni, err := netlink.LinkByName("eni")
	assert.NoError(t, err)

	cfg := &types.SetupConfig{
		HostVETHName:    "hostveth",
		ContainerIfName: "eth0",
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: containerIPNet,
			IPv6: containerIPNetIPv6,
		},
		GatewayIP: &terwayTypes.IPSet{
			IPv4: ipv4GW,
			IPv6: ipv6GW,
		},
		MTU:            1499,
		ENIIndex:       eni.Attrs().Index,
		StripVlan:      trunk,
		Vid:            100,
		CiliumDatapath: ciliumDatapath,
		ENIGatewayIP: &terwayTypes.IPSet{
			IPv4: net.ParseIP("169.20.20.1"),
			IPv6: net.ParseIP("fd00:20::1"),
		},
		ExtraRoutes:    nil,
		ServiceCIDR:    nil,
		HostStackCIDRs: nil,
		Ingress:        0,
		Egress:         0,
		HostIPSet: &terwayTypes.IPNetSet{
			IPv4: eth0IPNet,
			IPv6: eth0IPNetIPv6,
		},
		DefaultRoute: true,
	}

	d := &PolicyRoute{}

	err = d.Setup(context.Background(), cfg, containerNS)
	assert.NoError(t, err)
	hostVeth, err := netlink.LinkByName(cfg.HostVETHName)
	assert.NoError(t, err)
	if trunk && ciliumDatapath {
		assert.Equal(t, types.TerwayTrunkDatapathAlias, hostVeth.Attrs().Alias)
	} else {
		assert.Empty(t, hostVeth.Attrs().Alias)
	}
	legacy, err := utils.LegacyVLANFilters(eni)
	assert.NoError(t, err)
	if trunk && !ciliumDatapath {
		assert.Len(t, legacy, 3)
		cfg.CiliumDatapath = true
		assert.ErrorContains(t, d.Setup(context.Background(), cfg, containerNS), "legacy VLAN TC filters")
		cfg.CiliumDatapath = false
	} else {
		assert.Empty(t, legacy)
	}
	if trunk {
		// DP must preserve the trunk ENI gateway instead of using the pod's
		// member ENI gateway when configuring the parent routing table.
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: utils.GetRouteTableID(eni.Attrs().Index)}, netlink.RT_FILTER_TABLE)
			assert.NoError(t, err)
			found := false
			for _, route := range routes {
				if route.Dst == nil || route.Dst.IP.IsUnspecified() {
					found = true
					gateway := cfg.ENIGatewayIP.IPv4
					if family == netlink.FAMILY_V6 {
						gateway = cfg.ENIGatewayIP.IPv6
					}
					assert.True(t, gateway.Equal(route.Gw))
				}
			}
			assert.True(t, found)
		}
	}

	_ = containerNS.Do(func(netNS ns.NetNS) error {
		// addr
		containerLink, err := netlink.LinkByName(cfg.ContainerIfName)
		assert.NoError(t, err)
		assert.Equal(t, cfg.MTU, containerLink.Attrs().MTU)
		assert.True(t, containerLink.Attrs().Flags&net.FlagUp != 0)

		ok, err := FindIP(containerLink, utils.NewIPNet(cfg.ContainerIPNet))
		assert.NoError(t, err)
		assert.True(t, ok)

		// default via 169.254.1.1 dev eth0
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{
			Dst: nil,
		}, netlink.RT_FILTER_DST)
		assert.NoError(t, err)
		assert.Equal(t, len(routes), 1)

		assert.Equal(t, net.ParseIP("169.254.1.1").String(), routes[0].Gw.String())

		return nil
	})

	// eth0's ip 169.20.20.10/32 dev eni
	ok, err := FindIP(eni, &terwayTypes.IPNetSet{
		IPv4: &net.IPNet{
			IP:   cfg.HostIPSet.IPv4.IP,
			Mask: net.CIDRMask(32, 32),
		},
		IPv6: nil,
	})
	assert.NoError(t, err)
	assert.True(t, ok)

	hostVETHLink, err := netlink.LinkByName(cfg.HostVETHName)
	assert.NoError(t, err)
	assert.Equal(t, cfg.MTU, hostVETHLink.Attrs().MTU)

	addrs, err := netlink.AddrList(hostVETHLink, netlink.FAMILY_V4)
	assert.NoError(t, err)
	assert.Equal(t, 0, len(addrs))

	// 169.10.0.10 dev hostVETH
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{
		Dst: &net.IPNet{
			IP:   cfg.ContainerIPNet.IPv4.IP,
			Mask: net.CIDRMask(32, 32),
		},
		LinkIndex: hostVETHLink.Attrs().Index,
	}, netlink.RT_FILTER_DST|netlink.RT_FILTER_OIF)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(routes))

	// 512 from all to 169.10.0.10 look up main
	rule := netlink.NewRule()
	rule.Priority = toContainerPriority
	rule.Table = unix.RT_TABLE_MAIN
	rule.Dst = &net.IPNet{
		IP:   cfg.ContainerIPNet.IPv4.IP,
		Mask: net.CIDRMask(32, 32),
	}

	rules, err := netlink.RuleListFiltered(netlink.FAMILY_V4, rule, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST|netlink.RT_FILTER_PRIORITY)
	assert.NoError(t, err)
	assert.Equal(t, len(rules), 1)
	assert.Nil(t, rules[0].Src)

	// 2048 from 169.10.0.10 lookup table
	rule = netlink.NewRule()
	rule.Priority = fromContainerPriority
	rule.Table = utils.GetRouteTableID(eni.Attrs().Index)
	rule.Src = &net.IPNet{
		IP:   cfg.ContainerIPNet.IPv4.IP,
		Mask: net.CIDRMask(32, 32),
	}
	rules, err = netlink.RuleListFiltered(netlink.FAMILY_V4, rule, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_SRC|netlink.RT_FILTER_PRIORITY|netlink.RT_FILTER_IIF)
	assert.NoError(t, err)
	assert.Equal(t, len(rules), 1)

	// add some ip rule make sure we don't delete it
	dummyRule := netlink.NewRule()
	dummyRule.Priority = toContainerPriority
	dummyRule.Table = unix.RT_TABLE_MAIN
	dummyRule.Dst = &net.IPNet{
		IP:   cfg.ContainerIPNet.IPv4.IP,
		Mask: net.CIDRMask(24, 32),
	}
	err = netlink.RuleAdd(dummyRule)
	assert.NoError(t, err)

	// tear down

	err = utils.GenericTearDown(context.Background(), containerNS)
	assert.NoError(t, err)

	err = d.Teardown(context.Background(), &types.TeardownCfg{
		HostVETHName:    cfg.HostVETHName,
		ContainerIfName: cfg.ContainerIfName,
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: containerIPNet,
			IPv6: containerIPNetIPv6,
		},
		ENIIndex: eni.Attrs().Index,
	}, containerNS)
	assert.NoError(t, err)

	_, err = netlink.LinkByName(cfg.HostVETHName)
	assert.Error(t, err)
	_, ok = err.(netlink.LinkNotFoundError)
	assert.True(t, ok)

	rules, err = netlink.RuleList(netlink.FAMILY_V4)
	assert.NoError(t, err)
	assert.Equal(t, 4, len(rules))

	for _, r := range rules {
		t.Logf("%s %#v ", r, r)
	}

	err = d.Teardown(context.Background(), &types.TeardownCfg{
		HostVETHName:    cfg.HostVETHName,
		ContainerIfName: cfg.ContainerIfName,
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: containerIPNet,
			IPv6: containerIPNetIPv6,
		},
		ENIIndex: 0,
	}, containerNS)
	assert.NoError(t, err)
}

func TestDataPathPolicyRouteMultiNetwork(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var err error
	hostNS, err := testutils.NewNS()
	assert.NoError(t, err)

	containerNS, err := testutils.NewNS()
	assert.NoError(t, err)

	err = hostNS.Set()
	assert.NoError(t, err)

	// Route preferred sources must already exist on the dual-stack host.
	setupTestHostIPs(t)

	defer func() {
		err := containerNS.Close()
		assert.NoError(t, err)

		err = testutils.UnmountNS(containerNS)
		assert.NoError(t, err)

		err = hostNS.Close()
		assert.NoError(t, err)

		err = testutils.UnmountNS(hostNS)
		assert.NoError(t, err)
	}()

	err = netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: "eni"},
	})
	assert.NoError(t, err)
	eni, err := netlink.LinkByName("eni")
	assert.NoError(t, err)

	cfg := &types.SetupConfig{
		HostVETHName:    "hostveth",
		ContainerIfName: "eth0",
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: containerIPNet,
			IPv6: containerIPNetIPv6,
		},
		GatewayIP: &terwayTypes.IPSet{
			IPv4: ipv4GW,
			IPv6: ipv6GW,
		},
		MTU:       1499,
		ENIIndex:  eni.Attrs().Index,
		StripVlan: false,
		ServiceCIDR: &terwayTypes.IPNetSet{
			IPv4: serviceCIDR,
			IPv6: serviceCIDRIPv6,
		},
		HostIPSet: &terwayTypes.IPNetSet{
			IPv4: eth0IPNet,
			IPv6: eth0IPNetIPv6,
		},
		DefaultRoute: true,
		MultiNetwork: true, // Enable MultiNetwork feature
	}

	d := &PolicyRoute{}

	err = d.Setup(context.Background(), cfg, containerNS)
	assert.NoError(t, err)

	_ = containerNS.Do(func(netNS ns.NetNS) error {
		// addr
		containerLink, err := netlink.LinkByName(cfg.ContainerIfName)
		assert.NoError(t, err)
		assert.Equal(t, cfg.MTU, containerLink.Attrs().MTU)
		assert.True(t, containerLink.Attrs().Flags&net.FlagUp != 0)

		ok, err := FindIP(containerLink, utils.NewIPNet(cfg.ContainerIPNet))
		assert.NoError(t, err)
		assert.True(t, ok)

		// Container routing tables use the container interface index.
		table := utils.GetRouteTableID(containerLink.Attrs().Index)

		// Check IPv4 routing rules
		if cfg.ContainerIPNet.IPv4 != nil {
			// Check source IP routing rules
			v4 := utils.NewIPNetWithMaxMask(cfg.ContainerIPNet.IPv4)
			rules, err := netlink.RuleList(netlink.FAMILY_V4)
			assert.NoError(t, err)

			foundSrcRule := false
			foundOifRule := false
			for _, rule := range rules {
				t.Logf("rule: %+v\n", rule)
				if rule.Src != nil && rule.Src.String() == v4.String() && rule.Table == table && rule.Priority == toContainerPriority {
					foundSrcRule = true
				}
				if rule.OifName == cfg.ContainerIfName && rule.Table == table && rule.Priority == toContainerPriority {
					foundOifRule = true
				}
			}
			assert.True(t, foundSrcRule, "should find source IP rule for IPv4")
			assert.True(t, foundOifRule, "should find output interface rule for IPv4")
		}

		// Check IPv6 routing rules
		if cfg.ContainerIPNet.IPv6 != nil {
			v6 := utils.NewIPNetWithMaxMask(cfg.ContainerIPNet.IPv6)
			rules, err := netlink.RuleList(netlink.FAMILY_V6)
			assert.NoError(t, err)

			foundSrcRule := false
			foundOifRule := false
			for _, rule := range rules {
				t.Logf("rule: %+v\n", rule)
				if rule.Src != nil && rule.Src.String() == v6.String() && rule.Table == table && rule.Priority == toContainerPriority {
					foundSrcRule = true
				}
				if rule.Table == table && rule.Priority == toContainerPriority {
					foundOifRule = true
				}
			}
			assert.True(t, foundSrcRule, "should find source IP rule for IPv6")
			assert.True(t, foundOifRule, "should find output interface rule for IPv6")
		}

		// Check default route in routing table
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{
			Table: table,
		}, netlink.RT_FILTER_TABLE)
		assert.NoError(t, err)

		foundDefaultRoute := false
		for _, route := range routes {
			if utils.IsDefaultRoute(route) && route.Gw != nil && route.Gw.String() == ipv4GW.String() {
				foundDefaultRoute = true
				break
			}
		}
		assert.True(t, foundDefaultRoute, "should find default route in custom table")

		return nil
	})

	// check eni
	eniLink, err := netlink.LinkByName("eni")
	assert.NoError(t, err)
	assert.Equal(t, cfg.MTU, eniLink.Attrs().MTU)
	assert.True(t, eniLink.Attrs().Flags&net.FlagUp != 0)

	// check host veth

	hostVETHLink, err := netlink.LinkByName(cfg.HostVETHName)
	assert.NoError(t, err)
	assert.Equal(t, cfg.MTU, hostVETHLink.Attrs().MTU)

	addrs, err := netlink.AddrList(hostVETHLink, netlink.FAMILY_V4)
	assert.NoError(t, err)
	assert.Equal(t, 0, len(addrs))

	// 169.10.0.10 dev hostVETH
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{
		Dst: &net.IPNet{
			IP:   cfg.ContainerIPNet.IPv4.IP,
			Mask: net.CIDRMask(32, 32),
		},
		LinkIndex: hostVETHLink.Attrs().Index,
	}, netlink.RT_FILTER_DST|netlink.RT_FILTER_OIF)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(routes))

	// 512 from all to 169.10.0.10 look up main
	rule := netlink.NewRule()
	rule.Priority = toContainerPriority
	rule.Table = unix.RT_TABLE_MAIN
	rule.Dst = &net.IPNet{
		IP:   cfg.ContainerIPNet.IPv4.IP,
		Mask: net.CIDRMask(32, 32),
	}

	rules, err := netlink.RuleListFiltered(netlink.FAMILY_V4, rule, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST|netlink.RT_FILTER_PRIORITY)
	assert.NoError(t, err)
	assert.Equal(t, len(rules), 1)
	assert.Nil(t, rules[0].Src)

	// 2048 from 169.10.0.10 lookup table
	rule = netlink.NewRule()
	rule.Priority = fromContainerPriority
	rule.Table = utils.GetRouteTableID(eni.Attrs().Index)
	rule.Src = &net.IPNet{
		IP:   cfg.ContainerIPNet.IPv4.IP,
		Mask: net.CIDRMask(32, 32),
	}
	rules, err = netlink.RuleListFiltered(netlink.FAMILY_V4, rule, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_SRC|netlink.RT_FILTER_PRIORITY|netlink.RT_FILTER_IIF)
	assert.NoError(t, err)
	assert.Equal(t, len(rules), 1)

	// add some ip rule make sure we don't delete it
	dummyRule := netlink.NewRule()
	dummyRule.Priority = toContainerPriority
	dummyRule.Table = unix.RT_TABLE_MAIN
	dummyRule.Dst = &net.IPNet{
		IP:   cfg.ContainerIPNet.IPv4.IP,
		Mask: net.CIDRMask(24, 32),
	}
	err = netlink.RuleAdd(dummyRule)
	assert.NoError(t, err)

	err = d.Check(context.Background(), &types.CheckConfig{
		DP:              0,
		RecordPodEvent:  nil,
		NetNS:           containerNS,
		HostVETHName:    "",
		ContainerIfName: "eth0",
		ContainerIPNet:  nil,
		HostIPSet:       nil,
		GatewayIP:       nil,
		ENIIndex:        0,
		TrunkENI:        false,
		MTU:             1499,
		DefaultRoute:    false,
		MultiNetwork:    false,
	})
	assert.NoError(t, err)

	// tear down
	err = utils.GenericTearDown(context.Background(), containerNS)
	assert.NoError(t, err)

	err = d.Teardown(context.Background(), &types.TeardownCfg{
		HostVETHName:    cfg.HostVETHName,
		ContainerIfName: cfg.ContainerIfName,
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: containerIPNet,
			IPv6: containerIPNetIPv6,
		},
		ENIIndex: eni.Attrs().Index,
	}, containerNS)
	assert.NoError(t, err)

	_, err = netlink.LinkByName(cfg.HostVETHName)
	assert.Error(t, err)
	_, ok := err.(netlink.LinkNotFoundError)
	assert.True(t, ok)

	rules, err = netlink.RuleList(netlink.FAMILY_V4)
	assert.NoError(t, err)
	assert.Equal(t, 4, len(rules))

	for _, r := range rules {
		t.Logf("%s %#v ", r, r)
	}

	err = d.Teardown(context.Background(), &types.TeardownCfg{
		HostVETHName:    cfg.HostVETHName,
		ContainerIfName: cfg.ContainerIfName,
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: containerIPNet,
			IPv6: containerIPNetIPv6,
		},
		ENIIndex: 0,
	}, containerNS)
	assert.NoError(t, err)
}

func TestDataPathPolicyRouteCiliumMultiNetworkTraffic(t *testing.T) {
	hostNS, err := testutils.NewNS()
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, hostNS.Close())
		assert.NoError(t, testutils.UnmountNS(hostNS))
	})
	podNS, err := testutils.NewNS()
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, podNS.Close())
		assert.NoError(t, testutils.UnmountNS(podNS))
	})

	var configs []*types.SetupConfig
	require.NoError(t, hostNS.Do(func(ns.NetNS) error {
		if err := utils.EnsureHostNsConfig(true, true); err != nil {
			return err
		}
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eni"}}); err != nil {
			return err
		}
		eni, err := netlink.LinkByName("eni")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(eni); err != nil {
			return err
		}
		for _, addr := range utils.NewIPNetToMaxMask(&terwayTypes.IPNetSet{IPv4: eth0IPNet, IPv6: eth0IPNetIPv6}) {
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(eni, addr); err != nil {
				return err
			}
		}
		for i, name := range []string{"eth0", "eth1"} {
			cfg := &types.SetupConfig{
				HostVETHName:    "host" + name,
				ContainerIfName: name,
				ContainerIPNet: &terwayTypes.IPNetSet{
					IPv4: &net.IPNet{IP: net.IPv4(169, 10, 0, byte(10+i)), Mask: net.CIDRMask(32, 32)},
					IPv6: &net.IPNet{IP: net.ParseIP([]string{"fd00:10::10", "fd00:10::11"}[i]), Mask: net.CIDRMask(128, 128)},
				},
				GatewayIP:      &terwayTypes.IPSet{IPv4: ipv4GW, IPv6: ipv6GW},
				ENIGatewayIP:   &terwayTypes.IPSet{IPv4: net.ParseIP("169.20.0.1"), IPv6: net.ParseIP("fd00:20::1")},
				HostIPSet:      &terwayTypes.IPNetSet{IPv4: eth0IPNet, IPv6: eth0IPNetIPv6},
				MTU:            1500,
				ENIIndex:       eni.Attrs().Index,
				StripVlan:      true,
				Vid:            100 + i,
				CiliumDatapath: true,
				MultiNetwork:   true,
				DefaultRoute:   i == 0,
			}
			if err := NewPolicyRoute().Setup(t.Context(), cfg, podNS); err != nil {
				return err
			}
			configs = append(configs, cfg)
		}
		return nil
	}))
	// Both ends need usable IPv6 addresses, including the host veth's link-local
	// address used for neighbor discovery on the return path.
	for _, netNS := range []ns.NetNS{hostNS, podNS} {
		require.Eventually(t, func() bool {
			ready := true
			err := netNS.Do(func(ns.NetNS) error {
				addrs, err := netlink.AddrList(nil, netlink.FAMILY_V6)
				if err != nil {
					return err
				}
				for _, addr := range addrs {
					if addr.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
						ready = false
					}
				}
				return nil
			})
			return err == nil && ready
		}, 5*time.Second, 10*time.Millisecond, "IPv6 addresses must finish duplicate address detection")
	}

	// Bind each source address so the kernel must use its interface's policy table.
	for _, cfg := range configs {
		for _, family := range []struct {
			network string
			source  net.IP
			server  net.IP
		}{
			{"tcp4", cfg.ContainerIPNet.IPv4.IP, eth0IPNet.IP},
			{"tcp6", cfg.ContainerIPNet.IPv6.IP, eth0IPNetIPv6.IP},
		} {
			t.Run(cfg.ContainerIfName+"/"+family.network, func(t *testing.T) {
				var listener net.Listener
				require.NoError(t, hostNS.Do(func(ns.NetNS) error {
					listener, err = net.Listen(family.network, net.JoinHostPort(family.server.String(), "0"))
					return err
				}))
				server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, r.RemoteAddr)
				})}
				defer server.Close()
				go func() { _ = server.Serve(listener) }()

				transport := &http.Transport{DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
					var conn net.Conn
					err := podNS.Do(func(ns.NetNS) error {
						dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: family.source}}
						var dialErr error
						conn, dialErr = dialer.DialContext(ctx, family.network, address)
						return dialErr
					})
					return conn, err
				}}
				defer transport.CloseIdleConnections()
				client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
				response, err := client.Get("http://" + listener.Addr().String())
				require.NoError(t, err)
				defer response.Body.Close()
				require.Equal(t, http.StatusOK, response.StatusCode)
				body, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				remote, _, err := net.SplitHostPort(string(body))
				require.NoError(t, err)
				assert.True(t, family.source.Equal(net.ParseIP(remote)), "request must use %s's source address", cfg.ContainerIfName)
			})
		}
	}
}

func TestEnsureMQFQ(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Mock link
	link := &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "eth0"},
	}

	// Mock utils.EnsureMQQdisc
	patches := gomonkey.ApplyFunc(utils.EnsureMQQdisc, func(ctx context.Context, link netlink.Link) error {
		return nil
	})
	defer patches.Reset()

	// Mock netlink.QdiscList
	patches.ApplyFunc(netlink.QdiscList, func(link netlink.Link) ([]netlink.Qdisc, error) {
		return []netlink.Qdisc{
			&netlink.GenericQdisc{
				QdiscAttrs: netlink.QdiscAttrs{
					LinkIndex: 10,
					Parent:    netlink.MakeHandle(1, 1), // Parent is mq leaf
					Handle:    netlink.MakeHandle(10, 0),
				},
				QdiscType: "pfifo_fast",
			},
		}, nil
	})

	// Mock utils.QdiscReplace
	replaceCalled := false
	patches.ApplyFunc(utils.QdiscReplace, func(ctx context.Context, qdisc netlink.Qdisc) error {
		replaceCalled = true
		assert.Equal(t, "fq", qdisc.Type())
		return nil
	})

	err := ensureMQFQ(context.Background(), link)
	assert.NoError(t, err)
	assert.True(t, replaceCalled, "QdiscReplace should be called")
}

func TestGenerateContCfgForPolicy_ExtraRoutes(t *testing.T) {
	// No need for LockOSThread or real links here

	link := &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Index: 123, Name: "dummy0"},
	}

	mac, _ := net.ParseMAC("00:00:00:00:00:01")

	cfg := &types.SetupConfig{
		ContainerIfName: "eth0",
		ContainerIPNet: &terwayTypes.IPNetSet{
			IPv4: &net.IPNet{
				IP:   net.ParseIP("192.168.1.10"),
				Mask: net.CIDRMask(24, 32),
			},
		},
		GatewayIP: &terwayTypes.IPSet{
			IPv4: net.ParseIP("192.168.1.1"),
		},
		ExtraRoutes: []cniTypes.Route{
			{
				Dst: net.IPNet{
					IP:   net.ParseIP("10.0.0.0"),
					Mask: net.CIDRMask(8, 32),
				},
				GW: net.ParseIP("192.168.1.254"),
			},
			{
				Dst: net.IPNet{
					IP:   net.ParseIP("172.16.0.0"),
					Mask: net.CIDRMask(12, 32),
				},
			},
		},
	}

	conf := generateContCfgForPolicy(cfg, link, mac)

	assert.NotNil(t, conf)
	assert.NotNil(t, conf.Routes)

	var foundGW, foundLink bool
	for _, r := range conf.Routes {
		if r.Dst != nil && r.Dst.String() == "10.0.0.0/8" {
			assert.Equal(t, r.Gw.String(), "192.168.1.254")
			foundGW = true
		}
		if r.Dst != nil && r.Dst.String() == "172.16.0.0/12" {
			assert.Nil(t, r.Gw)
			foundLink = true
		}
	}
	assert.True(t, foundGW)
	assert.True(t, foundLink)
}

func TestNetkitContainerRouting(t *testing.T) {
	cfg := &types.SetupConfig{
		PodLinkType: types.PodLinkNetkit, ContainerIfName: "eth1", MTU: 1400,
		ContainerIPNet: &terwayTypes.IPNetSet{IPv4: utils.NewIPNetWithMaxMask(mustParseCIDR(t, "192.0.2.10/24")), IPv6: utils.NewIPNetWithMaxMask(mustParseCIDR(t, "2001:db8::10/64"))},
		GatewayIP:      &terwayTypes.IPSet{IPv4: net.ParseIP("192.0.2.1"), IPv6: net.ParseIP("2001:db8::1")},
		DefaultRoute:   true, MultiNetwork: true, CiliumDatapath: true,
		ExtraRoutes: []cniTypes.Route{{Dst: *mustParseCIDR(t, "198.51.100.0/24"), GW: net.ParseIP("192.0.2.1")}, {Dst: *mustParseCIDR(t, "2001:db8:1::/64"), GW: net.ParseIP("2001:db8::1")}},
	}
	link := &netlink.Netkit{LinkAttrs: netlink.LinkAttrs{Index: 20}}
	generated := generateContCfgForPolicy(cfg, link, nil)
	require.Empty(t, generated.Neighs)
	require.Len(t, generated.Rules, 3)
	var perInterface int
	for _, route := range generated.Routes {
		require.Nil(t, route.Gw)
		require.Zero(t, route.Flags&int(netlink.FLAG_ONLINK))
		require.Equal(t, 20, route.LinkIndex)
		if route.Table == utils.GetRouteTableID(20) {
			perInterface++
		}
	}
	require.Equal(t, 2, perInterface)
	cfg.PodLinkType = types.PodLinkVeth
	veth := generateContCfgForPolicy(cfg, link, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	require.Len(t, veth.Neighs, 2)
	require.Equal(t, LinkIPNet.IP, veth.Routes[0].Gw)
}

func mustParseCIDR(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	ip, network, err := net.ParseCIDR(cidr)
	require.NoError(t, err)
	network.IP = ip
	return network
}

func TestNetkitPolicyRouteLifecycle(t *testing.T) {
	for _, stack := range []string{"ipv4", "ipv6", "dual"} {
		for _, trunk := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/trunk=%t", stack, trunk), func(t *testing.T) {
				host, err := testutils.NewNS()
				require.NoError(t, err)
				defer host.Close()
				defer testutils.UnmountNS(host)
				pod, err := testutils.NewNS()
				require.NoError(t, err)
				defer pod.Close()
				defer testutils.UnmountNS(pod)
				require.NoError(t, host.Do(func(ns.NetNS) error {
					if err := netkit.Probe(); err != nil {
						t.Skipf("kernel lacks netkit endpoint-route capabilities: %v", err)
					}
					setupTestHostIPs(t)
					require.NoError(t, netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eni"}}))
					eni, err := netlink.LinkByName("eni")
					require.NoError(t, err)
					cfg := &types.SetupConfig{PodLinkType: types.PodLinkNetkit, HostVETHName: "cali01234567890", ContainerIfName: "eth0", MTU: 1400, ENIIndex: eni.Attrs().Index,
						ContainerIPNet: &terwayTypes.IPNetSet{}, GatewayIP: &terwayTypes.IPSet{IPv4: ipv4GW, IPv6: ipv6GW},
						ENIGatewayIP: &terwayTypes.IPSet{IPv4: net.ParseIP("169.20.20.1"), IPv6: net.ParseIP("fd00:20::1")},
						HostIPSet:    &terwayTypes.IPNetSet{IPv4: eth0IPNet, IPv6: eth0IPNetIPv6}, StripVlan: trunk, CiliumDatapath: trunk, Vid: 100, DefaultRoute: true, MultiNetwork: true}
					if stack != "ipv6" {
						cfg.ContainerIPNet.IPv4 = containerIPNet
					}
					if stack != "ipv4" {
						cfg.ContainerIPNet.IPv6 = containerIPNetIPv6
					}
					patches := gomonkey.ApplyFunc(netkit.AgentMargins, func(context.Context) (netkit.Margins, error) { return netkit.Margins{}, nil })
					defer patches.Reset()
					driver := NewPolicyRoute()
					require.NoError(t, driver.Setup(context.Background(), cfg, pod))
					primary, err := netlink.LinkByName(cfg.HostVETHName)
					require.NoError(t, err)
					require.Equal(t, "netkit", primary.Type())
					if trunk {
						require.Equal(t, types.TerwayTrunkDatapathAlias, primary.Attrs().Alias)
					} else {
						require.Empty(t, primary.Attrs().Alias)
					}
					legacy, err := utils.LegacyVLANFilters(eni)
					require.NoError(t, err)
					require.Empty(t, legacy)
					require.NoError(t, pod.Do(func(ns.NetNS) error {
						peer, err := netlink.LinkByName(cfg.ContainerIfName)
						require.NoError(t, err)
						routes, err := netlink.RouteList(peer, netlink.FAMILY_ALL)
						require.NoError(t, err)
						require.NotEmpty(t, routes)
						for _, r := range routes {
							require.Empty(t, r.Gw)
						}
						neigh, err := netlink.NeighList(peer.Attrs().Index, netlink.FAMILY_ALL)
						require.NoError(t, err)
						for _, n := range neigh {
							require.False(t, n.IP.Equal(LinkIPNet.IP) || n.IP.Equal(LinkIPNetv6.IP), "L3 netkit must not use gateway neighbours")
						}
						return nil
					}))
					require.NoError(t, driver.Check(context.Background(), &types.CheckConfig{PodLinkType: types.PodLinkNetkit, HostVETHName: cfg.HostVETHName, ContainerIfName: cfg.ContainerIfName, MTU: cfg.MTU, NetNS: pod, RecordPodEvent: func(string) {}}))
					// Generic DEL removes the netkit pair as well as detached IP rules.
					require.NoError(t, utils.GenericTearDown(context.Background(), pod))
					require.NoError(t, driver.Teardown(context.Background(), &types.TeardownCfg{HostVETHName: cfg.HostVETHName, ContainerIPNet: cfg.ContainerIPNet, ENIIndex: cfg.ENIIndex}, pod))
					_, err = netlink.LinkByName(cfg.HostVETHName)
					require.Error(t, err)
					// A later configuration failure must remove both ends too.
					patches.ApplyFunc(nic.Setup, func(context.Context, netlink.Link, *nic.Conf) error { return fmt.Errorf("injected NIC failure") })
					require.ErrorContains(t, driver.Setup(context.Background(), cfg, pod), "injected NIC failure")
					_, err = netlink.LinkByName(cfg.HostVETHName)
					require.Error(t, err)
					require.NoError(t, pod.Do(func(ns.NetNS) error {
						_, err := netlink.LinkByName(cfg.ContainerIfName)
						require.Error(t, err)
						return nil
					}))
					return nil
				}))
			})
		}
	}
}
