package main

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/agiledragon/gomonkey/v2"
	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/AliyunContainerService/terway/pkg/link"
	"github.com/AliyunContainerService/terway/plugin/datapath"
	"github.com/AliyunContainerService/terway/plugin/driver/types"
	"github.com/AliyunContainerService/terway/plugin/driver/utils"
	"github.com/AliyunContainerService/terway/rpc"
	terwayTypes "github.com/AliyunContainerService/terway/types"
)

func TestParseCiliumDatapathSetup(t *testing.T) {
	patches := gomonkey.ApplyFunc(link.GetDeviceNumber, func(string) (int32, error) { return 10, nil })
	defer patches.Reset()
	for _, trunk := range []bool{false, true} {
		conf := &types.CNIConf{ENIIPVirtualType: "datapathv2", VlanStripType: types.VlanStripTypeCilium}
		alloc := &rpc.NetConf{
			BasicInfo: &rpc.BasicInfo{
				ServiceCIDR: &rpc.IPSet{IPv4: "10.96.0.0/12"},
				PodIP:       &rpc.IPSet{IPv4: "192.0.2.10"},
				PodCIDR:     &rpc.IPSet{IPv4: "192.0.2.0/24"},
				GatewayIP:   &rpc.IPSet{IPv4: "192.0.2.1"},
			},
			ENIInfo: &rpc.ENIInfo{MAC: "02:00:00:00:00:01", Trunk: trunk, GatewayIP: &rpc.IPSet{IPv4: "192.0.2.1"}},
		}
		if trunk {
			alloc.ENIInfo.Vid = 100
		}
		cfg, err := parseSetupConf(context.Background(), &skel.CmdArgs{IfName: "eth0"}, alloc, conf, rpc.IPType_TypeENIMultiIP)
		require.NoError(t, err)
		require.Equal(t, trunk, cfg.CiliumDatapath)
		require.Equal(t, trunk, cfg.StripVlan)
		if trunk {
			require.Equal(t, types.PolicyRoute, cfg.DP)
		} else {
			baseline := *conf
			baseline.VlanStripType = types.VlanStripTypeFilter
			previous, err := parseSetupConf(context.Background(), &skel.CmdArgs{IfName: "eth0"}, alloc, &baseline, rpc.IPType_TypeENIMultiIP)
			require.NoError(t, err)
			require.Equal(t, previous, cfg)
		}
		require.Equal(t, int(alloc.ENIInfo.Vid), cfg.Vid)
		alloc.IfName = "eth1"
		secondary, err := parseSetupConf(context.Background(), &skel.CmdArgs{IfName: "eth0"}, alloc, conf, rpc.IPType_TypeENIMultiIP)
		require.NoError(t, err)
		require.Equal(t, "eth1", secondary.ContainerIfName)
		require.Equal(t, trunk, secondary.CiliumDatapath)
		require.Equal(t, trunk, secondary.StripVlan)
		require.Equal(t, int(alloc.ENIInfo.Vid), secondary.Vid)
		_, err = parseSetupConf(context.Background(), &skel.CmdArgs{IfName: "eth0"}, alloc, conf, rpc.IPType_TypeVPCENI)
		require.NoError(t, err) // Exclusive allocations keep their original setup path.
		alloc.ENIInfo.ERDMA = true
		_, err = parseSetupConf(context.Background(), &skel.CmdArgs{IfName: "eth0"}, alloc, conf, rpc.IPType_TypeENIMultiIP)
		if trunk {
			require.ErrorContains(t, err, "RDMA or VF")
		} else {
			require.NoError(t, err)
		}
	}
}

func TestOrdinarySetupUnchangedByTrunkDatapath(t *testing.T) {
	patches := gomonkey.ApplyFunc(link.GetDeviceNumber, func(string) (int32, error) { return 10, nil })
	defer patches.Reset()
	for _, mode := range []string{"veth", "ipvlan", "datapathv2"} {
		for _, ipType := range []rpc.IPType{rpc.IPType_TypeENIMultiIP, rpc.IPType_TypeVPCENI} {
			alloc := &rpc.NetConf{
				IfName: "eth1",
				BasicInfo: &rpc.BasicInfo{
					ServiceCIDR: &rpc.IPSet{IPv4: "10.96.0.0/12"}, PodIP: &rpc.IPSet{IPv4: "192.0.2.10"},
					PodCIDR: &rpc.IPSet{IPv4: "192.0.2.0/24"}, GatewayIP: &rpc.IPSet{IPv4: "192.0.2.1"},
				},
				ENIInfo: &rpc.ENIInfo{MAC: "02:00:00:00:00:01", GatewayIP: &rpc.IPSet{IPv4: "192.0.2.1"}},
			}
			for _, rdma := range []bool{false, true} {
				alloc.ENIInfo.ERDMA = rdma
				conf := &types.CNIConf{ENIIPVirtualType: mode, VlanStripType: types.VlanStripTypeFilter}
				args := &skel.CmdArgs{IfName: "eth0"}
				before, err := parseSetupConf(context.Background(), args, alloc, conf, ipType)
				require.NoError(t, err)
				conf.VlanStripType = types.VlanStripTypeCilium
				after, err := parseSetupConf(context.Background(), args, alloc, conf, ipType)
				require.NoError(t, err)
				require.Equal(t, before, after)
			}
		}
	}
}

type multiNetworkBackend struct {
	rpc.UnimplementedTerwayBackendServer
	alloc *rpc.AllocIPReply
}

func (s *multiNetworkBackend) AllocIP(context.Context, *rpc.AllocIPRequest) (*rpc.AllocIPReply, error) {
	return s.alloc, nil
}

func (*multiNetworkBackend) RecordEvent(context.Context, *rpc.EventRequest) (*rpc.EventReply, error) {
	return &rpc.EventReply{}, nil
}

func TestDoCmdAddTrunkMultiNetwork(t *testing.T) {
	testDoCmdAddMultiNetwork(t, "", false)
}

func TestNetkitMultiNetworkAdd(t *testing.T) {
	t.Run("ordinary primary and trunk secondary", func(t *testing.T) { testDoCmdAddMultiNetwork(t, types.PodLinkNetkit, false) })
	t.Run("rollback completed primary", func(t *testing.T) { testDoCmdAddMultiNetwork(t, types.PodLinkNetkit, true) })
}

func testDoCmdAddMultiNetwork(t *testing.T, linkType string, failSecond bool) {
	t.Helper()
	alloc := &rpc.AllocIPReply{Success: true, IPv4: true, IPType: rpc.IPType_TypeENIMultiIP}
	for i, name := range []string{"eth0", "eth1"} {
		alloc.NetConfs = append(alloc.NetConfs, &rpc.NetConf{
			IfName: name,
			BasicInfo: &rpc.BasicInfo{
				ServiceCIDR: &rpc.IPSet{IPv4: "10.96.0.0/12"},
				PodIP:       &rpc.IPSet{IPv4: []string{"192.0.2.10", "192.0.2.11"}[i]},
				PodCIDR:     &rpc.IPSet{IPv4: "192.0.2.0/24"},
				GatewayIP:   &rpc.IPSet{IPv4: "192.0.2.1"},
			},
			ENIInfo: &rpc.ENIInfo{MAC: "02:00:00:00:00:01", Trunk: true, Vid: uint32(100 + i), GatewayIP: &rpc.IPSet{IPv4: "192.0.2.1"}},
		})
	}
	if linkType == types.PodLinkNetkit {
		alloc.NetConfs[0].ENIInfo.Trunk = false
		alloc.NetConfs[0].ENIInfo.Vid = 0
	}
	socket := filepath.Join(t.TempDir(), "backend.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	server := grpc.NewServer()
	rpc.RegisterTerwayBackendServer(server, &multiNetworkBackend{alloc: alloc})
	go func() { _ = server.Serve(l) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	patches := gomonkey.NewPatches()
	defer patches.Reset()
	patches.ApplyFunc(utils.GetHostIP, func(bool, bool) (*terwayTypes.IPNetSet, error) {
		return &terwayTypes.IPNetSet{IPv4: &net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(32, 32)}}, nil
	})
	patches.ApplyFunc(utils.EnsureHostNsConfig, func(bool, bool) error { return nil })
	patches.ApplyFunc(utils.GrabFileLock, func(string) (*utils.Locker, error) { return &utils.Locker{}, nil })
	patches.ApplyFunc(link.GetDeviceNumber, func(string) (int32, error) { return 10, nil })
	var configured []types.SetupConfig
	patches.ApplyMethod(reflect.TypeOf(&datapath.PolicyRoute{}), "Setup", func(_ *datapath.PolicyRoute, _ context.Context, cfg *types.SetupConfig, _ ns.NetNS) error {
		configured = append(configured, *cfg)
		if failSecond && cfg.ContainerIfName == "eth1" {
			return fmt.Errorf("secondary setup failed")
		}
		return nil
	})

	var cleaned []string
	patches.ApplyMethod(reflect.TypeOf(&datapath.PolicyRoute{}), "Teardown", func(_ *datapath.PolicyRoute, _ context.Context, cfg *types.TeardownCfg, _ ns.NetNS) error {
		cleaned = append(cleaned, cfg.HostVETHName)
		return nil
	})
	ip, gateway, err := doCmdAdd(t.Context(), rpc.NewTerwayBackendClient(conn), &cniCmdArgs{
		conf:      &types.CNIConf{ENIIPVirtualType: "datapathv2", VlanStripType: types.VlanStripTypeCilium, PodLinkType: linkType},
		k8sArgs:   &types.K8SArgs{K8S_POD_NAME: "pod", K8S_POD_NAMESPACE: "ns", K8S_POD_INFRA_CONTAINER_ID: "sandbox"},
		inputArgs: &skel.CmdArgs{ContainerID: "sandbox", IfName: "eth0"},
	})
	if failSecond {
		require.ErrorContains(t, err, "secondary setup failed")
		require.Equal(t, []string{configured[0].HostVETHName}, cleaned)
		return
	}
	require.NoError(t, err)
	require.Empty(t, cleaned)
	require.Len(t, configured, 2)
	for i, cfg := range configured {
		require.Equal(t, []string{"eth0", "eth1"}[i], cfg.ContainerIfName)
		require.True(t, cfg.MultiNetwork)
		require.Equal(t, linkType, cfg.PodLinkType)
		trunk := alloc.NetConfs[i].ENIInfo.Trunk
		require.Equal(t, trunk, cfg.CiliumDatapath)
		require.Equal(t, trunk, cfg.StripVlan)
		require.Equal(t, int(alloc.NetConfs[i].ENIInfo.Vid), cfg.Vid)
		if trunk {
			require.Equal(t, types.PolicyRoute, cfg.DP)
		} else {
			require.Equal(t, types.IPVlan, cfg.DP)
		}
	}
	require.NotEqual(t, configured[0].HostVETHName, configured[1].HostVETHName)
	require.Equal(t, "192.0.2.10", ip.IPv4.IP.String())
	require.Equal(t, "192.0.2.1", gateway.IPv4.String())
}

func TestNetkitAllocationBoundary(t *testing.T) {
	patches := gomonkey.ApplyFunc(link.GetDeviceNumber, func(string) (int32, error) { return 10, nil })
	defer patches.Reset()
	conf := &types.CNIConf{ENIIPVirtualType: "datapathv2", VlanStripType: types.VlanStripTypeCilium, PodLinkType: types.PodLinkNetkit}
	alloc := &rpc.NetConf{IfName: "eth1", BasicInfo: &rpc.BasicInfo{
		ServiceCIDR: &rpc.IPSet{IPv4: "10.96.0.0/12"}, PodIP: &rpc.IPSet{IPv4: "192.0.2.10"},
		PodCIDR: &rpc.IPSet{IPv4: "192.0.2.0/24"}, GatewayIP: &rpc.IPSet{IPv4: "192.0.2.1"},
	}, ENIInfo: &rpc.ENIInfo{MAC: "02:00:00:00:00:01"}}
	for _, trunk := range []bool{false, true} {
		alloc.ENIInfo.Trunk = trunk
		if trunk {
			alloc.ENIInfo.Vid = 100
		}
		cfg, err := parseSetupConf(context.Background(), &skel.CmdArgs{IfName: "eth0"}, alloc, conf, rpc.IPType_TypeENIMultiIP)
		require.NoError(t, err)
		require.Equal(t, types.PodLinkNetkit, cfg.PodLinkType)
		require.Equal(t, trunk, cfg.CiliumDatapath)
		require.Equal(t, trunk, cfg.StripVlan)
		require.Equal(t, "eth1", cfg.ContainerIfName)
	}
	for _, ipType := range []rpc.IPType{rpc.IPType_TypeVPCIP, rpc.IPType_TypeVPCENI} {
		_, err := parseSetupConf(context.Background(), &skel.CmdArgs{}, alloc, conf, ipType)
		require.ErrorContains(t, err, "shared ENI")
	}
	alloc.ENIInfo.ERDMA = true
	_, err := parseSetupConf(context.Background(), &skel.CmdArgs{}, alloc, conf, rpc.IPType_TypeENIMultiIP)
	require.ErrorContains(t, err, "without RDMA or VF")
	alloc.ENIInfo.ERDMA = false
	alloc.ENIInfo.VfId = new(uint32(1))
	_, err = parseSetupConf(context.Background(), &skel.CmdArgs{}, alloc, conf, rpc.IPType_TypeENIMultiIP)
	require.ErrorContains(t, err, "without RDMA or VF")
}
