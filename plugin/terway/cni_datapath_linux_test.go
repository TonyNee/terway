package main

import (
	"context"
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
		return nil
	})

	ip, gateway, err := doCmdAdd(t.Context(), rpc.NewTerwayBackendClient(conn), &cniCmdArgs{
		conf:      &types.CNIConf{ENIIPVirtualType: "datapathv2", VlanStripType: types.VlanStripTypeCilium},
		k8sArgs:   &types.K8SArgs{K8S_POD_NAME: "pod", K8S_POD_NAMESPACE: "ns", K8S_POD_INFRA_CONTAINER_ID: "sandbox"},
		inputArgs: &skel.CmdArgs{ContainerID: "sandbox", IfName: "eth0"},
	})
	require.NoError(t, err)
	require.Len(t, configured, 2)
	for i, cfg := range configured {
		require.Equal(t, []string{"eth0", "eth1"}[i], cfg.ContainerIfName)
		require.True(t, cfg.MultiNetwork)
		require.True(t, cfg.CiliumDatapath)
		require.True(t, cfg.StripVlan)
		require.Equal(t, 100+i, cfg.Vid)
		require.Equal(t, types.PolicyRoute, cfg.DP)
	}
	require.NotEqual(t, configured[0].HostVETHName, configured[1].HostVETHName)
	require.Equal(t, "192.0.2.10", ip.IPv4.IP.String())
	require.Equal(t, "192.0.2.1", gateway.IPv4.String())
}
