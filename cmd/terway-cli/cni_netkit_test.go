package main

import (
	"os/exec"
	"syscall"
	"testing"

	"github.com/Jeffail/gabs/v2"
	"github.com/agiledragon/gomonkey/v2"
	"github.com/stretchr/testify/require"

	"github.com/AliyunContainerService/terway/pkg/utils/nodecap"
	driverTypes "github.com/AliyunContainerService/terway/plugin/driver/types"
)

func TestNetkitConfig(t *testing.T) {
	primary := []byte(`{"type":"terway","eniip_virtual_type":"datapathv2","vlan_strip_type":"cilium","pod_link_type":"netkit"}`)
	out, err := mergeConfigList([][]byte{primary}, &feature{EBPF: true, EDT: true})
	require.NoError(t, err)
	c, err := gabs.ParseJSON([]byte(out))
	require.NoError(t, err)
	require.Equal(t, "netkit", c.Path("plugins").Index(0).Path("pod_link_type").Data())
	require.Equal(t, true, c.Path("plugins").Index(1).Path("terway-datapath").Data())
	patches := gomonkey.ApplyFunc(mountHostBpf, func() error { return nil })
	defer patches.Reset()
	path := t.TempDir() + "/capabilities"
	require.NoError(t, storeRuntimeConfig(path, c))
	patches.ApplyFunc(getAllConfig, func(string) (*TerwayConfig, error) { return &TerwayConfig{}, nil })
	cfg, err := getPolicyConfig(path)
	require.NoError(t, err)
	require.Equal(t, "netkit", cfg.PodLinkType)
	require.True(t, cfg.EnableKPR)
	// Netkit must not silently turn on the persisted, independent KPR feature gate.
	store := nodecap.NewFileNodeCapabilities(path)
	require.NoError(t, store.Load())
	require.Empty(t, store.Get(nodecap.NodeCapabilityKubeProxyReplacement))
	require.NoError(t, c.Path("plugins").Index(0).Delete("pod_link_type"))
	require.NoError(t, storeRuntimeConfig(path, c))
	cfg, err = getPolicyConfig(path)
	require.NoError(t, err)
	require.Equal(t, "veth", cfg.PodLinkType)
	require.False(t, cfg.EnableKPR)
	for _, feature := range []*feature{{EBPF: true}, {EDT: true}, {}} {
		_, err := mergeConfigList([][]byte{primary}, feature)
		require.Error(t, err)
	}
}

func TestNetkitAgentArguments(t *testing.T) {
	var extra, captured []string
	patches := gomonkey.ApplyFunc(parsePolicyConfig, func() ([]string, error) { return extra, nil })
	defer patches.Reset()
	patches.ApplyFunc(exec.LookPath, func(string) (string, error) { return "/usr/bin/cilium-agent", nil })
	patches.ApplyFunc(syscall.Exec, func(_ string, args, _ []string) error { captured = args; return nil })
	cfg := &PolicyConfig{HasCiliumChainer: true, Datapath: dataPathV2, CiliumDatapath: true, EnableKPR: true, PodLinkType: driverTypes.PodLinkNetkit}
	require.NoError(t, runCilium(cfg))
	for _, arg := range []string{"--datapath-mode=netkit", "--enable-tcx=true", "--enable-host-legacy-routing=false", "--enable-bpf-tproxy=false", "--enable-endpoint-routes=true", "--kube-proxy-replacement=true", "--enable-terway-datapath=true"} {
		require.Contains(t, captured, arg)
	}
	require.NotContains(t, captured, "--datapath-mode=veth")
	require.NotContains(t, captured, "--enable-tcx=false")
	for _, removed := range []string{"--enable-node-port=true", "--enable-host-port=true", "--enable-external-ips=true"} {
		require.NotContains(t, captured, removed)
	}
	for _, arg := range []string{"--datapath-mode=veth", "--enable-tcx=false", "--enable-host-legacy-routing=true", "--kube-proxy-replacement=false", "--enable-endpoint-routes=false", "--bpf-lb-sock=false", "--enable-ipv4-masquerade=true", "--enable-bpf-tproxy=true", "--disable-per-package-lb=true"} {
		extra = []string{arg}
		captured = nil
		require.ErrorContains(t, runCilium(cfg), "managed by Terway")
		require.Nil(t, captured)
	}
	extra = nil
	cfg.EnableKPR = false
	require.Error(t, runCilium(cfg))
}
