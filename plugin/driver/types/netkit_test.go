package types

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPodLinkConfiguration(t *testing.T) {
	require.Equal(t, PodLinkVeth, (&CNIConf{}).LinkType())
	for _, conf := range []CNIConf{{}, {PodLinkType: PodLinkVeth}, {ENIIPVirtualType: "datapathv2", VlanStripType: VlanStripTypeCilium, PodLinkType: PodLinkNetkit}} {
		require.NoError(t, conf.ValidatePodLink())
	}
	for _, conf := range []CNIConf{{PodLinkType: "unknown"}, {PodLinkType: PodLinkNetkit}, {PodLinkType: PodLinkNetkit, ENIIPVirtualType: "datapathv2"}, {PodLinkType: PodLinkNetkit, ENIIPVirtualType: "datapathv2", VlanStripType: VlanStripTypeCilium, DisableHostPeer: true}} {
		require.Error(t, conf.ValidatePodLink())
	}
}
