//go:build !linux

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/AliyunContainerService/terway/pkg/utils/nodecap"

	"github.com/AliyunContainerService/terway/plugin/driver/types"
)

func switchDataPathV2() bool {
	return true
}

func checkKernelVersion(k, major, minor int) bool {
	return false
}

func allowEBPFNetworkPolicy(enable bool) (bool, error) {
	return enable, nil
}

func isOldNode() (bool, error) {
	return false, nil
}

func canUseHostRouting() (bool, error) { return false, nil }

func hasCilium() (bool, error) { return false, nil }

func configureNetworkRulesWithConfig(ipv4, ipv6 bool, config *types.SymmetricRoutingConfig) error {
	return nil
}

func mountHostBpf() error { return nil }

func detectMTU() int { return defaultMTU }

func writeCNIConfig(path, out string) error { return os.WriteFile(path, []byte(out), 0644) }

func validateNetkitNode(_ *cobra.Command, _ []string) error {
	store := nodecap.NewFileNodeCapabilities(nodeCapabilitiesFile)
	if err := store.Load(); err != nil {
		return err
	}
	if store.Get(nodecap.NodeCapabilityPodLinkType) == types.PodLinkNetkit {
		return fmt.Errorf("netkit is only supported on Linux")
	}
	return nil
}
