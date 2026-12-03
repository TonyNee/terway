package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Jeffail/gabs/v2"
	"github.com/spf13/cobra"
	"github.com/vishvananda/netlink"

	"github.com/AliyunContainerService/terway/pkg/utils/nodecap"
	"github.com/AliyunContainerService/terway/plugin/driver/netkit"
	driverTypes "github.com/AliyunContainerService/terway/plugin/driver/types"
	"github.com/AliyunContainerService/terway/plugin/driver/utils"
	"github.com/AliyunContainerService/terway/types"
)

// writeCNIConfig switches VLAN ownership only on a drained node. The same lock
// as CNI ADD/DEL prevents a new veth from appearing during inspection/cleanup.
func writeCNIConfig(path, out string) error {
	c, err := gabs.ParseJSON([]byte(out))
	if err != nil {
		return err
	}
	enabled := false
	linkType := driverTypes.PodLinkVeth
	for _, plugin := range c.Path("plugins").Children() {
		if plugin.Path("type").Data() == pluginTypeTerway {
			var conf driverTypes.CNIConf
			if err := json.Unmarshal(plugin.Bytes(), &conf); err != nil {
				return err
			}
			if err := conf.ValidatePodLink(); err != nil {
				return err
			}
			linkType = conf.LinkType()
			enabled = conf.CiliumDatapath()
		}
	}
	store := nodecap.NewFileNodeCapabilities(nodeCapabilitiesFile)
	if err := store.Load(); err != nil {
		return err
	}
	previous := store.Get(nodecap.NodeCapabilityCiliumDatapath) == True
	previousLinkType := store.Get(nodecap.NodeCapabilityPodLinkType)
	if previousLinkType == "" {
		previousLinkType = driverTypes.PodLinkVeth
	}
	if !enabled && !previous && linkType == driverTypes.PodLinkVeth && previousLinkType == driverTypes.PodLinkVeth {
		return os.WriteFile(path, []byte(out), 0644)
	}
	if store.Get(nodecap.NodeCapabilityExclusiveENI) == string(types.ExclusiveENIOnly) {
		// nodeconfig retains its existing ENI-only rewrite. Ignore the shared
		// node's VLAN opt-in on exclusive nodes before inspecting TC state.
		for _, plugin := range c.Path("plugins").Children() {
			if plugin.Path("type").Data() == pluginTypeTerway {
				_ = plugin.Delete("pod_link_type")
				_, _ = plugin.Set(driverTypes.VlanStripTypeFilter, "vlan_strip_type")
			}
			if plugin.Path("type").Data() == pluginTypeCilium {
				_ = plugin.Delete("terway-datapath")
			}
		}
		return os.WriteFile(path, []byte(c.StringIndent("", "  ")), 0644)
	}
	if enabled && !previous && store.Get(nodecap.NodeCapabilityDataPath) == dataPathIPvlan {
		return fmt.Errorf("migrate the node from ipvlan to veth before enabling Cilium datapath")
	}
	lock, err := utils.GrabFileLock("/var/run/eni/terway_cni.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	links, err := netlink.LinkList()
	if err != nil {
		return err
	}
	if err := preparePodLinkType(linkType, previousLinkType, links); err != nil {
		return err
	}
	if err := prepareVLANOwnership(enabled, previous, links); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out), 0644)
}

func prepareVLANOwnership(enabled, previous bool, links []netlink.Link) error {
	var filters []netlink.Filter
	var workloads []string
	for _, link := range links {
		if isWorkloadPeer(link) {
			workloads = append(workloads, link.Attrs().Name)
		}
		if enabled && link.Type() == "device" {
			legacy, err := utils.LegacyVLANFilters(link)
			if err != nil {
				return err
			}
			filters = append(filters, legacy...)
		}
	}
	if len(workloads) > 0 && (enabled != previous || len(filters) > 0) {
		return fmt.Errorf("drain all Terway workload pods before switching VLAN handling or cleaning legacy VLAN TC filters (remaining veths: %s)", strings.Join(workloads, ", "))
	}
	return utils.RemoveLegacyVLANFilters(context.Background(), filters)
}

func isWorkloadPeer(link netlink.Link) bool {
	return (link.Type() == "veth" || link.Type() == "netkit") && strings.HasPrefix(link.Attrs().Name, "cali")
}

func preparePodLinkType(requested, previous string, links []netlink.Link) error {
	for _, link := range links {
		if !isWorkloadPeer(link) {
			continue
		}
		if requested != previous || link.Type() != requested {
			return fmt.Errorf("drain all Terway workload pods before changing pod_link_type (remaining %s: %s)", link.Type(), link.Attrs().Name)
		}
	}
	return nil
}

// Exclusive-node rewriting must run before probing netkit. Fresh exclusive
// nodes may receive a shared-node ConfigMap without ever using netkit.
func validateNetkitNode(_ *cobra.Command, _ []string) error {
	store := nodecap.NewFileNodeCapabilities(nodeCapabilitiesFile)
	if err := store.Load(); err != nil {
		return err
	}
	return validateNetkitCapability(store.Get(nodecap.NodeCapabilityPodLinkType), netkit.Probe)
}

func validateNetkitCapability(linkType string, probe func() error) error {
	if linkType != driverTypes.PodLinkNetkit {
		return nil
	}
	if err := probe(); err != nil {
		return fmt.Errorf("netkit capability probe: %w", err)
	}
	return nil
}
