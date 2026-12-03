package types

import (
	"fmt"
	"net"
	"strings"

	"github.com/AliyunContainerService/terway/plugin/terway/cni"
	terwayTypes "github.com/AliyunContainerService/terway/types"

	cniTypes "github.com/containernetworking/cni/pkg/types"
)

// TerwayTrunkDatapathAlias marks a host peer whose trunk VLAN actions are
// delegated to Cilium. The chainer reads the alias from its existing link lookup.
const TerwayTrunkDatapathAlias = "terway-trunk-datapath"

// CNIConf is the cni network config
type CNIConf struct {
	cniTypes.NetConf

	// HostVethPrefix is the veth for container prefix on host
	HostVethPrefix string `json:"veth_prefix"`

	// eniIPVirtualType is the ipvlan for container
	ENIIPVirtualType string `json:"eniip_virtual_type"`

	// PodLinkType selects the workload device independently of the routing datapath.
	PodLinkType string `json:"pod_link_type,omitempty"`

	// HostStackCIDRs is a list of CIDRs, all traffic targeting these CIDRs will be redirected to host network stack
	HostStackCIDRs []string `json:"host_stack_cidrs"`

	DisableHostPeer bool `yaml:"disable_host_peer" json:"disable_host_peer"` // disable create peer for host and container. This will also disable ability for service

	VlanStripType VlanStripType `yaml:"vlan_strip_type" json:"vlan_strip_type"` // used in multi ip mode, how datapath config vlan

	// MTU is container and ENI network interface MTU
	MTU int `json:"mtu"`

	// RuntimeConfig represents the options to be passed in by the runtime.
	RuntimeConfig cni.RuntimeConfig `json:"runtimeConfig"`

	BandwidthMode string `json:"bandwidth_mode"`

	// EnableNetworkPriority by enable priority control, eni qdisc is replaced with tc_prio
	EnableNetworkPriority bool `json:"enable_network_priority"`

	// Debug
	Debug bool `json:"debug"`

	// SymmetricRoutingConfig contains configuration for symmetric routing
	SymmetricRoutingConfig *SymmetricRoutingConfig `json:"symmetric_routing_config,omitempty"`
}

// SymmetricRoutingConfig contains configuration for symmetric routing
type SymmetricRoutingConfig struct {
	// Interface is the interface name used for symmetric routing
	Interface string `json:"interface,omitempty"`
	// Mark is the fwmark value used for symmetric routing
	Mark int `json:"mark,omitempty"`
	// Mask is the fwmark mask value used for symmetric routing
	Mask int `json:"mask,omitempty"`
	// TableID is the routing table ID used for symmetric routing
	TableID int `json:"table_id,omitempty"`
	// RulePriority is the priority of the ip rule
	RulePriority int `json:"rule_priority,omitempty"`
	// Comment is the comment for iptables rules
	Comment string `json:"comment,omitempty"`
	// Backend specifies the firewall backend to use: "iptables" or "nftables"
	// Default is "iptables"
	Backend string `json:"backend,omitempty"`
}

func (n *CNIConf) IPVlan() bool {
	return strings.ToLower(n.ENIIPVirtualType) == "ipvlan"
}

// VlanStripType how datapath handle vlan
type VlanStripType string

// how datapath handle vlan
const (
	VlanStripTypeFilter = "filter"
	VlanStripTypeVlan   = "vlan"
	VlanStripTypeCilium = "cilium"
)

// CiliumDatapath delegates VLAN handling to the built-in Cilium datapath plugin.
func (n *CNIConf) CiliumDatapath() bool {
	return n.VlanStripType == VlanStripTypeCilium
}

const (
	PodLinkVeth   = "veth"
	PodLinkNetkit = "netkit"
)

// LinkType preserves the veth default for existing configurations.
func (n *CNIConf) LinkType() string {
	if n.PodLinkType == "" {
		return PodLinkVeth
	}
	return n.PodLinkType
}

// ValidatePodLink rejects unsupported combinations before allocating a device.
func (n *CNIConf) ValidatePodLink() error {
	switch n.LinkType() {
	case PodLinkVeth:
		return nil
	case PodLinkNetkit:
		if n.ENIIPVirtualType != "datapathv2" || !n.CiliumDatapath() || n.DisableHostPeer {
			return fmt.Errorf("pod_link_type=netkit requires datapathv2, vlan_strip_type=cilium and a host peer")
		}
		return nil
	default:
		return fmt.Errorf("unsupported pod_link_type %q", n.PodLinkType)
	}
}

type DataPath int

// datapath terway supported
const (
	VPCRoute DataPath = iota
	PolicyRoute
	IPVlan
	ExclusiveENI
	Vlan
)

// K8SArgs is cni args of kubernetes
type K8SArgs struct {
	cniTypes.CommonArgs
	IP                         net.IP
	K8S_POD_NAME               cniTypes.UnmarshallableString // nolint
	K8S_POD_NAMESPACE          cniTypes.UnmarshallableString // nolint
	K8S_POD_INFRA_CONTAINER_ID cniTypes.UnmarshallableString // nolint
}

type RecordPodEvent func(msg string)

type SetupConfig struct {
	DP          DataPath
	PodLinkType string

	HostVETHName string

	ContainerIfName string
	ContainerIPNet  *terwayTypes.IPNetSet
	GatewayIP       *terwayTypes.IPSet
	MTU             int
	ENIIndex        int
	ERDMA           bool
	ENIGatewayIP    *terwayTypes.IPSet

	// disable create peer for exclusiveENI
	DisableCreatePeer bool

	// StripVlan or use vlan
	StripVlan bool
	Vid       int
	// CiliumDatapath changes VLAN handling only; StripVlan still describes the trunk.
	CiliumDatapath bool

	DefaultRoute bool
	MultiNetwork bool

	// add extra route in container
	ExtraRoutes []cniTypes.Route

	ServiceCIDR *terwayTypes.IPNetSet
	HostIPSet   *terwayTypes.IPNetSet
	// ipvlan
	HostStackCIDRs []*net.IPNet

	BandwidthMode string
	Ingress       uint64
	Egress        uint64

	EnableNetworkPriority bool
	NetworkPriority       uint32

	RuntimeConfig cni.RuntimeConfig

	// for windows
	AssistantContainerIPNet *terwayTypes.IPNetSet
	AssistantGatewayIP      *terwayTypes.IPSet
}

type TeardownCfg struct {
	DP DataPath

	HostVETHName string

	ENIIndex int

	ContainerIfName string
	ContainerIPNet  *terwayTypes.IPNetSet

	ServiceCIDR *terwayTypes.IPNetSet

	EnableNetworkPriority bool
}

const (
	BandwidthModeEDT = "edt"
	BandwidthModeTC  = "tc"
)
