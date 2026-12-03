# Netkit with Terway and Cilium

Terway can create L3 netkit pairs instead of veth pairs for shared ENI
allocations (including prefix allocations). This is a node-level opt-in. The
Cilium agent runs in netkit mode and attaches the endpoint programs; Terway
retains IPAM, ENI selection, addresses and policy routing. The default remains
veth. L2 netkit, exclusive ENI/VF and RDMA allocations are not supported by this
opt-in.

## Requirements

Use a policy image containing the Terway netkit chaining and trunk datapath
patches, together with the corresponding Terway CNI. Changing the policy image
alone does not enable netkit.

The kernel must support netkit, BPF netkit attachment, TCX and netkit scrub
attributes. Kernel version alone is insufficient because vendor kernels may
backport features. Initialization creates a temporary pair in an isolated
network namespace and checks scrub support. Cilium additionally checks BPF
attachment and host-routing prerequisites; unsupported nodes fail explicitly
instead of falling back to veth.

Netkit requires BPF host routing and kube-proxy replacement. Terway enables
`--datapath-mode=netkit`, TCX, KPR and socket LB for this opt-in, disables legacy
host routing and BPF TPROXY, and mounts the cgroup v2 hierarchy used by socket LB.
The independently persisted KPR feature-gate setting is unchanged. Account for
this node-local Service implementation change when validating a rollout.
Masquerading stays disabled as in the existing Terway Cilium configuration.
The native, unencrypted routing restrictions of the trunk DP mode still apply.
Do not override these managed settings through `cilium_args`.

Bandwidth uses Cilium EDT rather than legacy TC shaping. The generated
configuration requires EDT support. Existing MTU, NetworkPolicy, IPAM,
trunk-allocation and network-priority configuration remains independent.

## Configuration and migration

First validate veth + Cilium DP on the target hardware. Cordon and fully drain
the test node before changing the workload device, including non-host-network
DaemonSet Pods. Set the following fields on the Terway plugin in that node's
CNI configuration source:

```json
{
  "eniip_virtual_type": "datapathv2",
  "vlan_strip_type": "cilium",
  "pod_link_type": "netkit"
}
```

With Helm, use:

```yaml
terway:
  daemonMode: ENIMultiIP
  enableDatapathV2: true
  vlanStripType: cilium
  podLinkType: netkit
```

Keep the deployment's existing configuration for addresses, trunk allocation,
policy, MTU and host stack CIDRs. Restart Terway on the drained node, confirm
that the policy agent is ready in netkit mode, then recreate test Pods. A mode
change is rejected while any `cali*` veth or netkit workload peers remain. A
normal restart in the same mode is allowed. Exclusive ENI-only nodes retain
their existing configuration and do not probe or enable netkit.

Rollback also requires a fully drained node. Set `pod_link_type` to `veth` or
remove it, restart Terway, and recreate Pods. Keeping `vlan_strip_type=cilium`
returns to veth + DP; changing VLAN ownership requires the same drain procedure
as described in [the trunk DP guide](cilium-trunk-datapath.md).

## Packet and interface behavior

The host owns the primary netkit device; the peer is moved into the Pod network
namespace. The primary defaults to forwarding and the peer to blackholing, so
Pod egress is blocked until Cilium attaches its program. Terway checks kernel
attributes, including policies, scrub mode and peer indices, and obtains buffer
headroom/tailroom from the running Cilium agent before creating the pair.

L3 netkit has no MAC address or ARP. Container default and extra routes point
directly to the device, without a gateway neighbour entry. Multi-interface Pods
retain separate source/interface routing tables. Parent ENI routes and gateways
continue to use the existing Terway routing logic. Failed setup removes the pair
and completed netkit interfaces. Host-side pair teardown uses the peer name;
removing the Pod network namespace also removes its netkit pair.

The VLAN boundary remains per interface: **only trunk member allocations** get
the `terway-trunk-datapath` alias and Cilium VLAN/parent binding. Ordinary shared
ENI allocations use netkit on an opted-in node but do not acquire a VLAN binding
or issue additional DP backend queries. Parent hooks may see their packets;
unmatched packets continue without VLAN pop/push. Single- and multi-interface
trunk Pods are supported by the Cilium chainer.

## Validation

Check the generated configuration, agent arguments and both ends' `ip -d link`
output. Confirm L3 netkit mode, primary/peer roles and the expected scrub and
fallback policies. Check container addresses, direct default/extra routes and
per-interface source routing; L3 devices should have no permanent ARP entries.

Test ordinary shared IP, prefix and trunk Pods on IPv4 and dual-stack nodes,
including same/cross-node traffic, DNS, Services/HostPort and NetworkPolicy.
For trunk traffic verify that legacy VLAN TC rules are absent, only trunk
endpoints have DP bindings, and pop/push counters increase without DP errors.
Exercise multi-interface traffic, failed ADD, repeated DEL, IP reuse and both
Terway/policy restarts. Test migration and rollback on drained nodes. Run the
project's Linux `make test` in addition to actual target-node e2e tests.
