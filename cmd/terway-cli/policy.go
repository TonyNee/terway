package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/Jeffail/gabs/v2"
	"github.com/samber/lo"
	"github.com/spf13/cobra"
	ctrl "sigs.k8s.io/controller-runtime/pkg/manager/signals"

	"github.com/AliyunContainerService/terway/pkg/utils/nodecap"
	driverTypes "github.com/AliyunContainerService/terway/plugin/driver/types"
	"github.com/AliyunContainerService/terway/types"
)

var readFunc func(name string) ([]byte, error)

type PolicyConfig struct {
	Datapath             string
	EnableNetworkPolicy  bool
	PolicyProvider       string
	ExclusiveENI         bool
	HealthCheckPort      string
	IPv6                 bool
	InClusterLoadBalance bool
	HasCiliumChainer     bool
	EnableKPR            bool
	CiliumDatapath       bool
	PodLinkType          string
}

type CNIConfig struct {
	HubbleEnabled       string `json:"cilium_enable_hubble,omitempty"`
	HubbleMetrics       string `json:"cilium_hubble_metrics,omitempty"`
	HubbleListenAddress string `json:"cilium_hubble_listen_address,omitempty"`
	HubbleMetricServer  string `json:"cilium_hubble_metrics_server,omitempty"`
	CiliumExtraArgs     string `json:"cilium_args,omitempty"` // legacy way. should move to config map

	HostStackCIDRs []string `json:"host_stack_cidrs,omitempty"`
}

var policyCmd = &cobra.Command{
	Use:          "policy",
	SilenceUsage: true,
	Run: func(cmd *cobra.Command, args []string) {
		readFunc = os.ReadFile

		err := initPolicy(cmd, args)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "failed to init policy: %v\n", err)
			os.Exit(1)
		}
	},
}

func getPolicyConfig(capFilePath string) (*PolicyConfig, error) {
	cfg := &PolicyConfig{}

	_, err := os.Stat(capFilePath)
	if err != nil {
		// file must exist
		return nil, err
	}

	store := nodecap.NewFileNodeCapabilities(capFilePath)
	err = store.Load()
	if err != nil {
		return nil, err
	}

	if store.Get(nodecap.NodeCapabilityIPv6) == True {
		cfg.IPv6 = true
	}

	if store.Get(nodecap.NodeCapabilityExclusiveENI) == string(types.ExclusiveENIOnly) {
		cfg.ExclusiveENI = true
	}
	cfg.Datapath = store.Get(nodecap.NodeCapabilityDataPath)
	cfg.PolicyProvider = store.Get(nodecap.NodeCapabilityNetworkPolicyProvider)
	cfg.HasCiliumChainer = store.Get(nodecap.NodeCapabilityHasCiliumChainer) == True
	cfg.EnableKPR = store.Get(nodecap.NodeCapabilityKubeProxyReplacement) == True
	cfg.CiliumDatapath = store.Get(nodecap.NodeCapabilityCiliumDatapath) == True
	if cfg.CiliumDatapath && (cfg.ExclusiveENI || cfg.Datapath != dataPathV2 || !cfg.HasCiliumChainer) {
		return nil, fmt.Errorf("cilium datapath requires datapathv2 shared ENI and cilium-cni")
	}

	cfg.PodLinkType = store.Get(nodecap.NodeCapabilityPodLinkType)
	if cfg.PodLinkType == driverTypes.PodLinkNetkit {
		if !cfg.CiliumDatapath || cfg.Datapath != dataPathV2 || cfg.ExclusiveENI || !cfg.HasCiliumChainer {
			return nil, fmt.Errorf("netkit requires shared ENI datapathv2, Cilium datapath and cilium-cni")
		}
		// BPF host routing requires KPR. This applies only to the explicit netkit
		// opt-in; leave the persisted KPR feature-gate value unchanged.
		cfg.EnableKPR = true
	} else if cfg.PodLinkType != "" && cfg.PodLinkType != driverTypes.PodLinkVeth {
		return nil, fmt.Errorf("unsupported pod link type %q", cfg.PodLinkType)
	}
	cfg.HealthCheckPort = os.Getenv("FELIX_HEALTHPORT")
	if cfg.HealthCheckPort == "" {
		cfg.HealthCheckPort = "9099"
	}

	cm, err := getAllConfig(eniConfBasePath)
	if err != nil {
		return nil, err
	}
	cfg.EnableNetworkPolicy = cm.enableNetworkPolicy
	cfg.InClusterLoadBalance = cm.enableInClusterLB

	return cfg, nil
}

func initPolicy(cmd *cobra.Command, args []string) error {
	cfg, err := getPolicyConfig("/var-run-eni/node_capabilities")
	if err != nil {
		return err
	}
	if cfg.ExclusiveENI {
		return runExclusiveENI(cfg)
	}

	switch cfg.Datapath {
	case dataPathDefault, dataPathVeth:
		if cfg.PolicyProvider != NetworkPolicyProviderEBPF {
			if cfg.EnableNetworkPolicy {
				return runCalico(cfg)
			}
			err = cleanUPFelix()
			if err != nil {
				return err
			}
			return runHealthCheckServer(ctrl.SetupSignalHandler(), cfg)
		}
		if !cfg.HasCiliumChainer {
			return runHealthCheckServer(ctrl.SetupSignalHandler(), cfg)
		}
		fmt.Printf("enable ebpf provider, run cilium")
		fallthrough
	case dataPathIPvlan, dataPathV2:
		return runCilium(cfg)
	}

	return nil
}

func runExclusiveENI(cfg *PolicyConfig) error {
	// The eniOnly SNAT rule rewrites same-node Service traffic back to the node
	// address, so the node address must be resolvable. Fail hard rather than
	// install a source-less rule: a visible crash loop beats silent no-SNAT.
	nodeIPv4, nodeIPv6, err := resolveExclusiveNodeIP(true, cfg.IPv6)
	if err != nil {
		return fmt.Errorf("resolve node address for eni-only masquerade: %w", err)
	}
	if nodeIPv4 == "" {
		return fmt.Errorf("resolve node IPv4 for eni-only masquerade: address unavailable")
	}

	err = configENIOnlyMasq("iptables", nodeIPv4)
	if err != nil {
		return err
	}
	if cfg.IPv6 {
		if nodeIPv6 == "" {
			return fmt.Errorf("resolve node IPv6 for eni-only masquerade: address unavailable")
		}
		err = configENIOnlyMasq("ip6tables", nodeIPv6)
		if err != nil {
			return err
		}
	}

	return runHealthCheckServer(ctrl.SetupSignalHandler(), cfg)
}

func runCalico(cfg *PolicyConfig) error {
	args := []string{
		"calico-felix",
	}
	env := os.Environ()
	env = append(env,
		"FELIX_IPTABLESBACKEND=NFT",
		"FELIX_LOGSEVERITYSYS=none",
		"FELIX_LOGSEVERITYSCREEN=info",
		"CALICO_NETWORKING_BACKEND=none",
		"CLUSTER_TYPE=k8s,aliyun",
		"CALICO_DISABLE_FILE_LOGGING=true",
		"FELIX_DATASTORETYPE=kubernetes",
		"FELIX_FELIXHOSTNAME="+os.Getenv("NODENAME"),
		"FELIX_IPTABLESREFRESHINTERVAL=60",
		"FELIX_IPV6SUPPORT=true",
		"WAIT_FOR_DATASTORE=true",
		"NO_DEFAULT_POOLS=true",
		"FELIX_DEFAULTENDPOINTTOHOSTACTION=ACCEPT",
		"FELIX_HEALTHENABLED=true",
		"FELIX_LOGFILEPATH=/dev/null",
		"FELIX_BPFENABLED=false",
		"FELIX_XDPENABLED=false",
		"FELIX_BPFCONNECTTIMELOADBALANCINGENABLED=false",
		"FELIX_BPFKUBEPROXYIPTABLESCLEANUPENABLED=false",
		"FELIX_USAGEREPORTINGENABLED=false",
	)

	binary, err := exec.LookPath("calico-felix")
	if err != nil {
		return fmt.Errorf("calico-felix is not installed %w", err)
	}
	err = syscall.Exec(binary, args, env)
	return err
}

func runCilium(cfg *PolicyConfig) error {
	if !cfg.HasCiliumChainer {
		return fmt.Errorf("no cilium chainer is installed")
	}

	if cfg.PodLinkType == driverTypes.PodLinkNetkit && (cfg.Datapath != dataPathV2 || !cfg.CiliumDatapath || !cfg.EnableKPR || cfg.ExclusiveENI) {
		return fmt.Errorf("netkit requires datapathv2, Cilium datapath and kube-proxy replacement")
	}
	extraArgs, err := parsePolicyConfig()
	if err != nil {
		return err
	}

	args := []string{
		"cilium-agent",
		"--routing-mode=native",
		"--cni-chaining-mode=terway-chainer",
		"--enable-ipv4-masquerade=false",
		"--enable-ipv6-masquerade=false",
		"--disable-envoy-version-check=true",
		"--local-router-ipv4=169.254.10.1",
		"--local-router-ipv6=fe80:2400:3200:baba::1",
		"--enable-local-node-route=false",
		"--enable-endpoint-health-checking=false",
		"--enable-health-checking=false",
		"--enable-service-topology=true",
		"--k8s-heartbeat-timeout=0",
		"--install-iptables-rules=true",
		"--enable-l7-proxy=false",
		"--ipam=delegated-plugin",
		"--enable-bandwidth-manager=true",
		"--agent-health-port=" + cfg.HealthCheckPort,
		"--enable-tcx=false",
		"--enable-l2-announcements=false",
		"--enable-dynamic-config=false",
		"--enable-bgp-control-plane=false",
	}

	if cfg.PodLinkType == driverTypes.PodLinkNetkit {
		for i, arg := range args {
			if arg == "--enable-tcx=false" {
				args[i] = "--enable-tcx=true"
			}
		}
		args = append(args, "--enable-host-legacy-routing=false", "--enable-bpf-tproxy=false")
	}
	if cfg.EnableNetworkPolicy {
		args = append(args, "--enable-policy=default")
	} else {
		args = append(args, "--enable-policy=never")
		args = append(args, "--labels=k8s:io\\.kubernetes\\.pod\\.namespace")
	}

	switch cfg.Datapath {
	case dataPathIPvlan:
		return fmt.Errorf("ipvlan is not supported")
	case dataPathV2:
		mode := driverTypes.PodLinkVeth
		if cfg.PodLinkType == driverTypes.PodLinkNetkit {
			mode = driverTypes.PodLinkNetkit
		}
		args = append(args, "--datapath-mode="+mode)

		if cfg.EnableKPR {
			args = append(args, "--kube-proxy-replacement=true")
			args = append(args, "--bpf-lb-sock=true")
			args = append(args, "--bpf-lb-sock-hostns-only=true")
			args = append(args, "--enable-node-port=true")
			args = append(args, "--enable-host-port=true")
			args = append(args, "--enable-external-ips=true")
		} else {
			args = append(args, "--enable-health-check-nodeport=false")
		}
	}

	args = append(args, "--enable-endpoint-routes=true")
	args = append(args, "--enable-l2-neigh-discovery=false")

	if cfg.InClusterLoadBalance {
		args = append(args, "--enable-in-cluster-loadbalance=true")
	}

	args = append(args, extraArgs...)
	// This flag is owned by the generated CNI configuration. In particular, a
	// legacy cilium_args override must not enable only one half of the contract.
	for _, arg := range extraArgs {
		key := strings.SplitN(arg, "=", 2)[0]
		if key == "--enable-terway-datapath" {
			return fmt.Errorf("configure Cilium datapath using vlan_strip_type instead of cilium_args")
		}
		if cfg.PodLinkType == driverTypes.PodLinkNetkit {
			switch key {
			case "--enable-tcx", "--enable-host-legacy-routing", "--kube-proxy-replacement", "--enable-endpoint-routes", "--enable-ipv4-masquerade", "--enable-ipv6-masquerade", "--enable-bpf-tproxy", "--bpf-lb-sock", "--bpf-lb-sock-hostns-only", "--enable-bandwidth-manager", "--disable-per-package-lb":
				return fmt.Errorf("%s is managed by Terway in netkit mode", key)
			}
		}
		if cfg.CiliumDatapath && (key == "--datapath-mode" || key == "--routing-mode" || key == "--cni-chaining-mode") {
			return fmt.Errorf("%s is managed by Terway in Cilium datapath mode", key)
		}
	}
	if cfg.CiliumDatapath && cfg.Datapath != dataPathV2 {
		return fmt.Errorf("cilium datapath requires datapathv2")
	}
	args = append(args, "--enable-terway-datapath="+fmt.Sprint(cfg.CiliumDatapath))

	args, err = mutateCiliumArgs(args)
	if err != nil {
		return err
	}

	env := os.Environ()
	binary, err := exec.LookPath("cilium-agent")
	if err != nil {
		return fmt.Errorf("cilium-agent is not installed %w", err)
	}
	err = syscall.Exec(binary, args, env)
	return err
}

func parsePolicyConfig() ([]string, error) {
	cni, err := os.ReadFile(cniFilePath)
	if err != nil {
		return nil, err
	}

	cniJSON, err := gabs.ParseJSON(cni)
	if err != nil {
		return nil, err
	}

	return policyConfig(cniJSON)
}

func policyConfig(container *gabs.Container) ([]string, error) {
	var ciliumArgs []string
	for _, plugin := range container.Path("plugins").Children() {
		if plugin.Path("type").Data().(string) != pluginTypeTerway {
			continue
		}
		h := &CNIConfig{}

		err := json.Unmarshal(plugin.Bytes(), h)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal args: %w", err)
		}

		if h.HubbleEnabled == "true" {
			if h.HubbleMetrics == "" {
				h.HubbleMetrics = "drop"
			}
			if h.HubbleListenAddress == "" {
				h.HubbleListenAddress = ":4244"
			}
			if h.HubbleMetricServer == "" {
				h.HubbleMetricServer = ":9091"
			}
			ciliumArgs = append(ciliumArgs, []string{
				"--enable-hubble=true",
				"--hubble-disable-tls=true",
				"--hubble-metrics=" + h.HubbleMetrics,
				"--hubble-listen-address=" + h.HubbleListenAddress,
				"--hubble-metrics-server=" + h.HubbleMetricServer,
			}...)
		}

		for _, cidr := range h.HostStackCIDRs {
			_, err = netip.ParsePrefix(cidr)
			if err != nil {
				return nil, err
			}
		}

		if len(h.HostStackCIDRs) > 0 {
			ciliumArgs = append(ciliumArgs, "--terway-host-stack-cidr="+strings.Join(h.HostStackCIDRs, ","))
		} else {
			ciliumArgs = append(ciliumArgs, "--terway-host-stack-cidr=169.254.20.10/32")
		}

		// parse extra args
		ciliumArgs = append(ciliumArgs, extractArgs(h.CiliumExtraArgs)...)
	}

	var err error
	ciliumArgs = lo.Filter(ciliumArgs, func(item string, index int) bool {
		if strings.Contains(item, "disable-per-package-lb") {
			should, innerErr := shouldAppend()
			if innerErr != nil {
				err = innerErr
			}
			return should
		}
		return true
	})

	return ciliumArgs, err
}

func extractArgs(in string) []string {
	return lo.FilterMap(strings.Split(in, "--"), func(item string, index int) (string, bool) {
		if strings.TrimSpace(item) == "" {
			return "", false
		}
		return "--" + strings.TrimSpace(item), true
	})
}

func configENIOnlyMasq(ipt, nodeIP string) error {
	binary, err := exec.LookPath("bash")
	if err != nil {
		return fmt.Errorf("bash is not installed %w", err)
	}
	cmd := exec.Command(binary, "-cx", "source uninstall_policy.sh;masq_eni_only "+ipt+" "+nodeIP)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err = cmd.Run()
	if err != nil {
		return fmt.Errorf("eni only masq failed: %w", err)
	}
	return nil
}

func cleanUPFelix() error {
	binary, err := exec.LookPath("bash")
	if err != nil {
		return fmt.Errorf("bash is not installed %w", err)
	}
	cmd := exec.Command(binary, "-c", "source uninstall_policy.sh;cleanup_felix")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()
	return nil
}

func runHealthCheckServer(ctx context.Context, cfg *PolicyConfig) error {
	port := cfg.HealthCheckPort
	if port == "" {
		port = "9099"
	}
	addr := "127.0.0.1:" + port

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}
	defer ln.Close()

	fmt.Printf("Health check TCP server started on %s\n", addr)

	// Channel to signal server shutdown
	shutdownCh := make(chan struct{})

	// Graceful shutdown handler
	go func() {
		<-ctx.Done()
		fmt.Printf("Shutting down health check server...\n")
		ln.Close()
		close(shutdownCh)
	}()

	// Semaphore to limit concurrent connections
	const maxConcurrentConns = 100
	connSem := make(chan struct{}, maxConcurrentConns)

	for {
		conn, err := ln.Accept()
		if err != nil {
			// Check if we're shutting down
			select {
			case <-shutdownCh:
				fmt.Printf("Health check server stopped\n")
				return nil
			default:
			}

			// Handle network errors
			if ne, ok := err.(net.Error); ok {
				if ne.Timeout() {
					fmt.Fprintf(os.Stderr, "accept timeout: %v\n", err)
					continue
				}
			}

			// For other persistent errors, log and continue
			_, _ = fmt.Fprintf(os.Stderr, "accept error: %v, continuing...\n", err)
			time.Sleep(100 * time.Millisecond) // Brief pause to avoid busy loop
			continue
		}

		// Handle connection in goroutine with concurrency control
		go func(c net.Conn) {
			// Acquire semaphore
			connSem <- struct{}{}
			defer func() {
				<-connSem // Release semaphore
				c.Close()
			}()

			// Set connection timeout
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))

			// For health checks, we typically just need to accept the connection
			// and close it immediately to indicate the service is healthy

			_, _ = c.Write([]byte("OK\n"))
		}(conn)
	}
}

func mutateCiliumArgs(in []string) ([]string, error) {
	var err error
	hasLegacy := false

	args := lo.Filter(in, func(item string, index int) bool {
		if strings.Contains(item, "disable-per-package-lb") {
			var innerErr error
			hasLegacy, innerErr = shouldAppend()
			if innerErr != nil {
				err = innerErr
			}

			return hasLegacy
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if hasLegacy {
		args = lo.Filter(args, func(item string, index int) bool {
			return !strings.Contains(item, "datapath-mode=veth")
		})
	}

	return args, nil
}

// shouldAppend check whether disable-per-package-lb should be appended
func shouldAppend() (bool, error) {
	out, err := readFunc("/var/run/cilium/state/globals/node_config.h")
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return strings.Contains(string(out), "DISABLE_PER_PACKET_LB"), nil
}
