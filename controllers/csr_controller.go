/*
Copyright 2021 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controllers

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"
	clusterv1beta1 "sigs.k8s.io/cluster-api/api/core/v1beta1"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/cluster-api/util/predicates"
	"sigs.k8s.io/cluster-api/util/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	infrav1 "github.com/syself/cluster-api-provider-hetzner/api/v1beta1"
	"github.com/syself/cluster-api-provider-hetzner/pkg/csr"
)

// ManagementCluster defines an interface.
type ManagementCluster interface {
	client.Client
	Namespace() string
}

// GuestCSRReconciler reconciles a CSR object.
type GuestCSRReconciler struct {
	client.Client
	WatchFilterValue string
	clientSet        *kubernetes.Clientset
	mCluster         ManagementCluster
	clusterName      string
}

const nodePrefix = "system:node:"

//+kubebuilder:rbac:groups=certificates.k8s.io,resources=certificatesigningrequests,verbs=get;list;watch
//+kubebuilder:rbac:groups=certificates.k8s.io,resources=certificatesigningrequests/approval,verbs=update
//+kubebuilder:rbac:groups=certificates.k8s.io,resources=signers,verbs=approve,resourceNames=kubernetes.io/kubelet-serving
//+kubebuilder:rbac:groups=infrastructure.cluster.x-k8s.io,resources=hcloudmachines,verbs=get;list;watch;create;update;patch;delete

// Reconcile manages the lifecycle of a CSR object.
func (r *GuestCSRReconciler) Reconcile(ctx context.Context, req reconcile.Request) (_ reconcile.Result, reterr error) {
	log := ctrl.LoggerFrom(ctx)

	// Fetch the CertificateSigningRequest instance.
	certificateSigningRequest := &certificatesv1.CertificateSigningRequest{}
	err := r.Get(ctx, req.NamespacedName, certificateSigningRequest)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("failed to get CSR: %w", err)
	}

	// skip CSR that have already been decided
	if len(certificateSigningRequest.Status.Conditions) > 0 {
		return reconcile.Result{}, nil
	}

	log = log.WithValues("CertificateSigningRequest", klog.KObj(certificateSigningRequest))

	// skip CSR from non-nodes
	if !isCSRFromNode(certificateSigningRequest) {
		return reconcile.Result{}, nil
	}

	condition := certificatesv1.CertificateSigningRequestCondition{
		LastUpdateTime: metav1.Time{Time: time.Now()},
	}

	isTooOld := certificateSigningRequest.CreationTimestamp.Before(&metav1.Time{Time: time.Now().Add(-1 * time.Hour)})
	if isTooOld {
		condition.Type = certificatesv1.CertificateDenied
		condition.Reason = "CSRTooOld"
		condition.Status = "True"
		condition.Message = "csr ist too old"
	} else {
		// get machine addresses from corresponding machine
		machineAddresses, isHCloudMachine, err := r.getMachineAddresses(ctx, certificateSigningRequest)
		if errors.Is(err, errNoHetznerBareMetalMachineByProviderIDFound) {
			log.Info(fmt.Sprintf("ProviderID not set yet. The hbmm seems to be in 'ensure-provision'. Retrying. %s",
				err.Error()))
			return reconcile.Result{RequeueAfter: 5 * time.Second}, nil
		}
		if err != nil {
			log.Error(err, "could not find an associated bm machine or hcloud machine",
				"userName", certificateSigningRequest.Spec.Username)
			return reconcile.Result{RequeueAfter: 20 * time.Second}, nil
		}

		machineName := machineNameFromCSR(certificateSigningRequest, isHCloudMachine)
		machineRef := klog.KRef(r.mCluster.Namespace(), machineName)

		if isHCloudMachine {
			log = log.WithValues("HCloudMachine", machineRef)
		} else {
			log = log.WithValues("HetznerBareMetalMachine", machineRef)
		}

		ctx = ctrl.LoggerInto(ctx, log)

		csrRequest, err := getx509CSR(certificateSigningRequest)
		if err != nil {
			record.Warnf(
				certificateSigningRequest,
				"CSRParsingError",
				"Error parsing CertificateSigningRequest %s: %s",
				req.Name,
				err,
			)
			return reconcile.Result{}, err
		}

		nameWithPrefix := machineNameWithPrefix(machineName, isHCloudMachine)

		// Merge the workload-cluster Node's status.addresses into the
		// allow-list. The Machine-level allow-list above is derived from
		// the HetznerBareMetalHost HardwareDetails NIC snapshot taken at
		// rescue-OS inspection time, before the operator's preKubeadm step
		// brings up vSwitch sub-interfaces (or any other NIC added after
		// inspection). kubelet (and CCM, in external-cloud-provider setups)
		// advertises every IP it intends to serve on via the Node's
		// status.addresses; merging those ensures kubelet-serving CSRs whose
		// SANs cover post-provision IPs (vSwitch sub-interfaces, additional
		// public IPs, ...) are not denied. The lookup is best-effort: if the
		// Node is not yet registered, we fall back to the Machine-derived
		// allow-list and behave as before.
		machineAddresses = appendNodeAddresses(ctx, r.Client, nameWithPrefix, machineAddresses)

		if err := csr.ValidateKubeletCSR(csrRequest, nameWithPrefix, machineAddresses); err != nil {
			condition.Type = certificatesv1.CertificateDenied
			condition.Reason = "CSRValidationFailed"
			condition.Status = "True"
			condition.Message = fmt.Sprintf("Validation by cluster-api-provider-hetzner failed: %s", err)
			record.Warnf(certificateSigningRequest, condition.Reason, "failed to validate kubelet csr: %s", err.Error())
		} else {
			condition.Type = certificatesv1.CertificateApproved
			condition.Reason = "CSRValidationSucceed"
			condition.Status = "True"
			condition.Message = "Validation by cluster-api-provider-hetzner was successful"
		}
	}

	certificateSigningRequest.Status.Conditions = append(
		certificateSigningRequest.Status.Conditions,
		condition,
	)

	if _, err := r.clientSet.CertificatesV1().CertificateSigningRequests().UpdateApproval(
		ctx,
		certificateSigningRequest.Name,
		certificateSigningRequest,
		metav1.UpdateOptions{},
	); err != nil {
		record.Warnf(certificateSigningRequest, "ApprovalFailed", "approval of csr failed: %s", err.Error())
		return reconcile.Result{}, fmt.Errorf("updating approval of csr failed. userName %q: %w",
			certificateSigningRequest.Spec.Username, err)
	}

	record.Eventf(certificateSigningRequest, "CSRApproved", "approved csr for %q", certificateSigningRequest.Spec.Username)
	return reconcile.Result{}, nil
}

func isCSRFromNode(certificateSigningRequest *certificatesv1.CertificateSigningRequest) bool {
	return strings.HasPrefix(certificateSigningRequest.Spec.Username, nodePrefix)
}

func hcloudMachineNameFromCSR(certificateSigningRequest *certificatesv1.CertificateSigningRequest) string {
	return strings.TrimPrefix(certificateSigningRequest.Spec.Username, nodePrefix)
}

func bmMachineNameFromCSR(certificateSigningRequest *certificatesv1.CertificateSigningRequest) string {
	return strings.TrimPrefix(certificateSigningRequest.Spec.Username, nodePrefix+infrav1.BareMetalHostNamePrefix)
}

func machineNameFromCSR(certificateSigningRequest *certificatesv1.CertificateSigningRequest, isHCloudMachine bool) string {
	if isHCloudMachine {
		return hcloudMachineNameFromCSR(certificateSigningRequest)
	}
	return bmMachineNameFromCSR(certificateSigningRequest)
}

func machineNameWithPrefix(machineName string, isHCloudMachine bool) string {
	var hostNamePrefix string
	if !isHCloudMachine {
		hostNamePrefix = infrav1.BareMetalHostNamePrefix
	}
	return hostNamePrefix + machineName
}

var (
	constantBareMetalHostnameRegex                = regexp.MustCompile(`^bm-(\S*)-(\d+)$`)
	errNoHetznerBareMetalMachineByProviderIDFound = fmt.Errorf("no HetznerBaremetalMachine by ProviderID found")
)

func (r *GuestCSRReconciler) getMachineAddresses(
	ctx context.Context,
	certificateSigningRequest *certificatesv1.CertificateSigningRequest,
) (machineAddresses []clusterv1beta1.MachineAddress, isHCloudMachine bool, err error) {
	log := ctrl.LoggerFrom(ctx)

	_, serverID := getServerIDFromConstantHostname(ctx, certificateSigningRequest.Spec.Username, r.clusterName)
	if serverID != "" {
		// According the the regex this is BM server with ConstantHostname. Handle that fist,
		// no need to check for a HCloud server.

		hbmm, err := getHbmmWithConstantHostname(ctx, certificateSigningRequest.Spec.Username, r.clusterName, r.mCluster)
		if errors.Is(err, errNoHetznerBareMetalMachineByProviderIDFound) {
			// No machine found yet. Likely: Cloud-init has run, the kubelet has started. But machine is still in ensure-provisioned.
			// The providerID will be set soon.
			return nil, false, err
		}
		if err != nil {
			return nil, false, fmt.Errorf("getHbmmWithConstantHostname(%q) failed: %w", certificateSigningRequest.Spec.Username, err)
		}
		if hbmm != nil {
			log.Info(fmt.Sprintf("found hbmm for %s (ConstantHostname)", certificateSigningRequest.Spec.Username))
			return hbmm.Status.Addresses, false, nil
		}
		return nil, false, fmt.Errorf("getHbmmWithConstantHostname(%q) failed to get hbmm (should not happen)", certificateSigningRequest.Spec.Username)
	}

	// It could be both: A hcloud machine or a bm-machine without ConstantHostname.

	// Try to find matching HCloudMachine object.
	var hcloudMachine infrav1.HCloudMachine

	hcloudMachineName := types.NamespacedName{
		Namespace: r.mCluster.Namespace(),
		Name:      hcloudMachineNameFromCSR(certificateSigningRequest),
	}
	err = r.mCluster.Get(ctx, hcloudMachineName, &hcloudMachine)
	if err != nil {
		// Could not find HCloud machine. Try to find bare metal machine without ConstantHostname.

		var bmMachine infrav1.HetznerBareMetalMachine
		bmMachineName := types.NamespacedName{
			Namespace: r.mCluster.Namespace(),
			Name:      bmMachineNameFromCSR(certificateSigningRequest),
		}

		if err := r.mCluster.Get(ctx, bmMachineName, &bmMachine); err != nil {
			return nil, false, fmt.Errorf("failed to get hcloud (%s) or bare metal machine (%s): %w",
				hcloudMachineName.Name,
				bmMachineName.Name,
				err)
		}
		log.Info(fmt.Sprintf("found hbmm for %s (no ConstantHostname)", certificateSigningRequest.Spec.Username))
		return bmMachine.Status.Addresses, false, nil
	}
	log.Info(fmt.Sprintf("found hcloudmachine for %s", certificateSigningRequest.Spec.Username))
	return hcloudMachine.Status.Addresses, true, nil
}

// appendNodeAddresses looks up the workload-cluster Node by name and appends
// its NodeInternalIP / NodeExternalIP entries to the supplied allow-list,
// deduplicating by (type, address). The returned slice never drops an existing
// entry; on lookup failure (Node not yet registered, transient API error)
// the input is returned unchanged so validation continues to behave as it did
// before this merge was introduced. Lookup failures are logged at V(1) so an
// operator chasing a denial can correlate.
func appendNodeAddresses(
	ctx context.Context,
	workloadClient client.Client,
	nodeName string,
	addresses []clusterv1beta1.MachineAddress,
) []clusterv1beta1.MachineAddress {
	log := ctrl.LoggerFrom(ctx)

	if workloadClient == nil {
		log.V(1).Info("workload-cluster client not available; skipping Node.status.addresses merge", "node", nodeName)
		return addresses
	}

	var node corev1.Node
	if err := workloadClient.Get(ctx, types.NamespacedName{Name: nodeName}, &node); err != nil {
		// NotFound is the common case during bootstrap: kubelet submits its
		// serving CSR before the Node object is registered. Other errors
		// (transient API issues, RBAC misconfiguration) are non-fatal — the
		// pre-existing Machine-derived allow-list still applies.
		if apierrors.IsNotFound(err) {
			log.V(1).Info("Node not found while merging status.addresses into CSR allow-list", "node", nodeName)
			return addresses
		}
		log.V(1).Info("failed to get Node while merging status.addresses into CSR allow-list", "node", nodeName, "err", err.Error())
		return addresses
	}

	seen := make(map[string]struct{}, len(addresses))
	for _, a := range addresses {
		seen[machineAddressKey(a)] = struct{}{}
	}

	for _, na := range node.Status.Addresses {
		var t clusterv1beta1.MachineAddressType
		switch na.Type {
		case corev1.NodeInternalIP:
			t = clusterv1beta1.MachineInternalIP
		case corev1.NodeExternalIP:
			t = clusterv1beta1.MachineExternalIP
		default:
			continue
		}
		a := clusterv1beta1.MachineAddress{Type: t, Address: na.Address}
		key := machineAddressKey(a)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		addresses = append(addresses, a)
	}

	return addresses
}

func machineAddressKey(a clusterv1beta1.MachineAddress) string {
	return string(a.Type) + "|" + a.Address
}

func getx509CSR(certificateSigningRequest *certificatesv1.CertificateSigningRequest) (*x509.CertificateRequest, error) {
	csrBlock, _ := pem.Decode(certificateSigningRequest.Spec.Request)
	if csrBlock == nil {
		return nil, fmt.Errorf("failed to decode csr request")
	}
	csrRequest, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR to x509: %w", err)
	}
	return csrRequest, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *GuestCSRReconciler) SetupWithManager(ctx context.Context, mgr ctrl.Manager, options controller.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		WithOptions(options).
		For(&certificatesv1.CertificateSigningRequest{}).
		WithEventFilter(predicates.ResourceNotPausedAndHasFilterLabel(mgr.GetScheme(), ctrl.LoggerFrom(ctx), r.WatchFilterValue)).
		WithEventFilter(predicate.Funcs{
			DeleteFunc: func(_ event.DeleteEvent) bool {
				// We don't want to listen to delete events, as CSRs are deleted frequently without us having to do something
				return false
			},
			GenericFunc: func(_ event.GenericEvent) bool {
				// We don't want to listen to generic events, as CSRs are genericd frequently without us having to do something
				return false
			},
			UpdateFunc: func(_ event.UpdateEvent) bool {
				// We don't want to listen to Update events, as CSRs are Updated frequently without us having to do something
				return false
			},
		}).
		Complete(r)
}

func getServerIDFromConstantHostname(ctx context.Context, csrUsername string, clusterName string) (clusterFromCSR string, serverID string) {
	log := ctrl.LoggerFrom(ctx)
	// example csrUsername: system:node:bm-my-cluster-1234567
	matches := constantBareMetalHostnameRegex.FindStringSubmatch(strings.TrimPrefix(csrUsername, nodePrefix))
	if len(matches) != 3 {
		return "", ""
	}

	clusterFromCSR = matches[1]
	if clusterFromCSR != clusterName {
		log.V(1).Info("No constant baremetal hostname - mismatch of cluster found in csrUserName", "got", clusterFromCSR, "want", clusterName)
		return "", ""
	}
	return clusterFromCSR, matches[2]
}

func getHbmmWithConstantHostname(ctx context.Context, csrUsername string, clusterName string, mCluster ManagementCluster) (*infrav1.HetznerBareMetalMachine, error) {
	log := ctrl.LoggerFrom(ctx)

	clusterFromCSR, serverID := getServerIDFromConstantHostname(ctx, csrUsername, clusterName)
	legacyProviderID := "hcloud://bm-" + serverID
	providerID := "hrobot://" + serverID
	hList := &infrav1.HetznerBareMetalMachineList{}
	selector := labels.NewSelector()
	req, err := labels.NewRequirement(clusterv1.ClusterNameLabel, selection.Equals, []string{clusterFromCSR})
	if err != nil {
		return nil, fmt.Errorf("failed to create selector %s=%s. %w",
			clusterv1.ClusterNameLabel, clusterFromCSR, err)
	}

	selector.Add(*req)

	if err := mCluster.List(ctx, hList, &client.ListOptions{
		LabelSelector: selector,
		Namespace:     mCluster.Namespace(),
	}); err != nil {
		return nil, fmt.Errorf("failed to get HetznerBareMetalMachineList: %w", err)
	}

	var hbmm *infrav1.HetznerBareMetalMachine
	for i := range hList.Items {
		if hList.Items[i].Spec.ProviderID == nil {
			continue
		}
		if *hList.Items[i].Spec.ProviderID == providerID ||
			*hList.Items[i].Spec.ProviderID == legacyProviderID {
			hbmm = &hList.Items[i]
			break
		}
	}

	if hbmm == nil {
		return nil, fmt.Errorf("ProviderID: %q (or %q): %w", providerID, legacyProviderID, errNoHetznerBareMetalMachineByProviderIDFound)
	}

	log.Info("Found HetznerBareMetalMachine with constant hostname", "csr-username", csrUsername, "hetznerBareMetalMachine", hbmm.Name)
	return hbmm, nil
}
