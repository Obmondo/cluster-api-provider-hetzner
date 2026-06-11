/*
Copyright 2022 The Kubernetes Authors.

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

package csr_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"net"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	clusterv1beta1 "sigs.k8s.io/cluster-api/api/core/v1beta1"

	"github.com/syself/cluster-api-provider-hetzner/pkg/csr"
)

var _ = Describe("Validate Kubelet CSR", func() {
	var cr *x509.CertificateRequest
	var name string
	var addresses []clusterv1beta1.MachineAddress
	BeforeEach(func() {
		name = "hcloud-testing-control-plane-vgnlc"
		addresses = []clusterv1beta1.MachineAddress{
			{
				Type:    clusterv1beta1.MachineExternalIP,
				Address: "195.201.236.66",
			},
		}
		bytes, err := base64.StdEncoding.DecodeString("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0KTUlJQlVUQ0IrQUlCQURCUU1SVXdFd1lEVlFRS0V3eHplWE4wWlcwNmJtOWtaWE14TnpBMUJnTlZCQU1UTG5ONQpjM1JsYlRwdWIyUmxPbWhqYkc5MVpDMTBaWE4wYVc1bkxXTnZiblJ5YjJ3dGNHeGhibVV0ZG1kdWJHTXdXVEFUCkJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVJrMmdPTkhyZi9keUxnd05qZXk5MWRJVHY0ai9tRDJDNTkKNkpzcGJuK3dydlR2eFBIWVBWUmJEZEZweGJodU81WnM2U3lGUUtJcjd2d2hJTjlYeTVhTm9FWXdSQVlKS29aSQpodmNOQVFrT01UY3dOVEF6QmdOVkhSRUVMREFxZ2lKb1kyeHZkV1F0ZEdWemRHbHVaeTFqYjI1MGNtOXNMWEJzCllXNWxMWFpuYm14amh3VER5ZXhDTUFvR0NDcUdTTTQ5QkFNQ0EwZ0FNRVVDSUg1bE9QNWZLYmV0eTlFRDI0VVkKWTdGb1N1eVJDYjFpNi9CRW14SGEvYjdtQWlFQWdlbEs4S0oyckJROUVMK0JHai9WTVNsc3BHVUdTRXlkMUthMQpISXVpU3NJPQotLS0tLUVORCBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0K")
		Expect(err).To(BeNil())
		block, _ := pem.Decode(bytes)
		cr, err = x509.ParseCertificateRequest(block.Bytes)
		Expect(err).To(BeNil())
	})

	It("should not fail", func() {
		Expect(csr.ValidateKubeletCSR(cr, name, addresses)).To(Succeed())
	})
})

// generateKubeletCSR builds a fresh kubelet-serving CSR carrying the given
// SANs, signed with an ephemeral EC key. We generate at runtime (rather than
// hard-coding a base64 blob) so each spec can craft arbitrary SAN IPs —
// e.g. a vSwitch IP that lives only on Node.status.addresses, not in the
// HetznerBareMetalHost HardwareDetails snapshot.
func generateKubeletCSR(machineName string, ips []string) *x509.CertificateRequest {
	GinkgoHelper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())

	tpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "system:node:" + machineName,
			Organization: []string{"system:nodes"},
		},
		DNSNames: []string{machineName},
	}
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		Expect(parsed).NotTo(BeNil(), "test setup: invalid IP %q", ip)
		tpl.IPAddresses = append(tpl.IPAddresses, parsed)
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, priv)
	Expect(err).NotTo(HaveOccurred())
	parsed, err := x509.ParseCertificateRequest(der)
	Expect(err).NotTo(HaveOccurred())
	return parsed
}

// These specs exercise the bug behind
// syself/cluster-api-provider-hetzner#2095: a vSwitch (or any
// post-inspection) IP that lives only on Node.status.addresses — not in the
// HetznerBareMetalHost HardwareDetails snapshot — must be accepted once the
// controller merges Node addresses into the allow-list, and must still be
// denied when neither source advertises it.
var _ = Describe("Validate Kubelet CSR with merged Node addresses", func() {
	const machineName = "bm-acme-cluster-1234567"

	// Primary NIC IP captured by the rescue-OS inspector and persisted on
	// HetznerBareMetalHost.Spec.Status.HardwareDetails.NIC. This is what the
	// existing allow-list seed contains.
	hardwareIP := clusterv1beta1.MachineAddress{
		Type:    clusterv1beta1.MachineInternalIP,
		Address: "1.2.3.4",
	}
	// vSwitch sub-interface brought up by the operator's preKubeadm step,
	// after HetznerBareMetalHost inspection. kubelet advertises this on the
	// Node via --node-ip and the CSR's SAN, but it never makes it into the
	// HardwareDetails snapshot.
	vswitchIP := clusterv1beta1.MachineAddress{
		Type:    clusterv1beta1.MachineInternalIP,
		Address: "10.0.1.2",
	}

	It("approves a CSR whose vSwitch SAN is supplied by Node.status.addresses", func() {
		cr := generateKubeletCSR(machineName, []string{"10.0.1.2"})
		// Caller (the controller) has merged hardwareIP + the Node's
		// addresses (which include both the public IP and the vSwitch IP).
		merged := []clusterv1beta1.MachineAddress{
			hardwareIP,
			{Type: clusterv1beta1.MachineExternalIP, Address: "1.2.3.4"},
			vswitchIP,
		}
		Expect(csr.ValidateKubeletCSR(cr, machineName, merged)).To(Succeed())
	})

	It("denies a CSR whose SAN is in neither HardwareDetails nor Node.status.addresses", func() {
		cr := generateKubeletCSR(machineName, []string{"10.0.1.3"})
		merged := []clusterv1beta1.MachineAddress{hardwareIP, vswitchIP}
		err := csr.ValidateKubeletCSR(cr, machineName, merged)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring(`the IP address "10.0.1.3" is not allowed`))
	})

	It("falls back to the HardwareDetails-only allow-list when the Node has no addresses yet", func() {
		// Race during bootstrap: kubelet submits its serving CSR before the
		// Node object is registered, so the controller passes only the
		// Machine-level slice through. SAN matches a hardware IP, so it
		// must still be accepted.
		cr := generateKubeletCSR(machineName, []string{"1.2.3.4"})
		Expect(csr.ValidateKubeletCSR(cr, machineName, []clusterv1beta1.MachineAddress{hardwareIP})).To(Succeed())
	})

	It("still denies vSwitch SANs when the Node merge yielded nothing (pre-fix behaviour)", func() {
		// Pre-merge behaviour: only HardwareDetails — vSwitch IP is denied.
		// This guards against a regression where the merge silently widens
		// the allow-list more than intended.
		cr := generateKubeletCSR(machineName, []string{"10.0.1.2"})
		err := csr.ValidateKubeletCSR(cr, machineName, []clusterv1beta1.MachineAddress{hardwareIP})
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring(`the IP address "10.0.1.2" is not allowed`))
	})
})
