/*
Copyright 2023 The Kubernetes Authors.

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
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clusterv1beta1 "sigs.k8s.io/cluster-api/api/core/v1beta1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func Test_isCSRFromNode(t *testing.T) {
	testIsCSRFromNode := []struct {
		name        string
		csrUserName string
		expectBool  bool
	}{
		{
			name:        "csr from node",
			csrUserName: "system:node:testnode",
			expectBool:  true,
		},
		{
			name:        "csr not from node",
			csrUserName: "system:object:otherobject",
			expectBool:  false,
		},
	}

	for _, tt := range testIsCSRFromNode {
		gotBool := isCSRFromNode(&certificatesv1.CertificateSigningRequest{
			Spec: certificatesv1.CertificateSigningRequestSpec{Username: tt.csrUserName},
		})
		if gotBool != tt.expectBool {
			t.Fatalf("Testcase %q: got %v, want %v", tt.name, gotBool, tt.expectBool)
		}
	}
}

func Test_hcloudMachineNameFromCSR(t *testing.T) {
	testHCloudMachineNameFromCSR := []struct {
		name                    string
		csrUserName             string
		expectHCloudMachineName string
	}{
		{
			name:                    "first hcloud machine name",
			csrUserName:             "system:node:testnode",
			expectHCloudMachineName: "testnode",
		},
		{
			name:                    "second hcloud machine name",
			csrUserName:             "system:node:otherobject",
			expectHCloudMachineName: "otherobject",
		},
	}

	for _, tt := range testHCloudMachineNameFromCSR {
		gotName := hcloudMachineNameFromCSR(&certificatesv1.CertificateSigningRequest{
			Spec: certificatesv1.CertificateSigningRequestSpec{Username: tt.csrUserName},
		})
		if gotName != tt.expectHCloudMachineName {
			t.Fatalf("Testcase %q: got %v, want %v", tt.name, gotName, tt.expectHCloudMachineName)
		}
	}
}

func Test_bmMachineNameFromCSR(t *testing.T) {
	testBMMachineNameFromCSR := []struct {
		name                string
		csrUserName         string
		expectBMMachineName string
	}{
		{
			name:                "first bm machine name",
			csrUserName:         "system:node:bm-testnode",
			expectBMMachineName: "testnode",
		},
		{
			name:                "second bm machine name",
			csrUserName:         "system:node:bm-otherobject",
			expectBMMachineName: "otherobject",
		},
	}

	for _, tt := range testBMMachineNameFromCSR {
		gotName := bmMachineNameFromCSR(&certificatesv1.CertificateSigningRequest{
			Spec: certificatesv1.CertificateSigningRequestSpec{Username: tt.csrUserName},
		})
		if gotName != tt.expectBMMachineName {
			t.Fatalf("Testcase %q: got %v, want %v", tt.name, gotName, tt.expectBMMachineName)
		}
	}
}

func Test_machineNameFromCSR(t *testing.T) {
	testMachineNameFromCSR := []struct {
		name              string
		csrUserName       string
		isHCloudMachine   bool
		expectMachineName string
	}{
		{
			name:              "first hcloud machine name",
			csrUserName:       "system:node:testnode",
			isHCloudMachine:   true,
			expectMachineName: "testnode",
		},
		{
			name:              "first bm machine name",
			csrUserName:       "system:node:bm-testnode",
			isHCloudMachine:   false,
			expectMachineName: "testnode",
		},
		{
			name:              "second hcloud machine name",
			csrUserName:       "system:node:otherobject",
			isHCloudMachine:   true,
			expectMachineName: "otherobject",
		},
		{
			name:              "second bm machine name",
			csrUserName:       "system:node:bm-otherobject",
			isHCloudMachine:   false,
			expectMachineName: "otherobject",
		},
	}

	for _, tt := range testMachineNameFromCSR {
		gotName := machineNameFromCSR(&certificatesv1.CertificateSigningRequest{
			Spec: certificatesv1.CertificateSigningRequestSpec{Username: tt.csrUserName},
		}, tt.isHCloudMachine)
		if gotName != tt.expectMachineName {
			t.Fatalf("Testcase %q: got %v, want %v", tt.name, gotName, tt.expectMachineName)
		}
	}
}

func Test_getx509CSR(t *testing.T) {
	testGetx509CSR := []struct {
		name        string
		csrRequest  []byte
		expectError bool
	}{
		{
			name:        "invalid request",
			csrRequest:  []byte("invalid request"),
			expectError: true,
		},
		{
			name: "correct request",
			csrRequest: []byte(`-----BEGIN CERTIFICATE REQUEST-----
MIIBODCB3gIBADBDMRUwEwYDVQQKEwxzeXN0ZW06bm9kZXMxKjAoBgNVBAMTIXN5
c3RlbTpub2RlOmJtLXRlc3RpbmctbWQtMS1tbGx3aDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABCqjw5YPkFiK2AHSxmdYTXIDAwl6YrOwixAHwl6W3sqcjt+C9xqG
lNcGj4PxuTr+VtSDa15FJyTT4gttEbOYhiigOTA3BgkqhkiG9w0BCQ4xKjAoMCYG
A1UdEQQfMB2CFWJtLXRlc3RpbmctbWQtMS1tbGx3aIcEiPNFpzAKBggqhkjOPQQD
AgNJADBGAiEAjMlzuDr3YddabxkKF5Wm/xZgmAN8IbZMoqP7vvrl0mkCIQDrda1J
+F6glIbLmASRT9ar3jcVLLcHjaqZFy6quhCSsQ==
-----END CERTIFICATE REQUEST-----`),
			expectError: false,
		},
	}

	for _, tt := range testGetx509CSR {
		_, gotError := getx509CSR(&certificatesv1.CertificateSigningRequest{
			Spec: certificatesv1.CertificateSigningRequestSpec{Request: tt.csrRequest},
		})
		if (gotError != nil) != tt.expectError {
			t.Fatalf("Testcase %q: got %v (%v), want %v.", tt.name, gotError != nil, gotError, tt.expectError)
		}
	}
}

func Test_appendNodeAddresses(t *testing.T) {
	const nodeName = "bm-acme-cluster-1234567"
	hardwareIP := clusterv1beta1.MachineAddress{
		Type:    clusterv1beta1.MachineInternalIP,
		Address: "1.2.3.4",
	}

	cases := []struct {
		name     string
		nodes    []client.Object
		input    []clusterv1beta1.MachineAddress
		expected []clusterv1beta1.MachineAddress
	}{
		{
			name: "node addresses are merged into the allow-list",
			nodes: []client.Object{
				&corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: nodeName},
					Status: corev1.NodeStatus{
						Addresses: []corev1.NodeAddress{
							{Type: corev1.NodeInternalIP, Address: "10.0.1.2"},
							{Type: corev1.NodeExternalIP, Address: "1.2.3.4"},
							{Type: corev1.NodeHostName, Address: nodeName}, // filtered out
						},
					},
				},
			},
			input: []clusterv1beta1.MachineAddress{hardwareIP},
			// The pre-existing InternalIP entry is preserved, then the
			// node-derived InternalIP (vSwitch IP) and ExternalIP (same
			// address as the hardwareIP but different type) are appended.
			// The validator itself collapses on Address, but the helper
			// dedups on (type, address) so the External / Internal pair
			// at 1.2.3.4 are distinct entries.
			expected: []clusterv1beta1.MachineAddress{
				{Type: clusterv1beta1.MachineInternalIP, Address: "1.2.3.4"},
				{Type: clusterv1beta1.MachineInternalIP, Address: "10.0.1.2"},
				{Type: clusterv1beta1.MachineExternalIP, Address: "1.2.3.4"},
			},
		},
		{
			name:     "missing node leaves the allow-list unchanged",
			nodes:    nil,
			input:    []clusterv1beta1.MachineAddress{hardwareIP},
			expected: []clusterv1beta1.MachineAddress{hardwareIP},
		},
		{
			name: "node without addresses leaves the allow-list unchanged",
			nodes: []client.Object{
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: nodeName}},
			},
			input:    []clusterv1beta1.MachineAddress{hardwareIP},
			expected: []clusterv1beta1.MachineAddress{hardwareIP},
		},
		{
			name: "duplicate (type, address) pairs are not appended twice",
			nodes: []client.Object{
				&corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: nodeName},
					Status: corev1.NodeStatus{
						Addresses: []corev1.NodeAddress{
							{Type: corev1.NodeInternalIP, Address: "1.2.3.4"},
						},
					},
				},
			},
			input:    []clusterv1beta1.MachineAddress{hardwareIP},
			expected: []clusterv1beta1.MachineAddress{hardwareIP},
		},
		{
			name: "hostname-type node addresses are filtered out",
			nodes: []client.Object{
				&corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: nodeName},
					Status: corev1.NodeStatus{
						Addresses: []corev1.NodeAddress{
							{Type: corev1.NodeHostName, Address: nodeName},
							{Type: corev1.NodeInternalDNS, Address: nodeName},
						},
					},
				},
			},
			input:    []clusterv1beta1.MachineAddress{hardwareIP},
			expected: []clusterv1beta1.MachineAddress{hardwareIP},
		},
	}

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("failed to add corev1 to scheme: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(tc.nodes...).Build()
			got := appendNodeAddresses(context.Background(), c, nodeName, tc.input)

			if len(got) != len(tc.expected) {
				t.Fatalf("expected %d addresses, got %d: %+v", len(tc.expected), len(got), got)
			}
			seen := make(map[string]struct{}, len(got))
			for _, a := range got {
				key := string(a.Type) + "|" + a.Address
				if _, dup := seen[key]; dup {
					t.Fatalf("duplicate (type, address) %q in result %+v", key, got)
				}
				seen[key] = struct{}{}
			}
			for _, want := range tc.expected {
				key := string(want.Type) + "|" + want.Address
				if _, ok := seen[key]; !ok {
					t.Fatalf("expected %+v in result, got %+v", want, got)
				}
			}
		})
	}
}

// Test_appendNodeAddresses_nilClient verifies the helper degrades gracefully
// when the workload-cluster client is not yet wired up.
func Test_appendNodeAddresses_nilClient(t *testing.T) {
	in := []clusterv1beta1.MachineAddress{
		{Type: clusterv1beta1.MachineInternalIP, Address: "1.2.3.4"},
	}
	got := appendNodeAddresses(context.Background(), nil, "any-node", in)
	if len(got) != 1 || got[0].Address != "1.2.3.4" {
		t.Fatalf("expected input slice unchanged, got %+v", got)
	}
}
