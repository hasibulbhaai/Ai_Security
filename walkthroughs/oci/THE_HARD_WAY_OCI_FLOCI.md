# OCI AI Security "The Hard Way" — `kind` / `kubeadm` + Multi-Module Terraform + Floci-OCI (`floci-io/floci-oci`)

> **Walkthrough Template** for building, securing, validating, and generating compliance evidence for an **Enterprise AI Cloud Security & DevSecOps** stack on **Oracle Cloud Infrastructure (OCI)** locally—without an OCI tenancy or billing—using **Ubuntu Linux**, a real **`kind`** or **`kubeadm`** Kubernetes cluster, **Multi-Module Terraform (`oracle/oci`)**, **OPA/Conftest + Checkov**, and **[floci-io/floci-oci](https://github.com/floci-io/floci-oci)** (`port 4599`).

---

## Table of Contents

1. [Architectural Topology](#1-architectural-topology)
2. [Supported OCI Services & Security Matrix](#2-supported-oci-services--security-matrix)
3. [Phase 1: Linux Host & Kernel Preparation](#3-phase-1-linux-host--kernel-preparation)
4. [Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)](#4-phase-2-bootstrapping-kubernetes-kind-vs-kubeadm)
5. [Phase 3: Deploying Floci-OCI Emulator into Kubernetes](#5-phase-3-deploying-floci-oci-emulator-into-kubernetes)
6. [Phase 4: Multi-Module Terraform (`oci`) Architecture](#6-phase-4-multi-module-terraform-oci-architecture)
7. [Phase 5: Policy-as-Code & CI/CD Security Gates](#7-phase-5-policy-as-code--cicd-security-gates)
8. [Phase 6: Testing All OCI Services & In-Cluster AI Workload Verification](#8-phase-6-testing-all-oci-services--in-cluster-ai-workload-verification)
9. [Phase 7: Automated Compliance Evidence & Troubleshooting](#9-phase-7-automated-compliance-evidence--troubleshooting)

---

## 1. Architectural Topology

```mermaid
flowchart TB
    subgraph Host["Linux Host (Ubuntu 22.04 / 24.04 LTS)"]
        TF["Multi-Module Terraform (oracle/oci)\n+ TF_VAR_CLIENT_HOST_OVERRIDES + OPA / Checkov"]
        CLI["OCI CLI (--endpoint http://localhost:4599) / OCI Python SDK"]

        subgraph K8s["Kubernetes Cluster (kind OR kubeadm + Calico CNI)"]
            subgraph FlociNS["Namespace: floci-system"]
                CM["ConfigMap: floci-oci-config"]
                SS["StatefulSet: floci-oci-0 (:4599)\n+ /var/run/docker.sock (OKE k3s / Fn / Postgres)"]
                SVC["Service: floci-oci\nClusterIP :4599 | NodePort :30599"]
                CM --> SS --> SVC
            end

            subgraph AINS["Namespace: ai-workloads (NetworkPolicy Enforced)"]
                AI["AI Inference / RAG Pod\n(OCI Vault Crypto + Secrets + Object Storage)"]
                JOB["Job: oci-security-e2e-verifier\n(All-Services & Evidence Runner)"]
            end
        end

        TF -->|"NodePort :30599 / localhost:4599"| SVC
        CLI -->|"HTTP :4599"| SVC
        AI -->|"ClusterIP :4599"| SVC
        JOB -->|"ClusterIP :4599"| SVC
    end
```

---

## 2. Supported OCI Services & Security Matrix

**Floci-OCI** implements real OCI REST wire protocols on port `4599`, including container-backed sidecars for OKE (`k3s`), Functions (`Fn Project`), and PostgreSQL:

| Security / AI Layer | Floci-OCI Emulated Services | Security & Compliance Controls Tested |
| :--- | :--- | :--- |
| **Identity & Access** | `Identity (IAM)` (`/20160918/...`) | Compartments, users, groups, group memberships, least-privilege IAM policy statements, tenancy/region boundaries |
| **Secrets & Cryptography** | `Vault, KMS & Secrets` (`/20180608/...`, `/20190301/...`) | Vaults, master keys, real AES-GCM / RSA / ECDSA encrypt/decrypt/sign/verify, secret bundles & lifecycle |
| **Data & Vector Storage** | `Object Storage` (`/n/{ns}/b/{bucket}/o/{object}`), `Database with PostgreSQL` (`/20220915/...`) | Private buckets, Pre-Authenticated Requests (PAR) governance, multipart uploads, PostgreSQL DB systems + backups/restore + Kerberos/insight settings |
| **Messaging & Pipelines** | `Queue` (`/20210201/...`), `Streaming` (`/20180418/...`) | Visibility timeouts, dead-letter queues (DLQs), stream partitions, consumer groups for AI ingestion & security telemetry |
| **AI & Compute** | `Container Engine for Kubernetes (OKE)` (`/20180222/...`), `Functions` (`/20260325/...`, `/20181201/...`) | OKE clusters, node pools, kubeconfig generation (real `k3s` sidecar), serverless AI functions (real Fn Project sidecar) |
| **Governance & Multi-Tenancy** | `Organizations` (`/20230401/...`), `Governance Rules` (`/20220504/...`) | Child tenancies, tenancy attachments, governance rules & inclusion criteria across AI compartments |
| **Cluster Network Isolation** | `K8s Calico NetworkPolicy` | Default-deny pod ingress/egress in `ai-workloads`, allowing only `floci-system:4599` and DNS |

---

## 3. Phase 1: Linux Host & Kernel Preparation

```bash
# 1. Load kernel modules and sysctl flags for Kubernetes
sudo modprobe overlay && sudo modprobe br_netfilter
cat <<EOF | sudo tee /etc/modules-load.d/k8s.conf
overlay
br_netfilter
EOF

cat <<EOF | sudo tee /etc/sysctl.d/99-kubernetes-cri.conf
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1
EOF
sudo sysctl --system

# 2. Disable swap (mandatory for kubeadm)
sudo swapoff -a && sudo sed -i '/ swap / s/^\(.*\)$/#\1/g' /etc/fstab

# 3. Install core utilities, OCI CLI, and DevSecOps scanners
sudo apt-get update -y
sudo apt-get install -y curl wget git jq openssl ca-certificates apt-transport-https conntrack python3-pip
```

Generate a dummy local API signing key pair (required by the `oracle/oci` Terraform provider & OCI CLI config format; `floci-oci` skips real tenancy billing/auth):

```bash
mkdir -p ~/.oci
openssl genrsa -out ~/.oci/floci_api_key.pem 2048
chmod 600 ~/.oci/floci_api_key.pem
openssl rsa -pubout -in ~/.oci/floci_api_key.pem -out ~/.oci/floci_api_key_public.pem
FINGERPRINT=$(openssl rsa -pubout -outform DER -in ~/.oci/floci_api_key.pem 2>/dev/null | openssl md5 -c | awk '{print $2}')

cat <<EOF > ~/.oci/config
[FLOCI]
user=ocid1.user.oc1..flociuser
fingerprint=$FINGERPRINT
tenancy=ocid1.tenancy.oc1..flocitenancy
region=us-ashburn-1
key_file=$HOME/.oci/floci_api_key.pem
EOF
```

---

## 4. Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)

### Track A: `kind` Multi-Node Cluster

Create `k8s/kind-oci-cluster.yaml`:

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: ai-sec-oci
networking:
  disableDefaultCNI: true
  podSubnet: "192.168.0.0/16"
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 30599
        hostPort: 4599
        protocol: TCP
  - role: worker
    extraMounts:
      - hostPath: /var/run/docker.sock
        containerPath: /var/run/docker.sock
  - role: worker
```

```bash
kind create cluster --config k8s/kind-oci-cluster.yaml
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl wait --for=condition=Ready nodes --all --timeout=180s
```

### Track B: `kubeadm` Cluster ("The Hard Way")

```bash
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml >/dev/null
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
sudo systemctl restart containerd && sudo systemctl enable containerd

sudo kubeadm init --pod-network-cidr=192.168.0.0/16 \
  --apiserver-advertise-address=$(hostname -I | awk '{print $1}')

mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl taint nodes --all node-role.kubernetes.io/control-plane- || true
```

---

## 5. Phase 3: Deploying Floci-OCI Emulator into Kubernetes

Create `k8s/oci/floci-oci.yaml`:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: floci-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: floci-oci-config
  namespace: floci-system
data:
  FLOCI_OCI_PORT: "4599"
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: floci-oci
  namespace: floci-system
spec:
  serviceName: floci-oci
  replicas: 1
  selector:
    matchLabels:
      app: floci-oci
  template:
    metadata:
      labels:
        app: floci-oci
    spec:
      containers:
        - name: floci-oci
          image: floci/floci-oci:latest
          ports:
            - containerPort: 4599
              name: oci-api
          envFrom:
            - configMapRef:
                name: floci-oci-config
          volumeMounts:
            - name: floci-oci-data
              mountPath: /app/data
            - name: docker-sock
              mountPath: /var/run/docker.sock
          readinessProbe:
            httpGet:
              path: /health
              port: 4599
            initialDelaySeconds: 5
            periodSeconds: 5
      volumes:
        - name: floci-oci-data
          emptyDir: {}
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
            type: Socket
---
apiVersion: v1
kind: Service
metadata:
  name: floci-oci
  namespace: floci-system
spec:
  type: NodePort
  selector:
    app: floci-oci
  ports:
    - name: oci-api
      port: 4599
      targetPort: 4599
      nodePort: 30599
```

Apply and verify:

```bash
kubectl apply -f k8s/oci/floci-oci.yaml
kubectl -n floci-system rollout status statefulset/floci-oci

# For kubeadm, forward port 4599:
kubectl -n floci-system port-forward svc/floci-oci 4599:4599 &
curl -sf http://localhost:4599/health | jq .
```

---

## 6. Phase 4: Multi-Module Terraform (`oci`) Architecture

### 6.1 Directory Layout

```text
terraform/oci/
├── providers.tf                       # oracle/oci provider + TF_VAR_CLIENT_HOST_OVERRIDES
├── environments/
│   └── lab/
│       ├── main.tf                    # Composes all 6 security & AI modules
│       ├── variables.tf
│       └── outputs.tf
└── modules/
    ├── identity-iam/                  # Compartments, groups, users, compartment IAM policies
    ├── secrets-kms/                   # OCI Vault, KMS Master Keys (AES/RSA/ECDSA), Vault Secrets
    ├── network-isolation/             # K8s Calico NetworkPolicies + endpoint isolation rules
    ├── data-ai-storage/               # Object Storage buckets, PostgreSQL DB System, Queue, Streaming
    ├── ai-compute-workloads/          # OKE cluster + node pools, OCI Functions application & fn
    └── logging-monitoring-secops/     # Governance Rules, Organization tenancy controls, audit checks
```

### 6.2 `providers.tf` & `TF_VAR_CLIENT_HOST_OVERRIDES`

Export the OCI client host overrides before running `terraform plan` / `terraform apply`:

```bash
export TF_VAR_CLIENT_HOST_OVERRIDES="\
oci_identity.IdentityClient=http://localhost:4599;\
oci_object_storage.ObjectStorageClient=http://localhost:4599;\
oci_kms.KmsVaultClient=http://localhost:4599;\
oci_kms.KmsManagementClient=http://localhost:4599;\
oci_kms.KmsCryptoClient=http://localhost:4599;\
oci_vault.VaultsClient=http://localhost:4599;\
oci_secrets.SecretsClient=http://localhost:4599;\
oci_queue.QueueAdminClient=http://localhost:4599;\
oci_queue.QueueClient=http://localhost:4599;\
oci_streaming.StreamAdminClient=http://localhost:4599;\
oci_streaming.StreamClient=http://localhost:4599;\
oci_functions.FunctionsManagementClient=http://localhost:4599;\
oci_functions.FunctionsInvokeClient=http://localhost:4599;\
oci_container_engine.ContainerEngineClient=http://localhost:4599;\
oci_psql.PostgresqlClient=http://localhost:4599;\
oci_governance_rules_control_plane.GovernanceRuleClient=http://localhost:4599"
```

`terraform/oci/providers.tf`:

```hcl
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "~> 6.20"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.35"
    }
  }
}

provider "oci" {
  tenancy_ocid     = var.tenancy_ocid
  user_ocid        = var.user_ocid
  fingerprint      = var.fingerprint
  private_key_path = var.private_key_path
  region           = var.region
}

provider "kubernetes" {
  config_path = "~/.kube/config"
}
```

### 6.3 Example Module Composition (`environments/lab/main.tf`)

```hcl
module "identity_iam" {
  source       = "../../modules/identity-iam"
  tenancy_ocid = var.tenancy_ocid
  environment  = var.environment
}

module "secrets_kms" {
  source           = "../../modules/secrets-kms"
  compartment_ocid = module.identity_iam.ai_compartment_id
  environment      = var.environment
}

module "network_isolation" {
  source    = "../../modules/network-isolation"
  namespace = "ai-workloads"
  floci_ns  = "floci-system"
}

module "data_ai_storage" {
  source           = "../../modules/data-ai-storage"
  compartment_ocid = module.identity_iam.ai_compartment_id
  kms_key_id       = module.secrets_kms.ai_master_key_id
  environment      = var.environment
}

module "ai_compute_workloads" {
  source           = "../../modules/ai-compute-workloads"
  compartment_ocid = module.identity_iam.ai_compartment_id
  environment      = var.environment
}

module "logging_monitoring_secops" {
  source           = "../../modules/logging-monitoring-secops"
  tenancy_ocid     = var.tenancy_ocid
  compartment_ocid = module.identity_iam.ai_compartment_id
}
```

### 6.4 Key Security Controls Inside Each Module

- **`identity-iam`**: Isolated AI `oci_identity_compartment`, dedicated `oci_identity_group`, and compartment-scoped `oci_identity_policy` statements (no `manage all-resources in tenancy`).
- **`secrets-kms`**: `oci_kms_vault`, `oci_kms_key` (AES-256 / RSA), and `oci_vault_secret` encrypted with the KMS key.
- **`network-isolation`**: Calico `kubernetes_network_policy` restricting `ai-workloads` egress exclusively to `floci-system:4599` and `kube-dns:53`.
- **`data-ai-storage`**: `oci_objectstorage_bucket` (`access_type = "NoPublicAccess"`, `kms_key_id` set, `versioning = "Enabled"`), `oci_psql_db_system`, `oci_queue_queue` (with DLQ), and `oci_streaming_stream`.
- **`ai-compute-workloads`**: `oci_containerengine_cluster` (OKE backed by `k3s` sidecar) and `oci_functions_application` / `oci_functions_function` (backed by Fn Project sidecar).
- **`logging-monitoring-secops`**: `oci_governance_rules_control_plane_governance_rule` + `oci_governance_rules_control_plane_tenancy_attachment` enforcing baseline tags and allowed regions.

---

## 7. Phase 5: Policy-as-Code & CI/CD Security Gates

```bash
cd terraform/oci/environments/lab
terraform init
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

gitleaks detect --source . --verbose
terraform fmt -check -recursive
checkov -d terraform/oci/ --framework terraform --compact
conftest test tfplan.json -p policies/opa/oci/
```

Sample `policies/opa/oci/ai_security.rego`:

```rego
package main

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "oci_objectstorage_bucket"
  rc.change.after.access_type != "NoPublicAccess"
  msg := sprintf("OCI bucket %s must set access_type = NoPublicAccess", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "oci_objectstorage_bucket"
  not rc.change.after.kms_key_id
  msg := sprintf("OCI bucket %s must specify a customer-managed kms_key_id", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "oci_identity_policy"
  stmt := rc.change.after.statements[_]
  contains(lower(stmt), "manage all-resources in tenancy")
  msg := sprintf("IAM policy %s must not grant tenancy-wide manage all-resources", [rc.address])
}
```

Apply once green:

```bash
terraform apply tfplan.binary
```

---

## 8. Phase 6: Testing All OCI Services & In-Cluster AI Workload Verification

### 8.1 Host-Side OCI CLI & Wire Audit

```bash
EP="http://localhost:4599"

# 1. Identity & Compartments
oci --profile FLOCI iam compartment list --endpoint "$EP"

# 2. Object Storage Namespace & Buckets
NS=$(oci --profile FLOCI os ns get --endpoint "$EP" --query 'data' --raw-output)
oci --profile FLOCI os bucket list --namespace-name "$NS" --compartment-id "$COMP_OCID" --endpoint "$EP"

# 3. Vault, KMS Crypto & Secrets
oci --profile FLOCI kms management vault list --compartment-id "$COMP_OCID" --endpoint "$EP"
oci --profile FLOCI secrets secret-bundle get --secret-id "$SECRET_OCID" --endpoint "$EP"

# 4. Queue, Streaming, PostgreSQL, OKE & Functions
oci --profile FLOCI queue queue-admin queue list --compartment-id "$COMP_OCID" --endpoint "$EP"
oci --profile FLOCI streaming admin stream list --compartment-id "$COMP_OCID" --endpoint "$EP"
oci --profile FLOCI psql db-system list --compartment-id "$COMP_OCID" --endpoint "$EP"
oci --profile FLOCI ce cluster list --compartment-id "$COMP_OCID" --endpoint "$EP"
oci --profile FLOCI fn application list --compartment-id "$COMP_OCID" --endpoint "$EP"
```

### 8.2 In-Cluster AI Workload & NetworkPolicy Verification

Deploy `k8s/oci/verify-job.yaml` inside `ai-workloads` targeting `http://floci-oci.floci-system.svc.cluster.local:4599`:
1. Encrypts and decrypts an AI prompt payload using `oci_kms` crypto endpoints.
2. Retrieves model credentials from Vault Secret Bundles and reads/writes to the KMS-encrypted Object Storage bucket.
3. Publishes an inference audit event to OCI Streaming and verifies Queue/DLQ behavior.
4. Confirms Calico `NetworkPolicy` blocks unauthorized outbound calls.

```bash
kubectl apply -f k8s/oci/verify-job.yaml
kubectl -n ai-workloads logs -f job/oci-security-e2e-verifier
```

---

## 9. Phase 7: Automated Compliance Evidence & Troubleshooting

### 9.1 Generate Audit-Ready Compliance Evidence Bundle

```bash
OUT="compliance/evidence/oci/$(date +%Y%m%d)"
mkdir -p "$OUT"

conftest test terraform/oci/environments/lab/tfplan.json -p policies/opa/oci/ --output json > "$OUT/opa-policy-report.json" || true
checkov -d terraform/oci/ -o json > "$OUT/checkov-scan.json" || true
oci --profile FLOCI iam policy list --compartment-id "$COMP_OCID" --endpoint http://localhost:4599 > "$OUT/iam-policies.json"
oci --profile FLOCI governance-rules-control-plane governance-rule list --compartment-id "$TENANCY_OCID" --endpoint http://localhost:4599 > "$OUT/governance-rules.json"
kubectl -n ai-workloads get networkpolicy -o yaml > "$OUT/k8s-networkpolicies.yaml"
```

### 9.2 Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Terraform hits real `oraclecloud.com` endpoints | Missing service client in `TF_VAR_CLIENT_HOST_OVERRIDES` | Export all needed `oci_<svc>.<Client>=http://localhost:4599` entries before `terraform plan`/`apply` |
| OKE / Functions / Postgres sidecars fail | Missing `/var/run/docker.sock` mount | Ensure worker/pod mounts `/var/run/docker.sock` |
| OCI CLI rejects config file | Invalid PEM or missing permissions | Ensure `chmod 600 ~/.oci/floci_api_key.pem` and matching MD5 fingerprint |

