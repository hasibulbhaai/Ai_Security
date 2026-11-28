# GCP AI Security "The Hard Way" — `kind` / `kubeadm` + Multi-Module Terraform + Floci-GCP (`floci-io/floci-gcp`)

> **Walkthrough Template** for building, securing, validating, and generating compliance evidence for an **Enterprise AI Cloud Security & DevSecOps** stack on **Google Cloud Platform (GCP)** locally—without a GCP project or billing—using **Ubuntu Linux**, a real **`kind`** or **`kubeadm`** Kubernetes cluster, **Multi-Module Terraform (`google`)**, **OPA/Conftest + Checkov**, and **[floci-io/floci-gcp](https://github.com/floci-io/floci-gcp)** (`port 4588`).

---

## Table of Contents

1. [Architectural Topology](#1-architectural-topology)
2. [Supported 29 GCP Services & Security Matrix](#2-supported-29-gcp-services--security-matrix)
3. [Phase 1: Linux Host & Kernel Preparation](#3-phase-1-linux-host--kernel-preparation)
4. [Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)](#4-phase-2-bootstrapping-kubernetes-kind-vs-kubeadm)
5. [Phase 3: Deploying Floci-GCP Emulator into Kubernetes](#5-phase-3-deploying-floci-gcp-emulator-into-kubernetes)
6. [Phase 4: Multi-Module Terraform (`google`) Architecture](#6-phase-4-multi-module-terraform-google-architecture)
7. [Phase 5: Policy-as-Code & CI/CD Security Gates](#7-phase-5-policy-as-code--cicd-security-gates)
8. [Phase 6: Testing All GCP Services & In-Cluster AI Workload Verification](#8-phase-6-testing-all-gcp-services--in-cluster-ai-workload-verification)
9. [Phase 7: Automated Compliance Evidence & Troubleshooting](#9-phase-7-automated-compliance-evidence--troubleshooting)

---

## 1. Architectural Topology

```mermaid
flowchart TB
    subgraph Host["Linux Host (Ubuntu 22.04 / 24.04 LTS)"]
        TF["Multi-Module Terraform (hashicorp/google)\n+ OPA / Checkov / Gitleaks"]
        CLI["gcloud CLI / Python GCP SDKs / grpcurl / cURL"]

        subgraph K8s["Kubernetes Cluster (kind OR kubeadm + Calico CNI)"]
            subgraph FlociNS["Namespace: floci-system"]
                CM["ConfigMap: floci-gcp-config\n(FLOCI_GCP_STORAGE_MODE=hybrid)"]
                SS["StatefulSet: floci-gcp-0 (:4588 gRPC + REST)\n+ /var/run/docker.sock"]
                SVC["Service: floci-gcp\nClusterIP :4588 | NodePort :30588"]
                CM --> SS --> SVC
            end

            subgraph AINS["Namespace: ai-workloads (NetworkPolicy Enforced)"]
                AI["AI RAG / Cloud Run Workload Pod\n(STS + KMS + Secret Manager + GCS)"]
                JOB["Job: gcp-security-e2e-verifier\n(29-Services gRPC/REST & Evidence Runner)"]
            end
        end

        TF -->|"NodePort :30588 / localhost:4588"| SVC
        CLI -->|"gRPC & REST :4588"| SVC
        AI -->|"ClusterIP :4588"| SVC
        JOB -->|"ClusterIP :4588"| SVC
    end
```

---

## 2. Supported 29 GCP Services & Security Matrix

**Floci-GCP** consolidates **29 Google Cloud services** onto a single unified port (`4588`) supporting both **gRPC** and **REST** via HTTP/2 ALPN negotiation:

| Security / AI Layer | Floci-GCP Emulated Services | Security & Compliance Controls Tested |
| :--- | :--- | :--- |
| **Identity & Access** | `IAM`, `IAM Credentials`, `STS (Security Token Service)`, `Firebase Auth` | Service accounts, RSA-2048 keys, `SignBlob` (V4 signed URLs), IAM policy bindings, OAuth2 token exchange (`Credential Access Boundaries`) |
| **Secrets & Encryption** | `Cloud KMS`, `Secret Manager` | Key rings, crypto keys, symmetric/asymmetric/HMAC sign/encrypt/decrypt, secret versioning, disable/destroy, IAM bindings on secrets |
| **Data & Vector Storage** | `Cloud Storage (GCS)`, `Firestore`, `Datastore`, `Cloud SQL (Postgres/MySQL)`, `BigQuery` | Bucket IAM, ACLs, soft delete, versioning, pre-signed URLs, CMEK encryption hooks, isolated analytics datasets |
| **AI & Compute** | `GKE`, `Cloud Run` (Services/Jobs/Worker Pools), `Cloud Functions`, `Managed Kafka` | Docker-backed Cloud Run invocation, non-root service accounts, IAM policy checks on Cloud Run/Functions, Kafka topic isolation |
| **Messaging & Workflows** | `Pub/Sub`, `Eventarc`, `Cloud Tasks`, `Cloud Scheduler` | Subscription filters, push/pull auth, DLQ handling, event-driven security remediation triggers |
| **Governance & Observability** | `Cloud Logging`, `Cloud Monitoring`, `Cloud Resource Manager`, `Service Usage`, `Cloud Billing` | `WriteLogEntries`/`ListLogEntries`, filtered GCS JSON log export with writer IAM verification, budget alerts, project IAM mixins |
| **Cluster Network Isolation** | `K8s Calico NetworkPolicy` | Default-deny pod egress/ingress in `ai-workloads`, allowing only `floci-system:4588` and DNS |

---

## 3. Phase 1: Linux Host & Kernel Preparation

```bash
# 1. Load kernel modules and configure sysctl for Kubernetes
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

# 3. Install base tools + Python SDKs / DevSecOps scanners
sudo apt-get update -y
sudo apt-get install -y curl wget git jq ca-certificates apt-transport-https conntrack python3-pip
```

---

## 4. Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)

### Track A: `kind` Multi-Node Cluster

Create `k8s/kind-gcp-cluster.yaml`:

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: ai-sec-gcp
networking:
  disableDefaultCNI: true
  podSubnet: "192.168.0.0/16"
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 30588
        hostPort: 4588
        protocol: TCP
  - role: worker
    extraMounts:
      - hostPath: /var/run/docker.sock
        containerPath: /var/run/docker.sock
  - role: worker
```

```bash
kind create cluster --config k8s/kind-gcp-cluster.yaml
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

## 5. Phase 3: Deploying Floci-GCP Emulator into Kubernetes

Create `k8s/gcp/floci-gcp.yaml` (mounting `/var/run/docker.sock` so Docker-backed Cloud Run, Cloud SQL, and Managed Kafka run real containers):

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: floci-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: floci-gcp-config
  namespace: floci-system
data:
  FLOCI_GCP_HOSTNAME: "floci-gcp"
  FLOCI_GCP_BASE_URL: "http://localhost:4588"
  FLOCI_GCP_STORAGE_MODE: "hybrid"
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: floci-gcp
  namespace: floci-system
spec:
  serviceName: floci-gcp
  replicas: 1
  selector:
    matchLabels:
      app: floci-gcp
  template:
    metadata:
      labels:
        app: floci-gcp
    spec:
      containers:
        - name: floci-gcp
          image: floci/floci-gcp:latest
          ports:
            - containerPort: 4588
              name: gcp-api
          envFrom:
            - configMapRef:
                name: floci-gcp-config
          volumeMounts:
            - name: floci-gcp-data
              mountPath: /app/data
            - name: docker-sock
              mountPath: /var/run/docker.sock
          readinessProbe:
            httpGet:
              path: /health
              port: 4588
            initialDelaySeconds: 5
            periodSeconds: 5
      volumes:
        - name: floci-gcp-data
          emptyDir: {}
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
            type: Socket
---
apiVersion: v1
kind: Service
metadata:
  name: floci-gcp
  namespace: floci-system
spec:
  type: NodePort
  selector:
    app: floci-gcp
  ports:
    - name: gcp-api
      port: 4588
      targetPort: 4588
      nodePort: 30588
```

Apply and verify:

```bash
kubectl apply -f k8s/gcp/floci-gcp.yaml
kubectl -n floci-system rollout status statefulset/floci-gcp

# For kubeadm, forward port 4588:
kubectl -n floci-system port-forward svc/floci-gcp 4588:4588 &
curl -sf http://localhost:4588/health | jq .
```

---

## 6. Phase 4: Multi-Module Terraform (`google`) Architecture

### 6.1 Directory Layout

```text
terraform/gcp/
├── providers.tf                       # hashicorp/google with service-specific *_custom_endpoint paths
├── environments/
│   └── lab/
│       ├── main.tf                    # Composes all 6 security & AI modules
│       ├── variables.tf
│       └── outputs.tf
└── modules/
    ├── identity-iam/                  # Service accounts, IAM bindings, STS boundaries
    ├── secrets-kms/                   # KMS key rings, crypto keys, Secret Manager secrets + IAM
    ├── network-isolation/             # K8s Calico NetworkPolicies + service perimeter rules
    ├── data-ai-storage/               # GCS buckets, Firestore, Cloud SQL, BigQuery, Pub/Sub
    ├── ai-compute-workloads/          # Cloud Run services/jobs, GKE, Cloud Functions, Managed Kafka
    └── logging-monitoring-secops/     # Cloud Logging sinks -> GCS, Monitoring alerts, Billing budgets
```

### 6.2 `providers.tf` (Service-Specific Custom Endpoints)

> **Critical Rule for `floci-gcp`:** Different services in `hashicorp/google` expect distinct base path suffixes—do **not** apply a single URL suffix blindly across every attribute.

```hcl
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.15"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.35"
    }
  }
}

provider "google" {
  project      = var.gcp_project # e.g. "floci-local"
  region       = var.gcp_region  # e.g. "us-central1"
  access_token = "floci"

  # Service-specific custom endpoints targeting floci-gcp (:4588)
  storage_custom_endpoint                = "http://localhost:4588/storage/v1/"
  secret_manager_custom_endpoint         = "http://localhost:4588/v1/"
  kms_custom_endpoint                    = "http://localhost:4588/v1/"
  iam_custom_endpoint                    = "http://localhost:4588/v1/"
  cloud_resource_manager_custom_endpoint = "http://localhost:4588/v1/"
  pubsub_custom_endpoint                 = "http://localhost:4588/"
  logging_custom_endpoint                = "http://localhost:4588/"
  monitoring_custom_endpoint             = "http://localhost:4588/"
  cloud_run_v2_custom_endpoint           = "http://localhost:4588/"
  sql_custom_endpoint                    = "http://localhost:4588/"
  bigquery_custom_endpoint               = "http://localhost:4588/bigquery/v2/"
}

provider "kubernetes" {
  config_path = "~/.kube/config"
}
```

### 6.3 Example Module Composition (`environments/lab/main.tf`)

```hcl
module "identity_iam" {
  source      = "../../modules/identity-iam"
  project     = var.gcp_project
  environment = var.environment
}

module "secrets_kms" {
  source              = "../../modules/secrets-kms"
  project             = var.gcp_project
  region              = var.gcp_region
  ai_service_account  = module.identity_iam.ai_workload_sa_email
}

module "network_isolation" {
  source    = "../../modules/network-isolation"
  namespace = "ai-workloads"
  floci_ns  = "floci-system"
}

module "data_ai_storage" {
  source             = "../../modules/data-ai-storage"
  project            = var.gcp_project
  region             = var.gcp_region
  kms_key_id         = module.secrets_kms.ai_kms_crypto_key_id
  ai_service_account = module.identity_iam.ai_workload_sa_email
}

module "ai_compute_workloads" {
  source             = "../../modules/ai-compute-workloads"
  project            = var.gcp_project
  region             = var.gcp_region
  ai_service_account = module.identity_iam.ai_workload_sa_email
  rag_bucket_name    = module.data_ai_storage.rag_bucket_name
  secret_id          = module.secrets_kms.model_api_secret_id
}

module "logging_monitoring_secops" {
  source           = "../../modules/logging-monitoring-secops"
  project          = var.gcp_project
  audit_bucket_id  = module.data_ai_storage.audit_bucket_name
}
```

### 6.4 Key Security Controls Inside Each Module

- **`identity-iam`**: Dedicated `google_service_account` per AI component (`rag-api-sa`, `trainer-sa`), never using the default compute SA; scoped `google_project_iam_member` roles.
- **`secrets-kms`**: `google_kms_key_ring` + `google_kms_crypto_key` (rotation period `7776000s` / 90 days) + `google_secret_manager_secret` + `google_secret_manager_secret_iam_member`.
- **`network-isolation`**: `kubernetes_network_policy` (Calico) denying all ingress/egress by default in `ai-workloads`, permitting egress only to `floci-system:4588` and `kube-dns:53`.
- **`data-ai-storage`**: `google_storage_bucket` with `uniform_bucket_level_access = true`, `public_access_prevention = "enforced"`, versioning, and CMEK encryption; `google_pubsub_topic`, `google_bigquery_dataset`, `google_sql_database_instance`.
- **`ai-compute-workloads`**: `google_cloud_run_v2_service` running with `service_account` and secret references (never plaintext env vars).
- **`logging-monitoring-secops`**: `google_logging_project_sink` exporting security audit logs to encrypted GCS (`unique_writer_identity = true`) + `google_billing_budget`.

---

## 7. Phase 5: Policy-as-Code & CI/CD Security Gates

```bash
cd terraform/gcp/environments/lab
terraform init
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

gitleaks detect --source . --verbose
terraform fmt -check -recursive
checkov -d terraform/gcp/ --framework terraform --compact
conftest test tfplan.json -p policies/opa/gcp/
```

Sample `policies/opa/gcp/ai_security.rego`:

```rego
package main

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "google_storage_bucket"
  rc.change.after.uniform_bucket_level_access != true
  msg := sprintf("GCS bucket %s must enforce uniform_bucket_level_access", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "google_storage_bucket"
  rc.change.after.public_access_prevention != "enforced"
  msg := sprintf("GCS bucket %s must enforce public_access_prevention", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "google_project_iam_member"
  rc.change.after.role == "roles/owner"
  msg := sprintf("IAM binding %s must not assign roles/owner", [rc.address])
}
```

Apply once all gates pass:

```bash
terraform apply tfplan.binary
```

---

## 8. Phase 6: Testing All GCP Services & In-Cluster AI Workload Verification

### 8.1 Host-Side Emulator Env Vars & Python SDK / REST Audit

```bash
export GOOGLE_CLOUD_PROJECT="floci-local"
export STORAGE_EMULATOR_HOST="http://localhost:4588"
export PUBSUB_EMULATOR_HOST="localhost:4588"
export FIRESTORE_EMULATOR_HOST="localhost:4588"
export DATASTORE_EMULATOR_HOST="localhost:4588"
export SECRET_MANAGER_EMULATOR_HOST="localhost:4588"

# 1. Verify GCS buckets & uniform access
curl -sf "http://localhost:4588/storage/v1/b?project=floci-local" | jq .

# 2. Verify Secret Manager secrets & versions
curl -sf "http://localhost:4588/v1/projects/floci-local/secrets" | jq .

# 3. Verify Cloud KMS key rings & crypto keys
curl -sf "http://localhost:4588/v1/projects/floci-local/locations/us-central1/keyRings" | jq .

# 4. Verify Pub/Sub topics & Cloud Logging entries
curl -sf "http://localhost:4588/v1/projects/floci-local/topics" | jq .
curl -sf -X POST -H "Content-Type: application/json" \
  -d '{"resourceNames":["projects/floci-local"],"pageSize":10}' \
  "http://localhost:4588/v2/entries:list" | jq .
```

### 8.2 In-Cluster AI Workload & NetworkPolicy Verification

Deploy `k8s/gcp/verify-job.yaml` inside namespace `ai-workloads` (with `STORAGE_EMULATOR_HOST=http://floci-gcp.floci-system.svc.cluster.local:4588`, `PUBSUB_EMULATOR_HOST=floci-gcp.floci-system.svc.cluster.local:4588`, etc.) to test:
1. Secret Manager secret access + KMS encrypt/decrypt round-trip.
2. GCS upload/download + Firestore document write + Pub/Sub publish/pull.
3. Cloud Logging structured audit log emission (`WriteLogEntries`) & GCS log sink verification.
4. Calico `NetworkPolicy` blocking unauthorized egress from `ai-workloads`.

```bash
kubectl apply -f k8s/gcp/verify-job.yaml
kubectl -n ai-workloads logs -f job/gcp-security-e2e-verifier
```

---

## 9. Phase 7: Automated Compliance Evidence & Troubleshooting

### 9.1 Generate Audit-Ready Compliance Evidence Bundle

```bash
OUT="compliance/evidence/gcp/$(date +%Y%m%d)"
mkdir -p "$OUT"

conftest test terraform/gcp/environments/lab/tfplan.json -p policies/opa/gcp/ --output json > "$OUT/opa-policy-report.json" || true
checkov -d terraform/gcp/ -o json > "$OUT/checkov-scan.json" || true
curl -sf "http://localhost:4588/storage/v1/b?project=floci-local" > "$OUT/gcs-buckets-audit.json"
curl -sf -X POST -H "Content-Type: application/json" \
  -d '{"resourceNames":["projects/floci-local"],"pageSize":50}' \
  "http://localhost:4588/v2/entries:list" > "$OUT/cloud-logging-audit.json"
kubectl -n ai-workloads get networkpolicy -o yaml > "$OUT/k8s-networkpolicies.yaml"
```

### 9.2 Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Terraform 404 on GCS or Secret Manager | Wrong suffix on `*_custom_endpoint` | Use `/storage/v1/` for GCS, `/v1/` for Secret Manager & KMS, `/` for Pub/Sub & Logging |
| gRPC client fails TLS handshake | Client expects TLS instead of plaintext gRPC | Use emulator env vars (`PUBSUB_EMULATOR_HOST`, `FIRESTORE_EMULATOR_HOST`) or insecure channel credentials |
| Cloud Run / Cloud SQL fails in K8s | Docker socket not mounted | Verify `/var/run/docker.sock` mount in `kind` worker and `floci-gcp` pod |

