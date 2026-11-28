# Azure AI Security "The Hard Way" — `kind` / `kubeadm` + Multi-Module Terraform + Floci-AZ (`floci-io/floci-az`)

> **Walkthrough Template** for building, securing, validating, and generating compliance evidence for an **Enterprise AI Cloud Security & DevSecOps** stack on **Microsoft Azure** locally—without an Azure subscription—using **Ubuntu Linux**, a real **`kind`** or **`kubeadm`** Kubernetes cluster, **Multi-Module Terraform (`azurerm`)**, **OPA/Conftest + Checkov**, and **[floci-io/floci-az](https://github.com/floci-io/floci-az)** (`port 4577`).

---

## Table of Contents

1. [Architectural Topology](#1-architectural-topology)
2. [Supported 29 Azure Services & Security Matrix](#2-supported-29-azure-services--security-matrix)
3. [Phase 1: Linux Host, Kernel & TLS CA Preparation](#3-phase-1-linux-host-kernel--tls-ca-preparation)
4. [Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)](#4-phase-2-bootstrapping-kubernetes-kind-vs-kubeadm)
5. [Phase 3: Deploying Floci-AZ (with TLS Sniffing Proxy) in Kubernetes](#5-phase-3-deploying-floci-az-with-tls-sniffing-proxy-in-kubernetes)
6. [Phase 4: Multi-Module Terraform (`azurerm`) Architecture](#6-phase-4-multi-module-terraform-azurerm-architecture)
7. [Phase 5: Policy-as-Code & CI/CD Security Gates](#7-phase-5-policy-as-code--cicd-security-gates)
8. [Phase 6: Testing All 29 Services & In-Cluster AI Workload Verification](#8-phase-6-testing-all-29-services--in-cluster-ai-workload-verification)
9. [Phase 7: Automated Compliance Evidence & Troubleshooting](#9-phase-7-automated-compliance-evidence--troubleshooting)

---

## 1. Architectural Topology

```mermaid
flowchart TB
    subgraph Host["Linux Host (Ubuntu 22.04 / 24.04 LTS)"]
        CA["Trusted Self-Signed CA\n(/_floci/tls-cert -> /usr/local/share/ca-certificates/)"]
        TF["Multi-Module Terraform (azurerm)\n+ OPA / Checkov / Gitleaks"]
        CLI["Azure CLI / cURL Wire Auditor"]

        subgraph K8s["Kubernetes Cluster (kind OR kubeadm + Calico CNI)"]
            subgraph FlociNS["Namespace: floci-system"]
                CM["ConfigMap: floci-az-config\n(FLOCI_AZ_TLS_ENABLED=true)"]
                SS["StatefulSet: floci-az-0 (:4577 HTTP+HTTPS)\n+ /var/run/docker.sock"]
                SVC["Service: floci-az\nClusterIP :4577 | NodePort :30577"]
                CM --> SS --> SVC
            end

            subgraph AINS["Namespace: ai-workloads (NetworkPolicy Enforced)"]
                AI["AI Inference / RAG Pod\n(Managed Identity + Key Vault + Blob)"]
                JOB["Job: azure-29-services-verifier\n(In-Cluster Wire + SDK Audit)"]
            end
        end

        CA -.-> TF
        TF -->|"HTTPS/HTTP :4577 (NodePort :30577)"| SVC
        CLI -->|"HTTP/HTTPS :4577"| SVC
        AI -->|"ClusterIP :4577"| SVC
        JOB -->|"ClusterIP :4577"| SVC
    end
```

---

## 2. Supported 29 Azure Services & Security Matrix

**Floci-AZ** emulates **29 Azure services** on unified port `4577` (supporting both ARM Management Plane `/subscriptions/...` and Data Plane `/{account}-service/...`):

| Security / AI Layer | Floci-AZ Emulated Services (All 29) | Security & Compliance Controls Tested |
| :--- | :--- | :--- |
| **Identity & Access** | `Microsoft Entra ID (OIDC)`, `Microsoft Graph API`, `Azure Managed Identities (+ IMDS)` | OAuth2 `client_credentials` tokens, RBAC/directory queries, user-assigned managed identities & IMDS token retrieval |
| **Secrets & Config** | `Azure Key Vault`, `Azure App Configuration` | Secret versioning, RSA key generation/ops, feature flags & labeled configuration without plaintext secrets |
| **Data & Vector Stores** | `Blob Storage`, `Queue Storage`, `Table Storage`, `Cosmos DB`, `Azure SQL`, `PostgreSQL`, `MySQL`, `MariaDB`, `Redis` | Private storage containers, SQL/Postgres firewall rules, TLS connections, Redis ACLs/ports, Cosmos DB partition isolation |
| **Networking & Edge** | `Virtual Network (VNet, Subnets, Public IPs, NSGs)`, `Azure API Management (APIM)`, `K8s Calico NetworkPolicy` | NSG ingress/egress definitions, APIM gateway policies, real L3/L4 isolation enforced by Calico in `kind`/`kubeadm` |
| **AI & Compute** | `AKS`, `Azure Container Instances (ACI)`, `Azure Container Apps`, `Azure Functions`, `Virtual Machines`, `ACR` | Private ACR image registry, AKS control-plane kubeconfig, non-root ACI/Container Apps, isolated compute specs |
| **Messaging & Events** | `Service Bus`, `Event Hubs`, `Event Grid`, `SignalR Service` | Topic/queue access policies, CloudEvents routing, streaming namespace isolation |
| **Governance & Monitoring** | `Azure Resource Manager (ARM)`, `Azure Monitor`, `ACS Email` | Resource group hierarchy, diagnostic settings (`microsoft.insights/diagnosticSettings`), security alert email dispatch |

---

## 3. Phase 1: Linux Host, Kernel & TLS CA Preparation

```bash
# 1. Kernel modules & sysctl for Kubernetes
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

# 3. Install core utilities + DevSecOps tools
sudo apt-get update -y
sudo apt-get install -y curl wget git jq ca-certificates apt-transport-https conntrack
```

> **Important for Terraform `azurerm`:** Because the Terraform `azurerm` provider performs HTTPS metadata discovery (`GET https://<metadata_host>/metadata/endpoints`), `floci-az` must run with `FLOCI_AZ_TLS_ENABLED=true`, and your host must trust its self-signed CA certificate (configured in Phase 3 right after deployment).

---

## 4. Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)

### Track A: `kind` Multi-Node Cluster

Create `k8s/kind-azure-cluster.yaml`:

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: ai-sec-azure
networking:
  disableDefaultCNI: true
  podSubnet: "192.168.0.0/16"
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 30577
        hostPort: 4577
        protocol: TCP
  - role: worker
    extraMounts:
      - hostPath: /var/run/docker.sock
        containerPath: /var/run/docker.sock
  - role: worker
```

```bash
kind create cluster --config k8s/kind-azure-cluster.yaml
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl wait --for=condition=Ready nodes --all --timeout=180s
```

### Track B: `kubeadm` Cluster ("The Hard Way")

```bash
# Configure containerd (SystemdCgroup = true), initialize kubeadm, and apply Calico CNI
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

## 5. Phase 3: Deploying Floci-AZ (with TLS Sniffing Proxy) in Kubernetes

Create `k8s/azure/floci-az.yaml`:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: floci-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: floci-az-config
  namespace: floci-system
data:
  FLOCI_AZ_TLS_ENABLED: "true"
  FLOCI_AZ_PORT: "4577"
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: floci-az
  namespace: floci-system
spec:
  serviceName: floci-az
  replicas: 1
  selector:
    matchLabels:
      app: floci-az
  template:
    metadata:
      labels:
        app: floci-az
    spec:
      containers:
        - name: floci-az
          image: floci/floci-az:latest
          ports:
            - containerPort: 4577
              name: azure-api
          envFrom:
            - configMapRef:
                name: floci-az-config
          volumeMounts:
            - name: floci-az-data
              mountPath: /app/data
            - name: docker-sock
              mountPath: /var/run/docker.sock
          readinessProbe:
            httpGet:
              path: /health
              port: 4577
            initialDelaySeconds: 5
            periodSeconds: 5
      volumes:
        - name: floci-az-data
          emptyDir: {}
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
            type: Socket
---
apiVersion: v1
kind: Service
metadata:
  name: floci-az
  namespace: floci-system
spec:
  type: NodePort
  selector:
    app: floci-az
  ports:
    - name: azure-api
      port: 4577
      targetPort: 4577
      nodePort: 30577
```

Deploy, expose on `localhost:4577`, and **trust the Floci-AZ TLS CA certificate**:

```bash
kubectl apply -f k8s/azure/floci-az.yaml
kubectl -n floci-system rollout status statefulset/floci-az

# For kubeadm, forward port 4577:
kubectl -n floci-system port-forward svc/floci-az 4577:4577 &

# Trust the self-signed TLS certificate on Ubuntu for Terraform azurerm provider
curl -sf http://localhost:4577/_floci/tls-cert -o floci-az.crt
sudo cp floci-az.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates

# Verify both HTTP and HTTPS endpoints
curl -sf http://localhost:4577/health
curl -sf https://localhost:4577/health
```

---

## 6. Phase 4: Multi-Module Terraform (`azurerm`) Architecture

### 6.1 Directory Layout

```text
terraform/azure/
├── providers.tf                       # azurerm provider configured with metadata_host = localhost:4577
├── environments/
│   └── lab/
│       ├── main.tf                    # Composes all 6 security & AI modules
│       ├── variables.tf
│       └── outputs.tf
└── modules/
    ├── identity-iam/                  # User-assigned Managed Identities, Entra/RBAC scope
    ├── secrets-kms/                   # Key Vault, RSA Keys, Secrets, App Configuration
    ├── network-isolation/             # VNet, Subnets, NSGs, APIM + K8s Calico NetworkPolicy
    ├── data-ai-storage/               # Storage Account/Blob/Queue/Table, CosmosDB, Postgres/SQL, Redis
    ├── ai-compute-workloads/          # ACR, AKS, ACI, Container Apps, Azure Functions, VMs
    └── logging-monitoring-secops/     # Azure Monitor diagnostic settings, Service Bus/Event Grid alerts
```

### 6.2 `providers.tf`

```hcl
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.10"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.35"
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy = true
    }
  }

  metadata_host              = var.floci_az_host # e.g. "localhost:4577"
  skip_provider_registration = true

  tenant_id       = "00000000-0000-0000-0000-000000000002"
  subscription_id = "00000000-0000-0000-0000-000000000001"
  client_id       = "00000000-0000-0000-0000-000000000000"
  client_secret   = "emulated-secret"
}

provider "kubernetes" {
  config_path = "~/.kube/config"
}
```

### 6.3 Example Module Composition (`environments/lab/main.tf`)

```hcl
resource "azurerm_resource_group" "ai_sec" {
  name     = "ai-sec-${var.environment}-rg"
  location = var.location
}

module "identity_iam" {
  source              = "../../modules/identity-iam"
  resource_group_name = azurerm_resource_group.ai_sec.name
  location            = azurerm_resource_group.ai_sec.location
  environment         = var.environment
}

module "secrets_kms" {
  source              = "../../modules/secrets-kms"
  resource_group_name = azurerm_resource_group.ai_sec.name
  location            = azurerm_resource_group.ai_sec.location
  tenant_id           = var.tenant_id
  principal_id        = module.identity_iam.ai_workload_principal_id
}

module "network_isolation" {
  source              = "../../modules/network-isolation"
  resource_group_name = azurerm_resource_group.ai_sec.name
  location            = azurerm_resource_group.ai_sec.location
  namespace           = "ai-workloads"
  floci_ns            = "floci-system"
}

module "data_ai_storage" {
  source              = "../../modules/data-ai-storage"
  resource_group_name = azurerm_resource_group.ai_sec.name
  location            = azurerm_resource_group.ai_sec.location
  subnet_id           = module.network_isolation.ai_subnet_id
}

module "ai_compute_workloads" {
  source              = "../../modules/ai-compute-workloads"
  resource_group_name = azurerm_resource_group.ai_sec.name
  location            = azurerm_resource_group.ai_sec.location
  identity_id         = module.identity_iam.ai_workload_identity_id
  acr_login_server    = module.ai_compute_workloads.acr_login_server
  subnet_id           = module.network_isolation.ai_subnet_id
}

module "logging_monitoring_secops" {
  source              = "../../modules/logging-monitoring-secops"
  resource_group_name = azurerm_resource_group.ai_sec.name
  location            = azurerm_resource_group.ai_sec.location
  target_resource_ids = [module.secrets_kms.key_vault_id, module.data_ai_storage.storage_account_id]
}
```

### 6.4 Key Security Controls Inside Each Module

- **`identity-iam`**: User-assigned Managed Identity (`azurerm_user_assigned_identity`) for AI pods + least-privilege role assignments.
- **`secrets-kms`**: `azurerm_key_vault` with RBAC/access policies scoped to the Managed Identity, `azurerm_key_vault_key` (RSA-2048/4096), `azurerm_key_vault_secret`, and `azurerm_app_configuration`.
- **`network-isolation`**: `azurerm_virtual_network`, isolated AI subnets, `azurerm_network_security_group` denying public SSH/RDP and restricting AI ports, `azurerm_api_management`, plus Calico `kubernetes_network_policy`.
- **`data-ai-storage`**: `azurerm_storage_account` (`min_tls_version = "TLS1_2"`, `allow_nested_items_to_be_public = false`), `azurerm_cosmosdb_account`, `azurerm_postgresql_flexible_server`, `azurerm_mssql_server`, `azurerm_redis_cache` (`non_ssl_port_enabled = false`).
- **`ai-compute-workloads`**: `azurerm_container_registry` (`admin_enabled = false` in prod), `azurerm_kubernetes_cluster` (AKS), `azurerm_container_app`, `azurerm_container_group` (ACI), `azurerm_linux_function_app`.
- **`logging-monitoring-secops`**: `azurerm_monitor_diagnostic_setting`, `azurerm_servicebus_namespace`, `azurerm_eventgrid_topic`.

---

## 7. Phase 5: Policy-as-Code & CI/CD Security Gates

```bash
cd terraform/azure/environments/lab
terraform init
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

# Run security & Policy-as-Code gates before apply
gitleaks detect --source . --verbose
terraform fmt -check -recursive
checkov -d terraform/azure/ --framework terraform --compact
conftest test tfplan.json -p policies/opa/azure/
```

Sample `policies/opa/azure/ai_security.rego`:

```rego
package main

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "azurerm_storage_account"
  rc.change.after.min_tls_version != "TLS1_2"
  msg := sprintf("Storage account %s must enforce TLS1_2", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "azurerm_storage_account"
  rc.change.after.allow_nested_items_to_be_public == true
  msg := sprintf("Storage account %s must disallow public blob access", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "azurerm_redis_cache"
  rc.change.after.non_ssl_port_enabled == true
  msg := sprintf("Redis cache %s must disable non-SSL port", [rc.address])
}
```

Apply once green:

```bash
terraform apply tfplan.binary
```

---

## 8. Phase 6: Testing All 29 Services & In-Cluster AI Workload Verification

### 8.1 Raw Wire Protocol Verification (All 29 Services)

Floci-AZ exposes both ARM (`/subscriptions/...`) and data-plane routes (`/{account}-keyvault`, `/{account}-cosmos`, etc.). Run a smoke check across all planes:

```bash
FLOCI="http://localhost:4577"
SUB="00000000-0000-0000-0000-000000000001"
RG="ai-sec-lab-rg"
AUTH="Authorization: Bearer floci-dev-token"

# 1. Entra ID OIDC token & Graph API
curl -sf -X POST "$FLOCI/00000000-0000-0000-0000-000000000002/oauth2/v2.0/token" \
  -d "grant_type=client_credentials&client_id=test&client_secret=test" | jq .
curl -sf -H "$AUTH" "$FLOCI/v1.0/users" | jq .

# 2. Managed Identity IMDS Token
curl -sf -H "Metadata: true" "$FLOCI/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/" | jq .

# 3. Key Vault Secret + RSA Key
curl -sf -X PUT -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"value":"super-secret-llm-key"}' "$FLOCI/aivault-keyvault/secrets/openai-key?api-version=7.4" | jq .

# 4. ARM Resources (VNet, AKS, SQL, Postgres, ACR, Monitor)
curl -sf -H "$AUTH" "$FLOCI/subscriptions/$SUB/resourceGroups/$RG/resources?api-version=2021-04-01" | jq .

# 5. Full 29-Service Suite (if using floci-service-testlab alongside)
FLOCI_URL="http://localhost:4577" node ../floci-service-testlab/server.js --cli
```

### 8.2 In-Cluster AI Workload & NetworkPolicy Verification Job

Deploy `k8s/azure/verify-job.yaml` inside namespace `ai-workloads` to verify:
1. Pod acquires Managed Identity token from `http://floci-az.floci-system.svc.cluster.local:4577`.
2. Pod fetches secret from Key Vault, reads/writes encrypted Blob & Cosmos DB records, publishes an Event Grid/Service Bus event, and checks Azure Monitor diagnostic settings.
3. Unauthorized cross-namespace/external traffic is dropped by Calico `NetworkPolicy`.

```bash
kubectl apply -f k8s/azure/verify-job.yaml
kubectl -n ai-workloads logs -f job/azure-29-services-verifier
```

---

## 9. Phase 7: Automated Compliance Evidence & Troubleshooting

### 9.1 Generate Audit-Ready Compliance Evidence Bundle

```bash
OUT="compliance/evidence/azure/$(date +%Y%m%d)"
mkdir -p "$OUT"

conftest test terraform/azure/environments/lab/tfplan.json -p policies/opa/azure/ --output json > "$OUT/opa-policy-report.json" || true
checkov -d terraform/azure/ -o json > "$OUT/checkov-scan.json" || true
curl -sf -H "Authorization: Bearer floci-dev-token" \
  "http://localhost:4577/subscriptions/00000000-0000-0000-0000-000000000001/resources?api-version=2021-04-01" \
  > "$OUT/arm-inventory-snapshot.json"
kubectl -n ai-workloads get networkpolicy -o yaml > "$OUT/k8s-networkpolicies.yaml"
```

### 9.2 Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `azurerm` fails with TLS / x509 unknown authority | Host hasn't trusted `floci-az.crt` | Download `/_floci/tls-cert`, copy to `/usr/local/share/ca-certificates/`, run `sudo update-ca-certificates` |
| `metadata/endpoints` fails in Terraform | `FLOCI_AZ_TLS_ENABLED` not `"true"` | Set `FLOCI_AZ_TLS_ENABLED: "true"` in `floci-az-config` ConfigMap and restart StatefulSet |
| Pod inside K8s gets TLS mismatch on `floci-az` svc | Pod lacks `floci-az.crt` in trust store | Mount `floci-az-ca` ConfigMap/Secret into `/etc/ssl/certs/` or set `SSL_CERT_FILE` |

