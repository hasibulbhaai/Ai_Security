# AWS AI Security "The Hard Way" — `kind` / `kubeadm` + Multi-Module Terraform + Floci (`floci-io/floci`)

> **Walkthrough Template** for building, securing, validating, and generating compliance evidence for an **Enterprise AI Cloud Security & DevSecOps** stack on **AWS** locally—without an AWS account or billing—using **Ubuntu Linux**, a real **`kind`** or **`kubeadm`** Kubernetes cluster, **Multi-Module Terraform**, **OPA/Conftest + Checkov**, and **[floci-io/floci](https://github.com/floci-io/floci)** (`port 4566`).

---

## Table of Contents

1. [Architectural Topology](#1-architectural-topology)
2. [Supported AWS Services & Security Matrix](#2-supported-aws-services--security-matrix)
3. [Phase 1: Linux Host & Kernel Preparation](#3-phase-1-linux-host--kernel-preparation)
4. [Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)](#4-phase-2-bootstrapping-kubernetes-kind-vs-kubeadm)
5. [Phase 3: Deploying Floci AWS Emulator into Kubernetes](#5-phase-3-deploying-floci-aws-emulator-into-kubernetes)
6. [Phase 4: Multi-Module Terraform Architecture (End-to-End)](#6-phase-4-multi-module-terraform-architecture-end-to-end)
7. [Phase 5: Policy-as-Code & CI/CD Security Gates](#7-phase-5-policy-as-code--cicd-security-gates)
8. [Phase 6: Testing Every Service & In-Cluster AI Workload Verification](#8-phase-6-testing-every-service--in-cluster-ai-workload-verification)
9. [Phase 7: Automated Compliance Evidence & Troubleshooting](#9-phase-7-automated-compliance-evidence--troubleshooting)

---

## 1. Architectural Topology

```mermaid
flowchart TB
    subgraph Host["Linux Host (Ubuntu 22.04 / 24.04 LTS)"]
        TF["Multi-Module Terraform + OPA / Checkov / Gitleaks"]
        CLI["AWS CLI v2 / boto3 / cURL"]

        subgraph K8s["Kubernetes Cluster (kind OR kubeadm + Calico CNI)"]
            subgraph FlociNS["Namespace: floci-system"]
                CM["ConfigMap: floci-aws-config"]
                SS["StatefulSet: floci-aws-0 (:4566)\n+ /var/run/docker.sock"]
                SVC["Service: floci-aws\nClusterIP :4566 | NodePort :30566"]
                CM --> SS --> SVC
            end

            subgraph AINS["Namespace: ai-workloads (NetworkPolicy Enforced)"]
                AI["AI Inference / RAG Pod\n(boto3 -> floci-aws:4566)"]
                JOB["Job: aws-security-e2e-verifier\n(All-Services & Evidence Runner)"]
            end
        end

        TF -->|"NodePort :30566 / localhost:4566"| SVC
        CLI -->|"NodePort :30566"| SVC
        AI -->|"ClusterIP :4566"| SVC
        JOB -->|"ClusterIP :4566"| SVC
    end
```

---

## 2. Supported AWS Services & Security Matrix

All services below are exercised against **Floci** (`http://localhost:4566` externally, `http://floci-aws.floci-system.svc.cluster.local:4566` inside Kubernetes):

| Security / AI Layer | Floci Emulated AWS Services | Security & Compliance Controls Tested |
| :--- | :--- | :--- |
| **Identity & Access** | `IAM`, `STS`, `IAM Identity Center (SSO)` | Least-privilege roles, trust policies, `AssumeRole`, `GetCallerIdentity`, permission boundaries, OIDC simulation |
| **Secrets & Encryption** | `KMS`, `Secrets Manager`, `SSM Parameter Store` | Customer-managed symmetric/asymmetric keys (`GenerateDataKey`, `Encrypt`/`Decrypt`), key rotation, secret versioning |
| **Data & Vector Storage** | `S3`, `DynamoDB`, `RDS (Postgres/MySQL)`, `OpenSearch`, `Athena` | Bucket encryption (SSE-KMS), public access block, bucket policies, versioning, encrypted metadata & vector stores |
| **Networking & Edge** | `EC2` (Security Groups), `API Gateway`, `K8s Calico NetworkPolicy` | SG rules (`FLOCI_NETWORK_SECURITY_GROUP_ENFORCEMENT_ENABLED`), API throttling/auth; real L3/L4 isolation via K8s Calico |
| **AI & Compute** | `Bedrock` (Control Plane), `SageMaker` (Container-backed), `Lambda`, `ECS`, `EKS` | Bedrock Guardrails (`CreateGuardrail`), SageMaker `/opt/ml` training & inference containers, non-root Lambda/container execution |
| **Eventing & Pipelines** | `SQS`, `SNS`, `EventBridge`, `Step Functions`, `Kinesis`, `MSK` | KMS-encrypted queues/topics, DLQs, event-driven security alert routing |
| **Logging, Detection & CSPM** | `CloudTrail`, `CloudWatch Logs`, `GuardDuty`, `Security Hub` | Trail delivery to encrypted S3, `LookupEvents` audit validation, GuardDuty detectors & malware protection, Security Hub findings |

> **Emulator Note:** Floci focuses on AWS control/data planes and container-backed runtimes (Lambda, SageMaker, RDS, MSK, Athena). Complex hypervisor routing (VPC route tables, NAT gateways, VPC peering) is not emulated at the AWS packet level—use **Calico NetworkPolicies** in `kind`/`kubeadm` for real packet-level zero-trust segmentation.

---

## 3. Phase 1: Linux Host & Kernel Preparation

Execute on Ubuntu 22.04/24.04 LTS before creating either cluster:

```bash
# 1. Load required kernel modules
sudo modprobe overlay
sudo modprobe br_netfilter

cat <<EOF | sudo tee /etc/modules-load.d/k8s.conf
overlay
br_netfilter
EOF

# 2. Kernel sysctl flags for Kubernetes pod bridging and IP forwarding
cat <<EOF | sudo tee /etc/sysctl.d/99-kubernetes-cri.conf
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1
EOF
sudo sysctl --system

# 3. Disable swap (mandatory for kubeadm)
sudo swapoff -a
sudo sed -i '/ swap / s/^\(.*\)$/#\1/g' /etc/fstab

# 4. Install base tooling (Terraform, AWS CLI, Policy-as-Code, jq, Docker)
sudo apt-get update -y
sudo apt-get install -y curl wget git jq unzip ca-certificates gnupg lsb-release conntrack apt-transport-https
```

Install the DevSecOps toolchain (`terraform`, `tflint`, `conftest`, `checkov`, `gitleaks`, `awscli`, `kubectl`):

```bash
# Verify versions after installing via apt/pip/binary releases
terraform version
tflint --version
conftest --version
checkov --version
gitleaks version
aws --version
kubectl version --client
```

---

## 4. Phase 2: Bootstrapping Kubernetes (`kind` vs `kubeadm`)

Choose **Track A** for fast single-host multi-node testing (`kind`) or **Track B** for full production-grade cluster bootstrapping (`kubeadm`). Both install **Calico CNI** so Kubernetes `NetworkPolicy` enforcement actually drops unauthorized pod traffic.

### Track A: `kind` Multi-Node Cluster (with Docker Socket & NodePort Mapping)

Create `k8s/kind-aws-cluster.yaml`:

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: ai-sec-aws
networking:
  disableDefaultCNI: true   # Disable kindnet so Calico enforces NetworkPolicies
  podSubnet: "192.168.0.0/16"
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: 30566
        hostPort: 4566
        protocol: TCP
      - containerPort: 30080
        hostPort: 8080
        protocol: TCP
  - role: worker
    extraMounts:
      - hostPath: /var/run/docker.sock
        containerPath: /var/run/docker.sock
  - role: worker
```

Bootstrap `kind` + Calico:

```bash
kind create cluster --config k8s/kind-aws-cluster.yaml
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml
kubectl wait --for=condition=Ready nodes --all --timeout=180s
```

### Track B: `kubeadm` Cluster ("The Hard Way" from Scratch)

Run on the **control-plane** node (with `containerd` configured for `SystemdCgroup = true`):

```bash
# 1. Configure containerd with SystemdCgroup = true
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml >/dev/null
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
sudo systemctl restart containerd && sudo systemctl enable containerd

# 2. Install kubelet, kubeadm, kubectl (v1.30+ repo) and hold versions
sudo apt-mark hold kubelet kubeadm kubectl

# 3. Initialize control plane
sudo kubeadm init \
  --pod-network-cidr=192.168.0.0/16 \
  --apiserver-advertise-address=$(hostname -I | awk '{print $1}')

# 4. Configure kubeconfig
mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

# 5. Install Calico CNI for real NetworkPolicy enforcement
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml

# 6. Single-node lab only: allow scheduling on control plane (skip if joining workers)
kubectl taint nodes --all node-role.kubernetes.io/control-plane- || true

# On worker nodes, run the printed `kubeadm join <IP>:6443 --token ... --discovery-token-ca-cert-hash ...`
```

---

## 5. Phase 3: Deploying Floci AWS Emulator into Kubernetes

Create `k8s/aws/floci-aws.yaml` to deploy Floci on port `4566` and NodePort `30566` with Docker socket access (required for SageMaker containers, Lambda execution, RDS Postgres/MySQL, MSK, and Athena):

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: floci-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: floci-aws-config
  namespace: floci-system
data:
  FLOCI_PORT: "4566"
  FLOCI_HOST: "0.0.0.0"
  FLOCI_STORAGE_PERSISTENT: "true"
  FLOCI_IAM_ENFORCEMENT_ENABLED: "true"
  FLOCI_NETWORK_SECURITY_GROUP_ENFORCEMENT_ENABLED: "true"
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: floci-aws
  namespace: floci-system
spec:
  serviceName: floci-aws
  replicas: 1
  selector:
    matchLabels:
      app: floci-aws
  template:
    metadata:
      labels:
        app: floci-aws
    spec:
      containers:
        - name: floci
          image: floci/floci:latest
          ports:
            - containerPort: 4566
              name: aws-api
          envFrom:
            - configMapRef:
                name: floci-aws-config
          volumeMounts:
            - name: floci-data
              mountPath: /app/data
            - name: docker-sock
              mountPath: /var/run/docker.sock
          readinessProbe:
            httpGet:
              path: /_floci/health
              port: 4566
            initialDelaySeconds: 5
            periodSeconds: 5
      volumes:
        - name: floci-data
          emptyDir: {}
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
            type: Socket
---
apiVersion: v1
kind: Service
metadata:
  name: floci-aws
  namespace: floci-system
spec:
  type: NodePort
  selector:
    app: floci-aws
  ports:
    - name: aws-api
      port: 4566
      targetPort: 4566
      nodePort: 30566
```

Apply and verify health:

```bash
kubectl apply -f k8s/aws/floci-aws.yaml
kubectl -n floci-system rollout status statefulset/floci-aws

# For kubeadm (if not using kind hostPort 4566), port-forward or use <NODE_IP>:30566:
kubectl -n floci-system port-forward svc/floci-aws 4566:4566 &
curl -sf http://localhost:4566/_floci/health | jq .
```

---

## 6. Phase 4: Multi-Module Terraform Architecture (End-to-End)

### 6.1 Directory Layout

```text
terraform/aws/
├── providers.tf                       # Shared AWS provider targeting Floci :4566
├── environments/
│   └── lab/
│       ├── main.tf                    # Composes all 6 security & AI modules
│       ├── variables.tf
│       └── outputs.tf
└── modules/
    ├── identity-iam/                  # IAM roles, least-privilege policies, OIDC/STS
    ├── secrets-kms/                   # KMS CMK + rotation, Secrets Manager, SSM
    ├── network-isolation/             # Security groups + K8s Calico NetworkPolicies
    ├── data-ai-storage/               # Encrypted S3, DynamoDB, RDS, OpenSearch, SQS/SNS
    ├── ai-compute-workloads/          # Bedrock Guardrails, SageMaker, Lambda, EventBridge
    └── logging-monitoring-secops/     # CloudTrail -> S3, GuardDuty, Security Hub, CloudWatch
```

### 6.2 `providers.tf` (Routing Every AWS Service to Floci)

```hcl
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.35"
    }
  }
}

provider "aws" {
  region                      = var.aws_region
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  endpoints {
    apigateway     = var.floci_endpoint
    athena         = var.floci_endpoint
    bedrock        = var.floci_endpoint
    cloudtrail     = var.floci_endpoint
    cloudwatch     = var.floci_endpoint
    cloudwatchlogs = var.floci_endpoint
    dynamodb       = var.floci_endpoint
    ec2            = var.floci_endpoint
    ecs            = var.floci_endpoint
    eks            = var.floci_endpoint
    events         = var.floci_endpoint
    guardduty      = var.floci_endpoint
    iam            = var.floci_endpoint
    kinesis        = var.floci_endpoint
    kms            = var.floci_endpoint
    lambda         = var.floci_endpoint
    opensearch     = var.floci_endpoint
    rds            = var.floci_endpoint
    s3             = var.floci_endpoint
    sagemaker      = var.floci_endpoint
    secretsmanager = var.floci_endpoint
    securityhub    = var.floci_endpoint
    sns            = var.floci_endpoint
    sqs            = var.floci_endpoint
    ssm            = var.floci_endpoint
    stepfunctions  = var.floci_endpoint
    sts            = var.floci_endpoint
  }
}

provider "kubernetes" {
  config_path = "~/.kube/config"
}
```

### 6.3 Example Module Contracts (`environments/lab/main.tf`)

```hcl
module "secrets_kms" {
  source      = "../../modules/secrets-kms"
  environment = var.environment
  project     = var.project
}

module "identity_iam" {
  source          = "../../modules/identity-iam"
  environment     = var.environment
  kms_key_arn     = module.secrets_kms.ai_kms_key_arn
  secret_arn      = module.secrets_kms.model_api_secret_arn
  data_bucket_arn = module.data_ai_storage.rag_bucket_arn
}

module "network_isolation" {
  source         = "../../modules/network-isolation"
  namespace      = "ai-workloads"
  floci_ns       = "floci-system"
  allowed_ports  = [4566, 8080]
}

module "data_ai_storage" {
  source      = "../../modules/data-ai-storage"
  environment = var.environment
  kms_key_arn = module.secrets_kms.ai_kms_key_arn
}

module "ai_compute_workloads" {
  source              = "../../modules/ai-compute-workloads"
  environment         = var.environment
  execution_role_arn  = module.identity_iam.ai_workload_role_arn
  kms_key_arn         = module.secrets_kms.ai_kms_key_arn
  rag_bucket_name     = module.data_ai_storage.rag_bucket_name
  security_group_id   = module.network_isolation.ai_sg_id
}

module "logging_monitoring_secops" {
  source          = "../../modules/logging-monitoring-secops"
  environment     = var.environment
  kms_key_arn     = module.secrets_kms.ai_kms_key_arn
  audit_bucket_id = module.data_ai_storage.audit_bucket_id
}
```

### 6.4 Key Security Patterns Inside Each Module

- **`modules/secrets-kms`**:
  - `aws_kms_key` with `enable_key_rotation = true` and strict key policy scoped to `ai-workload-role` and `cloudtrail.amazonaws.com`.
  - `aws_secretsmanager_secret` encrypted with `kms_key_id`, plus `aws_ssm_parameter` (`SecureString`) for runtime config.
- **`modules/identity-iam`**:
  - `aws_iam_role` with explicit trust policy (`sts:AssumeRole` / OIDC condition), **zero** `*:*` wildcards, scoped to specific bucket ARNs, KMS key ARN, and Secret ARN.
- **`modules/network-isolation`**:
  - `aws_security_group` restricting egress/ingress.
  - `kubernetes_network_policy` (Calico-enforced) with default-deny ingress/egress in `ai-workloads`, allowing egress *only* to `floci-system:4566` and `kube-dns:53`.
- **`modules/data-ai-storage`**:
  - `aws_s3_bucket` + `aws_s3_bucket_public_access_block` (all 4 flags `true`) + `aws_s3_bucket_server_side_encryption_configuration` (`aws:kms`) + `aws_s3_bucket_versioning`.
  - `aws_dynamodb_table` (SSE KMS enabled), `aws_sqs_queue` (KMS encrypted + DLQ), `aws_sns_topic` (KMS encrypted), `aws_rds_instance` (encrypted storage), `aws_opensearch_domain` (encryption at rest + node-to-node).
- **`modules/ai-compute-workloads`**:
  - `aws_bedrock_guardrail` blocking PII, prompt injection patterns, and denied topics.
  - `aws_sagemaker_model` / `aws_lambda_function` running under `execution_role_arn` with KMS-encrypted environment variables.
- **`modules/logging-monitoring-secops`**:
  - `aws_cloudtrail` logging management + S3 data events into encrypted `audit_bucket_id`.
  - `aws_guardduty_detector` + `aws_securityhub_account` + `aws_cloudwatch_log_group` (KMS-encrypted, retention >= 90 days).

Deploy the multi-module stack:

```bash
cd terraform/aws/environments/lab
terraform init
terraform plan -var="floci_endpoint=http://localhost:4566" -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
```

---

## 7. Phase 5: Policy-as-Code & CI/CD Security Gates

Run automated checks **before** `terraform apply`:

```bash
# 1. Secret scanning
gitleaks detect --source . --verbose

# 2. Terraform formatting & linting
terraform fmt -check -recursive
tflint --recursive

# 3. Static IaC scanning (Checkov / Trivy)
checkov -d terraform/aws/ --framework terraform --compact

# 4. OPA / Conftest evaluation against the compiled Terraform Plan JSON
conftest test terraform/aws/environments/lab/tfplan.json -p policies/opa/aws/
```

Sample `policies/opa/aws/ai_security.rego`:

```rego
package main

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "aws_s3_bucket_public_access_block"
  rc.change.after.block_public_acls != true
  msg := sprintf("S3 bucket %s must block public ACLs", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "aws_kms_key"
  rc.change.after.enable_key_rotation != true
  msg := sprintf("KMS key %s must enable automatic rotation", [rc.address])
}

deny[msg] {
  rc := input.resource_changes[_]
  rc.type == "aws_iam_policy"
  contains(rc.change.after.policy, "\"Action\":\"*\"")
  msg := sprintf("IAM policy %s must not grant wildcard Action:*", [rc.address])
}
```

Once all Policy-as-Code gates pass:

```bash
terraform apply tfplan.binary
```

---

## 8. Phase 6: Testing Every Service & In-Cluster AI Workload Verification

### 8.1 Host-Side Wire & CLI Audit Across Services

```bash
export AWS_ENDPOINT_URL="http://localhost:4566"
export AWS_ACCESS_KEY_ID="test"
export AWS_SECRET_ACCESS_KEY="test"
export AWS_DEFAULT_REGION="us-east-1"

# 1. Identity & STS
aws sts get-caller-identity
aws iam list-roles

# 2. KMS Encrypt / Decrypt & Secrets Manager
KEY_ID=$(aws kms list-keys --query 'Keys[0].KeyId' --output text)
CIPHER=$(aws kms encrypt --key-id "$KEY_ID" --plaintext fileb://<(echo -n "ai-secret-payload") --query CiphertextBlob --output text)
aws kms decrypt --ciphertext-blob "$CIPHER" --query Plaintext --output text | base64 -d
aws secretsmanager list-secrets

# 3. S3 Security & Data Flow
aws s3 ls
aws s3api get-public-access-block --bucket $(aws s3api list-buckets --query 'Buckets[0].Name' --output text)

# 4. Bedrock Guardrails & SageMaker
aws bedrock list-guardrails
aws sagemaker list-models

# 5. CloudTrail, GuardDuty & Security Hub
aws cloudtrail lookup-events --max-results 10
aws guardduty list-detectors
aws securityhub get-findings --max-results 5
```

### 8.2 In-Cluster AI Workload & NetworkPolicy Verification

Deploy a verification Job inside `ai-workloads` (`k8s/aws/verify-job.yaml`) that:
1. Connects to `http://floci-aws.floci-system.svc.cluster.local:4566` using `boto3`.
2. Assumes the scoped AI workload IAM role via STS (`AssumeRole`).
3. Fetches the model secret from Secrets Manager, encrypts/decrypts payload via KMS, reads/writes to the KMS-encrypted RAG S3 bucket, pushes an event to SQS/EventBridge, and verifies `CloudTrail` recorded the S3/IAM API calls.
4. Attempts an unauthorized connection (e.g., to another namespace or external IP) to confirm **Calico NetworkPolicy** blocks egress.

```bash
kubectl apply -f k8s/aws/verify-job.yaml
kubectl -n ai-workloads logs -f job/aws-security-e2e-verifier
```

---

## 9. Phase 7: Automated Compliance Evidence & Troubleshooting

### 9.1 Generate Audit-Ready Compliance Evidence Bundle

```bash
mkdir -p compliance/evidence/aws/$(date +%Y%m%d)
OUT="compliance/evidence/aws/$(date +%Y%m%d)"

conftest test terraform/aws/environments/lab/tfplan.json -p policies/opa/aws/ --output json > "$OUT/opa-policy-report.json" || true
checkov -d terraform/aws/ -o json > "$OUT/checkov-scan.json" || true
aws --endpoint-url=http://localhost:4566 cloudtrail lookup-events --max-results 50 > "$OUT/cloudtrail-events.json"
aws --endpoint-url=http://localhost:4566 iam get-account-authorization-details > "$OUT/iam-snapshot.json"
kubectl -n ai-workloads get networkpolicy -o yaml > "$OUT/k8s-networkpolicies.yaml"
```

### 9.2 Common Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `connection refused` on `:4566` | `kubeadm` without hostPort mapping or pod not ready | Run `kubectl -n floci-system port-forward svc/floci-aws 4566:4566` or target `<NODE_IP>:30566` |
| SageMaker / Lambda / RDS fails inside K8s | Missing `/var/run/docker.sock` mount on worker/pod | Ensure `kind` `extraMounts` or `kubeadm` node socket mount is present |
| Calico NetworkPolicy doesn't block traffic | Default `kindnet` CNI still active | Recreate `kind` with `disableDefaultCNI: true` and install Calico |
| Terraform hits real AWS endpoints | Missing service entry in `endpoints {}` block | Add the exact service key under `provider "aws" { endpoints { ... } }` |

