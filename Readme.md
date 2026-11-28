# Enterprise AI Cloud Security & DevSecOps Platform

A modular Cloud Security and DevSecOps repository for securing enterprise AI platforms and AI workloads end-to-end—from security requirements and reusable Infrastructure-as-Code (IaC) modules to Policy-as-Code enforcement, secure workload onboarding, automated CI/CD validation, and continuous compliance evidence generation.

---

## Table of Contents

- [Overview](#overview)
- [Core Security Domains](#core-security-domains)
- [Cloud "The Hard Way" Walkthrough Templates (Floci + `kind`/`kubeadm` + Terraform)](#cloud-the-hard-way-walkthrough-templates-floci--kindkubeadm--terraform)
- [Repository Structure](#repository-structure)
- [End-to-End Implementation Lifecycle](#end-to-end-implementation-lifecycle)
- [Key Components](#key-components)
  - [1. Reusable Terraform & IaC Security Modules](#1-reusable-terraform--iac-security-modules)
  - [2. Policy-as-Code (PaC) Libraries](#2-policy-as-code-pac-libraries)
  - [3. AI Workload Onboarding Templates](#3-ai-workload-onboarding-templates)
  - [4. CI/CD Security Validation & Enforcement](#4-cicd-security-validation--enforcement)
  - [5. Continuous Compliance & Evidence Generation](#5-continuous-compliance--evidence-generation)
- [Getting Started](#getting-started)
- [Collaboration & Governance](#collaboration--governance)

---

## Overview

Enterprise AI platforms introduce unique security challenges across model training, inference endpoints, vector stores, data pipelines, and orchestration layers. This project establishes standardized, repeatable, and automated security guardrails so AI platform engineers and architects can build and ship AI workloads securely by default.

### Objectives

- **Secure by Default**: Provide vetted Terraform/IaC modules and configuration baselines for all AI infrastructure.
- **Automated Guardrails**: Enforce security policies automatically in pull requests, IaC plans, and deployment pipelines.
- **Frictionless Onboarding**: Accelerate safe delivery with reusable AI workload onboarding templates and secure deployment pipelines.
- **Continuous Compliance**: Automate configuration validation and audit-ready security evidence generation.

---

## Core Security Domains

| Domain | Scope & Controls |
| :--- | :--- |
| **Identity & Workload Permissions** | Least-privilege IAM roles, OIDC/workload identity federation, service-to-service auth, RBAC boundaries for training/inference workloads. |
| **Secrets Management** | Centralized secret storage, dynamic credentials, automated rotation, and elimination of hardcoded API keys/tokens in notebooks or pipelines. |
| **Encryption** | KMS-managed keys (CMK) for data at rest (object storage, vector DBs, model registries, volumes) and TLS 1.2+/mTLS for data in transit. |
| **Networking** | Private endpoints, VPC isolation, micro-segmentation, egress controls for model/API traffic, and zero-trust ingress filtering. |
| **Data Access** | Fine-grained dataset access controls, tenant/project isolation, PII/sensitive data protection, and controlled lineage to training/RAG stores. |
| **Logging & Monitoring** | Centralized audit trails, immutable security logs, model/API access telemetry, anomaly detection, and SIEM alerting integrations. |

---

## Cloud "The Hard Way" Walkthrough Templates (Floci + `kind`/`kubeadm` + Terraform)

Execute the full AI Security & DevSecOps stack locally across all 4 clouds without cloud accounts or billing using **[Floci](https://github.com/floci-io)** emulators running inside **`kind`** or **`kubeadm`** clusters (with Calico `NetworkPolicy` enforcement), deployed via **Multi-Module Terraform** and gated by **OPA/Conftest + Checkov**:

| Cloud | Floci Emulator | Port | Walkthrough Template | Covered Services Scope |
| :--- | :--- | :--- | :--- | :--- |
| **AWS** | [`floci-io/floci`](https://github.com/floci-io/floci) | `4566` | [walkthroughs/aws/THE_HARD_WAY_AWS_FLOCI.md](walkthroughs/aws/THE_HARD_WAY_AWS_FLOCI.md) | IAM, STS, KMS, Secrets Manager, SSM, S3, DynamoDB, RDS, OpenSearch, Athena, Bedrock Guardrails, SageMaker, Lambda, ECS, EKS, SQS/SNS, EventBridge, Step Functions, CloudTrail, GuardDuty, Security Hub |
| **Azure** | [`floci-io/floci-az`](https://github.com/floci-io/floci-az) | `4577` | [walkthroughs/azure/THE_HARD_WAY_AZURE_FLOCI.md](walkthroughs/azure/THE_HARD_WAY_AZURE_FLOCI.md) | All 29 services: ARM, Entra ID, Graph API, Managed Identities/IMDS, Key Vault, App Config, Blob/Queue/Table, Cosmos DB, SQL/Postgres/MySQL/MariaDB/Redis, VNet/NSG, APIM, AKS/ACI/Container Apps/Functions/VMs/ACR, Service Bus/Event Hubs/Event Grid/SignalR, Monitor, ACS Email |
| **GCP** | [`floci-io/floci-gcp`](https://github.com/floci-io/floci-gcp) | `4588` | [walkthroughs/gcp/THE_HARD_WAY_GCP_FLOCI.md](walkthroughs/gcp/THE_HARD_WAY_GCP_FLOCI.md) | All 29 services: IAM, IAM Credentials, STS, Firebase Auth, Cloud KMS, Secret Manager, GCS, Firestore, Datastore, Cloud SQL, BigQuery, GKE, Cloud Run, Cloud Functions, Managed Kafka, Pub/Sub, Eventarc, Cloud Tasks/Scheduler, Cloud Logging/Monitoring, Resource Manager, Service Usage, Billing |
| **OCI** | [`floci-io/floci-oci`](https://github.com/floci-io/floci-oci) | `4599` | [walkthroughs/oci/THE_HARD_WAY_OCI_FLOCI.md](walkthroughs/oci/THE_HARD_WAY_OCI_FLOCI.md) | Identity/IAM, Vault/KMS/Secrets, Object Storage, PostgreSQL DB System, Queue, Streaming, OKE (k3s sidecar), Functions (Fn sidecar), Organizations, Governance Rules |

---

## Repository Structure

> **Note:** Target layout for organizing modules, policies, onboarding templates, and automation workflows.

```text
AI_Security/
├── Readme.md
├── walkthroughs/                # Cloud-by-cloud "The Hard Way" Floci + kind/kubeadm + Terraform guides
│   ├── aws/THE_HARD_WAY_AWS_FLOCI.md
│   ├── azure/THE_HARD_WAY_AZURE_FLOCI.md
│   ├── gcp/THE_HARD_WAY_GCP_FLOCI.md
│   └── oci/THE_HARD_WAY_OCI_FLOCI.md
├── docs/
│   ├── architecture/            # Reference architectures and threat models for AI workloads
│   ├── requirements/            # Security control baselines and compliance mappings
│   └── patterns/                # Productionized security patterns co-designed with AI architects
├── terraform/
│   ├── modules/
│   │   ├── identity-iam/        # Workload identities, least-privilege IAM, OIDC bindings
│   │   ├── secrets-kms/         # Secrets manager integrations and CMK encryption modules
│   │   ├── network-isolation/   # Private VPCs, security groups, egress/private-link controls
│   │   ├── data-access/         # Secure storage buckets, vector DB access policies, lakehouse guards
│   │   └── logging-monitoring/  # Audit logging, telemetry sinks, SIEM/alerting hooks
│   └── environments/            # Reference compositions (dev / staging / prod)
├── policies/
│   ├── opa/                     # Open Policy Agent (Rego) rules for Terraform plans & K8s manifests
│   ├── checkov/                 # Custom IaC static analysis checks
│   └── config-baselines/        # Hardened security configuration modules
├── templates/
│   └── ai-workload-onboarding/  # Reusable templates for onboarding new AI services/models/pipelines
├── pipelines/
│   ├── ci-security-gates/       # Reusable CI/CD workflows (SAST, IaC scan, PaC evaluation, secrets scan)
│   └── deployment/              # Secure deployment pipeline definitions with approval & policy gates
└── compliance/
    ├── validation/              # Automated configuration validation & drift checks
    └── evidence-generator/      # Scripts/jobs to collect and export audit-ready compliance evidence
```

---

## End-to-End Implementation Lifecycle

```text
[1. Security Requirements & Threat Modeling]
        │
        ▼
[2. Reusable IaC & Security Config Modules]  ◄── Co-tested with AI Platform Engineers & Architects
        │
        ▼
[3. Policy-as-Code & Automated Controls]
        │
        ▼
[4. CI/CD Validation & Secure Onboarding Pipelines]
        │
        ▼
[5. Production Deployment, Monitoring & Automated Compliance Evidence]
```

Every control is owned end-to-end: translating security requirements into modular code, codifying guardrails as Policy-as-Code, integrating automated tests into CI/CD, productionizing with platform teams, and continuously validating live configurations.

---

## Key Components

### 1. Reusable Terraform & IaC Security Modules

- Standardized, versioned Terraform modules implementing baseline controls across identity, secrets, encryption, networking, data access, and logging.
- Opinionated secure defaults (e.g., public access blocked, CMK encryption required, audit logging enabled) with minimal, validated input variables.
- Automated module testing (e.g., `terraform validate`, `tflint`, Terratest / `terraform test`) before release.

### 2. Policy-as-Code (PaC) Libraries

- Centralized policy definitions (e.g., OPA/Rego, Conftest, Checkov) enforcing organizational security standards on IaC plans, Kubernetes manifests, and AI platform configurations.
- Categorized enforcement tiers:
  - **Deny (Blocking)**: Public model/storage endpoints, wildcard IAM permissions, unencrypted data stores, plaintext secrets.
  - **Warn (Advisory)**: Missing cost/ownership tags, non-standard retention windows, pending rotation thresholds.

### 3. AI Workload Onboarding Templates

- Ready-to-use starter templates for new AI workloads (e.g., RAG pipelines, fine-tuning jobs, inference APIs, agentic services).
- Pre-wired with:
  - Scoped workload identity and least-privilege permissions
  - Secrets injection and KMS encryption bindings
  - Private network placement and approved egress routes
  - Standard telemetry, audit logging, and security labels

### 4. CI/CD Security Validation & Enforcement

Automated security gates embedded into infrastructure and workload deployment workflows:

1. **Pre-Commit / PR Checks**: Secrets scanning, Terraform formatting/linting, SAST, and dependency vulnerability checks.
2. **Plan-Time Policy Evaluation**: Static IaC scanning (`tfsec`/`trivy`/`checkov`) and OPA evaluation against `terraform plan` JSON output.
3. **Deployment Gates**: Signed artifacts, environment promotion approvals, and post-deploy smoke/control checks.

### 5. Continuous Compliance & Evidence Generation

- Scheduled configuration validation checking live cloud/AI platform state against security baselines and detecting drift.
- Automated evidence collection exporting timestamped, machine-readable artifacts (e.g., policy evaluation reports, IAM permission snapshots, encryption/logging attestation summaries) to support internal audits and regulatory reviews.

---

## Getting Started

### Prerequisites

Install the standard toolchain used across modules, policies, and pipelines:

- **IaC**: Terraform (`>= 1.6`), `tflint`
- **Policy & Scanning**: Open Policy Agent (`opa`) / `conftest`, `checkov` or `trivy`, `gitleaks`
- **Cloud & Orchestration**: Cloud provider CLI (AWS / Azure / GCP), `kubectl`, `helm` (as applicable)
- **Automation & Testing**: Python (`>= 3.11`) or Go (for validation scripts and automated evidence collectors)

### Local Validation Workflow

Before opening a pull request for any module, policy, or onboarding template:

```bash
# 1. Format and validate Terraform modules
terraform fmt -check -recursive
terraform validate

# 2. Run static security & Policy-as-Code checks
checkov -d terraform/
conftest test tfplan.json -p policies/opa/

# 3. Scan for hardcoded secrets
gitleaks detect --source . --verbose
```

### Onboarding a New AI Workload

1. Copy the relevant template from `templates/ai-workload-onboarding/`.
2. Configure workload metadata (owner, data classification, required model/data endpoints, environment tier).
3. Reference the approved security modules from `terraform/modules/` rather than defining raw insecure resources.
4. Open a pull request to trigger automated CI/CD security validation and Policy-as-Code checks.
5. Review compliance evidence output and promote through staging to production with AI platform engineering sign-off.

---

## Collaboration & Governance

- **AI Platform Engineers & Architects**: Partner early during design reviews to test, tune, and productionize security patterns without blocking delivery velocity.
- **Change Management**: All IaC modules, policies, and onboarding templates follow semantic versioning, peer review, and automated regression testing.
- **Continuous Improvement**: New threats, cloud service updates, and audit findings are fed back into updated modules, Policy-as-Code rules, and automated evidence checks.

