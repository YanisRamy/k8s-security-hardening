# Kubernetes security hardening

[![ci](https://github.com/YanisRamy/k8s-security-hardening/actions/workflows/ci.yaml/badge.svg)](https://github.com/YanisRamy/k8s-security-hardening/actions/workflows/ci.yaml)
![Kyverno](https://img.shields.io/badge/Kyverno-1.20-blue?logo=kubernetes&logoColor=white)
![Cosign](https://img.shields.io/badge/Sigstore-cosign-0A0A0A?logo=sigstore&logoColor=white)
![Falco](https://img.shields.io/badge/Falco-runtime-00AEC7)
![Platform](https://img.shields.io/badge/cluster-AKS%20%2B%20Cilium-326CE5?logo=kubernetes&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green.svg)

A Kubernetes cluster secured in depth — admission control, image provenance,
network segmentation, least-privilege RBAC and runtime detection — and, above
all, **proven**. Every control ships with a passing and a failing fixture, so the
repository does not claim to block an attack, it demonstrates it.

> **12 / 12 admission controls enforced.** Each one admits a compliant workload
> and blocks a violating one, replayed through the real Kyverno engine by
> `kyverno test`. See the generated [scorecard](docs/scorecard.md).

This is the Kubernetes companion to my
[aws-security-hardening](https://github.com/YanisRamy/aws-security-hardening) and
[terraform-multicloud](https://github.com/YanisRamy/terraform-multicloud) projects,
and it maps directly to the CKA and CKS exam domains.

## Defense in depth

The demo is a two-tier app (a web tier and a PostgreSQL tier in the `shop`
namespace). Five independent layers stand between an attacker and the node, so
defeating one still leaves the next:

```
                         ┌─────────────────────────────────────────────┐
  kubectl apply ───────▶ │ 1. Admission control  (Kyverno, 12 CEL rules)│
                         │    no root, no privilege, read-only rootfs,  │
                         │    drop ALL caps, seccomp, resource limits…  │
                         └───────────────────────┬─────────────────────┘
                                                 ▼
                         ┌─────────────────────────────────────────────┐
  image pull  ─────────▶ │ 2. Image provenance   (cosign keyless)       │
                         │    only images signed by THIS repo's CI run  │
                         └───────────────────────┬─────────────────────┘
                                                 ▼
  ┌──────────┐  :8080    ┌──────────────┐  :5432 ┌──────────────┐
  │ ingress  │ ────────▶ │  web tier    │ ─────▶ │   db tier    │   3. NetworkPolicy
  └──────────┘           │  (distroless)│        │ (PostgreSQL) │      default-deny,
                         └──────┬───────┘        └──────────────┘      web→db only
                                │ no API token (4. RBAC least privilege)
                                ▼
                         ┌─────────────────────────────────────────────┐
                         │ 5. Runtime detection  (Falco)                │
                         │    shell in a pod, writes to /etc, token read│
                         └─────────────────────────────────────────────┘
```

| Layer | Tool | What it stops |
| --- | --- | --- |
| **Admission** | Kyverno `ValidatingPolicy` (CEL) | Privileged, root, writable-rootfs, capability-rich, limitless or host-sharing pods never start |
| **Image provenance** | cosign keyless + Kyverno `ImageValidatingPolicy` | Only images signed by this repo's GitHub Actions run — recorded in the public Rekor log — are admitted; tags are rewritten to digests |
| **Network** | Kubernetes `NetworkPolicy` (Cilium) | Default-deny; the web tier reaches only the database, nothing reaches the database but the web tier, cross-namespace traffic is dropped |
| **RBAC** | `Role` / `ServiceAccount` | The web tier carries no API token and can read exactly one ConfigMap — a web shell has no path to the API |
| **Runtime** | Falco | A shell spawned in a container, a write under `/etc`, or a read of the service-account token raises an alert |

## How it is proven

**Offline, on every push** — `kyverno test` replays two fixtures per control
through the admission engine; `scripts/score.mjs` turns the results into the
[scorecard](docs/scorecard.md). A control that fails open is a red ❌, never a
silent pass. The compliant app is also run against the full policy set, and every
manifest is schema-checked with `kubeconform`.

**On a live AKS cluster** — `scripts/deploy.sh` builds the real stack (Cilium
dataplane, Kyverno, the policies, Falco and the app) so the controls can be seen
rejecting a real `kubectl apply`, dropping real traffic and firing on a real
shell. Evidence is in [docs/](docs/) once deployed.

## Quickstart

### Test the controls locally (no cluster)

```bash
# Kyverno CLI 1.20+ required
kyverno test tests/                 # 24/24: every control, pass + fail fixture
node scripts/score.mjs              # regenerate docs/scorecard.md
```

### Run the app's own tests

```bash
pip install -r app/web/requirements.txt ruff
ruff check app/web && ( cd app/web && python -m unittest )
```

### Deploy the whole stack to AKS

```bash
./scripts/deploy.sh                 # creates the cluster and deploys everything
# ... explore, capture evidence ...
./scripts/destroy.sh                # tear it all down so it stops costing money
```

## Repository layout

```
policies/
  pod-security/      8 Pod Security Standards controls (CEL ValidatingPolicy)
  supply-chain/      registry allow-list, immutable tags
  governance/        resource limits, service-account token
  images/            cosign keyless image signing (ImageValidatingPolicy)
network-policies/    default-deny + web↔db segmentation
rbac/                least-privilege ServiceAccount and Role
runtime/             custom Falco detection rules
app/                 the hardened two-tier demo app and its manifests
tests/               a good + bad fixture and a kyverno-test per control
scripts/             score.mjs, deploy.sh, destroy.sh
docs/                scorecard and live-cluster evidence
```

## Threat model (what each control answers)

| If an attacker… | …this control stops them |
| --- | --- |
| ships a workload that runs as root to escalate on the node | `require-run-as-nonroot`, `disallow-privileged` |
| mounts the host filesystem or shares the host network | `disallow-host-path`, `disallow-host-namespaces` |
| pushes a backdoored or typosquatted image | `restrict-image-registries`, `require-signed-images` |
| lands a web shell and reaches for the API | RBAC (no token) + Falco (token-read alert) |
| pivots from the web tier to the database or sideways | default-deny `NetworkPolicy` |
| tampers with container binaries at runtime | read-only rootfs + Falco (`/etc` write alert) |

## Author

**Yanis Ramy Oulad Daoud** — Cloud DevOps engineer (work-study), EPITA cybersecurity.
Building toward the CKA and CKS certifications.
[LinkedIn](https://www.linkedin.com/in/yanis-ramy-oulad-daoud-36940a1bb/) ·
[GitHub](https://github.com/YanisRamy)

## License

MIT — see [LICENSE](LICENSE).
