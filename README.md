# Kubernetes security hardening

[![ci](https://github.com/YanisRamy/k8s-security-hardening/actions/workflows/ci.yaml/badge.svg)](https://github.com/YanisRamy/k8s-security-hardening/actions/workflows/ci.yaml)
![Kyverno](https://img.shields.io/badge/Kyverno-1.20-blue?logo=kubernetes&logoColor=white)
![Cosign](https://img.shields.io/badge/Sigstore-cosign%20keyless-0A0A0A?logo=sigstore&logoColor=white)
![Falco](https://img.shields.io/badge/Falco-runtime-00AEC7)
![Platform](https://img.shields.io/badge/tested%20on-AKS%20%2B%20Cilium-326CE5?logo=kubernetes&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green.svg)

A Kubernetes cluster secured in depth — admission control, image provenance,
network segmentation, least-privilege RBAC and runtime detection — and
**measured on a real AKS cluster**, layer by layer, before and after.

> I sent 13 malicious pods through the admission chain of a live AKS cluster.
> **Default Kubernetes let all 13 in.** The built-in Pod Security Admission stopped 7.
> **With this repository's policies: 13 out of 13 blocked**, the compliant signed app
> admitted — for **+20 ms** per admission.

![Which layer stops which violating pod](docs/live/admission.png)

This is the Kubernetes companion to my
[aws-security-hardening](https://github.com/YanisRamy/aws-security-hardening) and
[terraform-multicloud](https://github.com/YanisRamy/terraform-multicloud) projects,
and it maps directly to the CKA and CKS exam domains.

## Results — live AKS cluster, December 2026

Kubernetes 1.36 on AKS (Poland Central), Azure CNI with the Cilium dataplane,
Kyverno 1.20, Falco. Every number below comes from a script in [`scripts/`](scripts/)
and its raw output is committed in [`docs/live/`](docs/live/).

| Layer | Before | After |
| --- | --- | --- |
| **Admission** — 13 malicious pods | **13 / 13 admitted** (default Kubernetes) · 7 / 13 blocked by the built-in PSA | **13 / 13 blocked**, compliant signed pod admitted |
| **Cost of the checks** — pod admission, p50 | 69 ms | 89 ms (**+20 ms**, signature verification included) |
| **Network** — 5 dangerous paths | **5 / 5 open** (exfiltration, API, lateral move, direct database access) | **0 / 5 open**, web → database still works |
| **Runtime** — a shell in the database pod | — | **3 / 3 shells detected** by Falco, **2 ms** after the system call |
| **Post-exploitation** | — | write under `/etc` and API-token read **prevented** |
| **Continuous audit** | — | every running workload passes **12 / 12** policies (Kyverno PolicyReports) |

The cluster ran for about 35 minutes and was then deleted: a few cents of
student credit.

<details>
<summary><b>See the evidence</b> — real outputs from the live cluster</summary>

**The real cluster** — the hardened app, Kyverno and Cilium running on AKS:

![AKS workloads](docs/screenshots/01-aks-workloads.png)

**Admission control** refusing real `kubectl apply` requests:

![Admission denials](docs/screenshots/02-admission-denials.png)

**Network segmentation**, measured with real TCP connections from inside the pods:

![Network segmentation](docs/screenshots/03-network-segmentation.png)

**Runtime**: a shell inside the running database pod, prevented or detected:

![Runtime detection](docs/screenshots/04-runtime-falco.png)

</details>

## What the live test caught — and the offline tests could not

All 24 offline tests were green. The real cluster still found two defects, both
fixed and both now guarded so they cannot come back.

**1. The image-signing policy failed closed — on every image, signed ones included.**
The policy pinned the signer with Fulcio *v2* certificate extensions, which
Kyverno 1.20.0 does not support yet (support lands in 1.20.1). Kyverno could not build its
verifier and refused everything: secure, but it would have stopped every
deployment, and pushed admission to 1.9 s. Fixed by pinning the *v1* GitHub
extensions it supports — and tightened on the way: only the `ci.yaml` workflow,
on `main` or a version tag, triggered by a `push` (never a fork's pull request),
can sign an admissible image.

![Finding 1](docs/screenshots/05-finding-signing.png)

**2. The web image crashed at import on the cluster.** The build stage ran Python
3.13 and the distroless runtime Python 3.11: pip resolved the dependencies for the
wrong interpreter and skipped one. Fixed by putting both stages on Debian 13 /
Python 3.13 — and by making the **signature a quality gate**: CI now boots the
image and calls `/healthz` *before* signing it. A broken build stays unsigned, so
the cluster refuses to run it.

![Finding 2](docs/screenshots/06-finding-python.png)

## Defense in depth

The demo is a two-tier app (a web tier and a PostgreSQL tier in the `shop`
namespace). Five independent layers stand between an attacker and the node, so
defeating one still leaves the next:

```
                         ┌─────────────────────────────────────────────┐
  kubectl apply ───────▶ │ 1. Admission control  (PSA + Kyverno CEL)    │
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
| **Admission** | Pod Security Admission + Kyverno `ValidatingPolicy` (CEL) | Privileged, root, writable-rootfs, capability-rich, limitless or host-sharing pods never start |
| **Image provenance** | cosign keyless + Kyverno `ImageValidatingPolicy` | Only images signed by this repo's `ci.yaml` on `main` — recorded in the public Rekor log — are admitted; tags are rewritten to digests |
| **Network** | Kubernetes `NetworkPolicy` (Cilium) | Default-deny; the web tier reaches only the database, nothing reaches the database but the web tier |
| **RBAC** | `Role` / `ServiceAccount` | The web tier carries no API token and can read exactly one ConfigMap |
| **Runtime** | Falco | A shell spawned in a container, a write under `/etc` or a token read raises an alert |

Platform namespaces (`kube-system`, `kyverno`, `falco`) run privileged agents by
design and are exempted explicitly; **every other namespace is enforced by
default**, so a new namespace is protected without opting in.

## How it is proven

**Offline, on every push** — `kyverno test` replays a passing and a failing
fixture per control through the admission engine; [`score.mjs`](scripts/score.mjs)
turns the results into the [scorecard](docs/scorecard.md) (**13 / 13**). The
compliant app is run against the whole policy set, every manifest is checked with
`kubeconform`, and the web image is smoke-tested before it is signed.

**On a live cluster** — the same fixtures go through the API server's real
admission chain (`kubectl apply --dry-run=server`), in four configurations:

| Script | What it measures |
| --- | --- |
| [`admission-matrix.mjs`](scripts/admission-matrix.mjs) | Which layer blocks each malicious pod, and the admission latency |
| [`netcheck.mjs`](scripts/netcheck.mjs) | Real TCP connections from inside the pods, before and after the NetworkPolicies |
| [`falcocheck.mjs`](scripts/falcocheck.mjs) | A shell, a write under `/etc` and a token read in a running pod, and Falco's alert delay |
| [`render-live.mjs`](scripts/render-live.mjs) | The [evidence report](docs/live/README.md) and the heatmap |

## Quickstart

```bash
# Offline: no cluster needed (Kyverno CLI 1.20+)
kyverno test tests/                 # 24/24: every control, pass + fail fixture
node scripts/score.mjs              # regenerate docs/scorecard.md

# Live: on your own cluster (costs money on a cloud one)
./scripts/deploy.sh                 # AKS + Cilium + Kyverno + Falco + the app
node scripts/admission-matrix.mjs --stage live --latency 30
kubectl apply -f tests/live/outsider-probe.yaml && node scripts/netcheck.mjs
node scripts/falcocheck.mjs && node scripts/render-live.mjs
./scripts/destroy.sh                # delete everything
```

## Repository layout

```
policies/            12 CEL ValidatingPolicies + 1 ImageValidatingPolicy (Kyverno 1.20)
network-policies/    default-deny + web<->db segmentation
rbac/                least-privilege ServiceAccount and Role
runtime/             custom Falco detection rules
app/                 the hardened two-tier demo app (distroless, non-root) and manifests
tests/               a good + bad fixture and a kyverno-test per control; tests/live/ probe
scripts/             scorecard, live measurements, deploy/destroy, evidence rendering
docs/                scorecard, live evidence (JSON + raw captures), screenshots
```

## Threat model

| If an attacker… | …this control stops them |
| --- | --- |
| ships a workload that runs as root or privileged to escalate on the node | PSA + `require-run-as-nonroot`, `disallow-privileged` |
| mounts the host filesystem or shares the host network | PSA + `disallow-host-path`, `disallow-host-namespaces` |
| pushes a backdoored image to the registry | `require-signed-images`: it is not signed by this repo's CI |
| lands a web shell and reaches for the API | no token mounted (RBAC) + `NetworkPolicy` (API unreachable) |
| pivots from the web tier to the database, sideways, or out to the internet | default-deny `NetworkPolicy` |
| gets a shell in a running pod | Falco alert in milliseconds; read-only rootfs blocks tampering |

## Limits

- **One run, one cluster.** The numbers are from one AKS cluster, measured once; the
  scripts are in the repo to re-run them anywhere.
- **Admission is measured with `--dry-run=server`**: the full admission chain runs,
  but no pod is created. Where two layers would deny, the first one is reported.
- **Detection delay** is measured on the node's clock, from the system call to the
  alert in Falco's log — not to a human seeing it.
- **Falco detects; it does not block.** The read-only root filesystem and the missing
  token are what prevented the post-exploitation steps.
- **Not covered here:** secrets encryption with an external KMS, node hardening
  (CIS benchmark), and service-mesh mTLS.

## Author

**Yanis Ramy Oulad Daoud** — Cloud DevOps engineer (work-study), EPITA cybersecurity.
Building toward the CKA and CKS certifications.
[LinkedIn](https://www.linkedin.com/in/yanis-ramy-oulad-daoud-36940a1bb/) ·
[GitHub](https://github.com/YanisRamy)

## License

MIT — see [LICENSE](LICENSE).
