# PolicyBridge

A containerised web GUI for analysing VMware NSX Distributed Firewall configuration
and converting microsegmentation intent into Kubernetes/OpenShift Virtualization
network policies.

**PolicyBridge is an independent project and is not endorsed by NP-Guard, VMware,
Broadcom, Red Hat, or IBM.**

## Features

- Collect NSX configuration from NSX Manager or upload a resource dump
- Visualise permitted NSX connectivity
- Identify shadowed, ineffective, and broad DFW rules
- Generate Kubernetes and OpenShift Virtualization microsegmentation resources
- Validate generated policies with netpol-analyzer
- Compare connectivity against original NSX intent
- Export apply-ready YAML or GitOps Kustomize ZIP

## Deploy with Helm

The Helm chart lives in `charts/policybridge`. Default access is ClusterIP;
use port-forward unless you deliberately expose the console.

```bash
# From the repository root
helm upgrade --install policybridge ./charts/policybridge \
  --namespace policybridge \
  --create-namespace

# Recommended access
kubectl -n policybridge port-forward svc/policybridge 8080:8080
```

Open http://127.0.0.1:8080

### Image pull (GHCR)

Images are published to GitHub Container Registry from `main` and version tags.
For a private package, create a pull secret and pass it to the chart:

```bash
kubectl -n policybridge create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io \
  --docker-username=USERNAME \
  --docker-password="$GITHUB_TOKEN"

helm upgrade --install policybridge ./charts/policybridge \
  --namespace policybridge \
  --create-namespace \
  --set imagePullSecrets[0].name=ghcr-pull
```

### Common values

| Value | Default | Description |
|-------|---------|-------------|
| `image.repository` | `ghcr.io/thomassmart/policybridge` | Container image |
| `image.tag` | chart `appVersion` | Image tag |
| `service.type` | `ClusterIP` | Service type |
| `route.enabled` | `false` | Create an OpenShift Route |
| `ingress.enabled` | `false` | Create a Kubernetes Ingress |
| `networkPolicy.enabled` | `false` | Restrict pod ingress |
| `config.logLevel` | `info` | Application log level |

OpenShift Route example:

```bash
helm upgrade --install policybridge ./charts/policybridge \
  --namespace policybridge \
  --create-namespace \
  --set route.enabled=true
```

Uninstall:

```bash
helm uninstall policybridge --namespace policybridge
```

## Use the console

The UI is a guided wizard. Work through the steps in order.

1. **Source** — Connect to NSX Manager (URL, username, password) or upload an NSX JSON resource dump. Use **Test Connection** before a live collect; collection can take several minutes on larger environments. Credentials stay in process memory only.
2. **NSX intent** — Review collected configuration, connectivity visualisation, and DFW lint findings (shadowed, ineffective, or overly broad rules).
3. **Rule selection** — Choose which allow rules should drive generation. Filter the table if the policy set is large.
4. **Generate** — Map NSX segments/groups to Kubernetes namespaces and labels, then generate NetworkPolicies (and related OpenShift Virtualization resources as configured).
5. **Results** — Inspect generated policy YAML, run validation with netpol-analyzer, and compare resulting connectivity against the original NSX intent.
6. **Export** — Download apply-ready multi-document YAML or a GitOps-ready Kustomize ZIP.

Use **New analysis** in the masthead to start a fresh session. Sessions expire after idle timeout; temporary files are removed when the session ends.

## Local container (without Helm)

```bash
# Build and run with Podman
make container
podman run --rm -p 127.0.0.1:8080:8080 policybridge:latest
```

The container image listens on `0.0.0.0:8080` internally so port publishing works; bind the host port to loopback as shown above.

```bash
# Or run locally for development
make dev
```

Open http://127.0.0.1:8080 in your browser.

```bash
# Pull a published image
echo "$GITHUB_TOKEN" | podman login ghcr.io -u USERNAME --password-stdin
podman pull ghcr.io/thomassmart/policybridge:latest
podman run --rm -p 127.0.0.1:8080:8080 ghcr.io/thomassmart/policybridge:latest
```

## Pinned dependencies

| Component | Version |
|-----------|---------|
| vmware-analyzer | v0.2.1 |
| netpol-analyzer | v1.4.4 |
| Go | 1.24+ |

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `POLICYBRIDGE_LISTEN_ADDR` | `127.0.0.1` | Bind address (`0.0.0.0` in the container / Helm chart) |
| `POLICYBRIDGE_LISTEN_PORT` | `8080` | Listen port |
| `POLICYBRIDGE_LOG_LEVEL` | `info` | Log level |

## Development

```bash
# Install Go dependencies
make mod

# Run tests
make test

# Format code
make fmt

# Lint
make lint

# Render / lint the Helm chart
make helm-template
make helm-lint
```

See [docs/architecture.md](docs/architecture.md) for architecture details.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
