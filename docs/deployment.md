# Deployment

## Local

```bash
sudo apt-get install -y build-essential cmake libpcap-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

To run against a live interface you need `CAP_NET_RAW`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip build/ntg_engine
./build/ntg_engine configs/engine.json
```

Or run under `sudo` - the service itself does not require root once caps are
set, and the Dockerfile does not run as root.

## Docker

```bash
docker build -f deploy/docker/Dockerfile -t ntg-engine:0.1.0 .
docker run --rm \
  --cap-add=NET_RAW --cap-add=NET_ADMIN --network=host \
  -v "$PWD/configs:/etc/ntg/configs:ro" \
  -p 9090:9090 \
  ntg-engine:0.1.0
```

`--network=host` is required for live capture to see the host's interfaces.
Without `NET_RAW` you will see:

```
pcap_activate: You don't have permission to capture on that device
```

## Kubernetes

### Raw manifests

```bash
kubectl apply -f deploy/k8s/configmap.yaml
kubectl apply -f deploy/k8s/deployment.yaml
kubectl apply -f deploy/k8s/service.yaml
```

### Helm

```bash
helm install ntg ./deploy/helm \
  --set image.repository=ghcr.io/example/ntg-engine \
  --set image.tag=0.1.0 \
  --set engine.capture.interface=eth0 \
  --set engine.rules.portScan.uniqueDstPortsThreshold=150
```

### Things the manifests do not do (on purpose)

- **No PersistentVolumeClaim.** The risk register lives in `emptyDir` and
  disappears on pod restart. To preserve it: add a PVC, mount it at
  `/var/lib/ntg`, and change the Deployment to a StatefulSet if you want
  stable ordinals. The chart does not include this because it hides cost and
  storage-class assumptions that belong to the operator.
- **No HPA.** Horizontal Pod Autoscaling is the wrong lever for this service
  - you cannot duplicate a capture pod without duplicating traffic. Scale
  workers vertically (`engine.pipeline.workerThreads` + CPU limit) or shard
  capture across different interfaces on different nodes.
- **No NetworkPolicy.** `hostNetwork: true` plus node-local egress means the
  usual NetworkPolicy rules do not apply to this pod. Treat the node itself
  as the security boundary.
- **No Prometheus ServiceMonitor.** Adding one is a one-file patch if you run
  the Prometheus Operator; left out to avoid taking a hard dep on it.
- **No RBAC beyond default.** This service does not talk to the Kubernetes
  API.

### Packet capture constraints inside Kubernetes

A pod by default sees only its own netns. Three real options:

1. **`hostNetwork: true` + NET_RAW/NET_ADMIN.** (What we ship.) The pod sees
   the node's interfaces; you capture everything the node sees. Simple, works.
   Cost: pod shares the host's port space - one pod per node on :9090.
2. **DaemonSet sidecar sharing a workload's netns.** `shareProcessNamespace`
   plus a custom init trick to join the target netns. You capture exactly
   that workload's traffic. More moving parts, tighter blast radius.
3. **Traffic mirroring.** CNI-specific (Cilium/eBPF mirror, a SPAN port on
   the underlying switch, or a cloud-provider mirror). No cap changes
   required; most complex to set up.

We ship option 1 because the other two push configuration complexity onto the
operator that a portfolio project cannot reasonably pre-solve.

## Prometheus scrape

```yaml
scrape_configs:
  - job_name: ntg-engine
    kubernetes_sd_configs:
      - role: pod
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name]
        action: keep
        regex: ntg-engine
      - source_labels: [__meta_kubernetes_pod_container_port_number]
        action: keep
        regex: "9090"
```

## Alert sink

The engine writes JSON-lines to `output.alerts_path`. `"-"` means stdout; set
it to a file if you prefer to tail it from Fluent Bit or Vector. This is the
integration seam for a SIEM - transform to CEF/OCSF at the shipper.
