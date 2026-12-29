# Elyvienne Core Helm Chart

Production-ready Helm chart for deploying **Elyvienne Core** in High Availability (HA) mode on Kubernetes with optional Redis Pub/Sub revocation, HashiCorp Vault Transit KMS, and TLS 1.3 mTLS.

## Quick Install

```bash
kubectl create secret generic elyvienne-core-secrets \
  --from-literal=ELYVIENNE_MASTER_KEY_HEX="<64-hex>" \
  --from-literal=ELYVIENNE_CORE_SIGNING_KEY_HEX="<64-hex>" \
  --from-literal=ELYVIENNE_ADMIN_TOKEN="<strong-token>"

kubectl create secret generic elyvienne-core-mtls \
  --from-file=ca.crt=./ca.crt \
  --from-file=server.crt=./server.crt \
  --from-file=server.key=./server.key

helm install elyvienne ./deploy/helm/elyvienne \
  --set core.redisUrl="redis-master:6379"
```
