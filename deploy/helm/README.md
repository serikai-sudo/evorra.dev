# deploy/helm

Placeholder (step 0). Helm chart for in-perimeter (air-gapped) Kubernetes deployment lands here.

Constraints for the implementation step:

- Images referenced by digest from the bank's internal registry only.
- Default-deny NetworkPolicy; explicit egress allow-list (aligned with `packages/egress-guard`).
- Secrets via the cluster secret store; nothing sensitive in `values.yaml`.
