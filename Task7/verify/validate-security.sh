echo "=== PodSecurity в namespace ==="
kubectl get ns audit-zone -o yaml | grep pod-security

echo "=== Gatekeeper Pods ==="
kubectl get pods -n gatekeeper-system
