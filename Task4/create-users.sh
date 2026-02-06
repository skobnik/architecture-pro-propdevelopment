#!/bin/bash

# Создаем директорию для сертификатов
mkdir -p ~/k8s-users

# Пользователь для аудитора безопасности
openssl genrsa -out ~/k8s-users/auditor.key 2048
openssl req -new -key ~/k8s-users/auditor.key -out ~/k8s-users/auditor.csr -subj "/CN=auditor/O=security"

cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: auditor
spec:
  request: $(cat ~/k8s-users/auditor.csr | base64 | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages:
  - client auth
EOF

kubectl certificate approve auditor
kubectl get csr auditor -o jsonpath='{.status.certificate}' | base64 --decode > ~/k8s-users/auditor.crt

# Пользователь для разработчика
openssl genrsa -out ~/k8s-users/developer.key 2048
openssl req -new -key ~/k8s-users/developer.key -out ~/k8s-users/developer.csr -subj "/CN=developer/O=developers"

cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: developer
spec:
  request: $(cat ~/k8s-users/developer.csr | base64 | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages:
  - client auth
EOF

kubectl certificate approve developer
kubectl get csr developer -o jsonpath='{.status.certificate}' | base64 --decode > ~/k8s-users/developer.crt

echo "Пользователи созданы"