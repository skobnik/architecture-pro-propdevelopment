#!/bin/bash

# Аудитор получает доступ ко всему кластеру
cat <<EOF | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: auditor-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: security-auditor
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: User
  name: auditor
EOF

# Разработчик получает полный доступ к sales namespace
cat <<EOF | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developer-admin-sales
  namespace: sales
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: namespace-admin
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: User
  name: developer
EOF

# Разработчик получает доступ на просмотр в finance namespace
cat <<EOF | kubectl apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developer-viewer-finance
  namespace: finance
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-viewer
subjects:
- apiGroup: rbac.authorization.k8s.io
  kind: User
  name: developer
EOF

echo "Привязки созданы"