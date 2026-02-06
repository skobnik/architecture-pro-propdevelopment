# Задание 4: Защита доступа к кластеру Kubernetes

## Таблица ролей и полномочий

| Роль | Права роли | Группы пользователей |
|------|------------|----------------------|
| **cluster-viewer** | get, list, watch для всех ресурсов кроме secrets | Бизнес-аналитики, Менеджеры |
| **namespace-admin** | Полные права в namespace (кроме RBAC) | Разработчики, DevOps |
| **security-auditor** | get, list, watch для всех ресурсов включая secrets | Специалисты по ИБ, Аудиторы |
| **finance-viewer** | get, list, watch в finance namespace (кроме secrets) | Бухгалтеры, Финансовый отдел |


## Инструкция по использованию:

```bash
# Запустить Minikube
minikube start

# Сделать скрипты исполняемыми
chmod +x create-users.sh create-roles.sh create-bindings.sh

# Выполнить скрипты
./create-users.sh
./create-roles.sh
./create-bindings.sh

# Проверить созданные ресурсы
kubectl get clusterroles
kubectl get rolebindings --all-namespaces
```