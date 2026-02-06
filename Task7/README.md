# Запуск

## Шаг 1. Поднять кластер

```bash
minikube start
```

## Шаг 2. Установить Gatekeeper
```bash
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/v3.21.0/deploy/gatekeeper.yaml
```

## Шаг 3. Создать namespaces
```bash
kubectl apply -f 01-create-namespace.yaml
```

## Шаг 4. Настроить gatekeeper
```bash
kubectl apply -f gatekeeper/constraint-templates/
kubectl apply -f gatekeeper/constraints/
```

## Шаг 5. Проверки:
```bash
chmod +x ./verify/verify-admission.sh ./verify/validate-security.sh

./verify/verify-admission.sh
./verify/validate-security.sh
```