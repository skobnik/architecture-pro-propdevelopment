# Запуск

```bash
# 1. Сделать скрипт исполняемыми
chmod +x setup-commands.sh

# 2. Запустить скрипт
./setup-commands.sh

# 3. Проверить результат
kubectl get networkpolicies -n traffic-control

# 4. Очистка
kubectl delete namespace traffic-control