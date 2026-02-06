#!/usr/bin/env python3

import json
import sys
import os
from datetime import datetime

def analyze_audit_log(log_file):
    """Анализирует лог аудита и выявляет подозрительные события"""
    
    suspicious_events = []
    
    try:
        with open(log_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                    
                try:
                    event = json.loads(line)
                    analyze_event(event, suspicious_events)
                except json.JSONDecodeError as e:
                    print(f"Ошибка парсинга JSON: {e}", file=sys.stderr)
                    continue
    except FileNotFoundError:
        print(f"Файл {log_file} не найден", file=sys.stderr)
        return []
    
    return suspicious_events

def analyze_event(event, suspicious_events):
    """Анализирует одно событие аудита"""
    
    # Проверка доступа к секретам
    if event.get('objectRef', {}).get('resource') == 'secrets' and event.get('verb') in ['get', 'list']:
        user = event.get('user', {}).get('username', 'unknown')
        namespace = event.get('objectRef', {}).get('namespace', 'unknown')
        
        if 'monitoring' in str(user).lower() or 'serviceaccount' in str(user).lower():
            suspicious_events.append({
                'type': 'SECRET_ACCESS',
                'user': user,
                'namespace': namespace,
                'timestamp': event.get('requestReceivedTimestamp', 'unknown'),
                'reason': f'ServiceAccount monitoring пытался получить доступ к секретам в {namespace}',
                'raw_event': event
            })
    
    # Проверка привилегированных подов
    if event.get('objectRef', {}).get('resource') == 'pods' and event.get('verb') == 'create':
        request_object = event.get('requestObject', {})
        if request_object:
            containers = request_object.get('spec', {}).get('containers', [])
            
            for container in containers:
                security_context = container.get('securityContext', {})
                if security_context.get('privileged') == True:
                    user = event.get('user', {}).get('username', 'unknown')
                    pod_name = request_object.get('metadata', {}).get('name', 'unknown')
                    suspicious_events.append({
                        'type': 'PRIVILEGED_POD',
                        'user': user,
                        'pod_name': pod_name,
                        'timestamp': event.get('requestReceivedTimestamp', 'unknown'),
                        'reason': f'Создан привилегированный pod {pod_name} пользователем {user}',
                        'raw_event': event
                    })
    
    # Проверка kubectl exec
    if event.get('objectRef', {}).get('subresource') == 'exec' and event.get('verb') == 'create':
        user = event.get('user', {}).get('username', 'unknown')
        namespace = event.get('objectRef', {}).get('namespace', 'unknown')
        pod_name = event.get('objectRef', {}).get('name', 'unknown')
        
        # Проверяем, что exec выполняется не в своих подах
        if namespace == 'kube-system' or pod_name != 'attacker-pod':
            suspicious_events.append({
                'type': 'EXEC_IN_KUBE_SYSTEM',
                'user': user,
                'namespace': namespace,
                'pod': pod_name,
                'timestamp': event.get('requestReceivedTimestamp', 'unknown'),
                'reason': f'Пользователь {user} выполнил exec в поде {pod_name} в namespace {namespace}',
                'raw_event': event
            })
    
    # Проверка RoleBinding с cluster-admin
    if event.get('objectRef', {}).get('resource') == 'rolebindings' and event.get('verb') in ['create', 'update']:
        request_object = event.get('requestObject', {})
        if request_object:
            role_ref = request_object.get('roleRef', {})
            
            if role_ref.get('name') == 'cluster-admin':
                user = event.get('user', {}).get('username', 'unknown')
                rb_name = request_object.get('metadata', {}).get('name', 'unknown')
                subjects = request_object.get('subjects', [])
                
                subject_names = []
                for subject in subjects:
                    if isinstance(subject, dict):
                        subject_names.append(f"{subject.get('kind', '')}/{subject.get('name', '')}")
                
                suspicious_events.append({
                    'type': 'CLUSTER_ADMIN_RB',
                    'user': user,
                    'rb_name': rb_name,
                    'subjects': subject_names,
                    'timestamp': event.get('requestReceivedTimestamp', 'unknown'),
                    'reason': f'Создан RoleBinding {rb_name} с cluster-admin, назначено: {", ".join(subject_names)}',
                    'raw_event': event
                })
    
    # Проверка удаления audit-policy
    obj_ref = event.get('objectRef', {})
    if (obj_ref.get('resource') == 'configmaps' and 
        'audit' in str(obj_ref.get('name', '')).lower() and 
        'policy' in str(obj_ref.get('name', '')).lower()):
        
        if event.get('verb') in ['delete', 'update', 'patch']:
            user = event.get('user', {}).get('username', 'unknown')
            suspicious_events.append({
                'type': 'AUDIT_POLICY_TAMPERING',
                'user': user,
                'timestamp': event.get('requestReceivedTimestamp', 'unknown'),
                'reason': f'Попытка изменения/удаления audit policy пользователем {user}',
                'raw_event': event
            })

def generate_extract_json(events, output_file):
    """Генерирует выжимку из audit.log с подозрительными событиями"""
    extract_events = []
    
    for event in events:
        # Берем только raw_event для сохранения в extract
        if 'raw_event' in event:
            extract_events.append(event['raw_event'])
    
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(extract_events, f, indent=2, ensure_ascii=False)
    
    print(f"Выжимка сохранена в {output_file}")

def generate_md_report(events, output_file):
    """Генерирует отчет в формате Markdown"""
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("# Отчёт по результатам анализа Kubernetes Audit Log\n\n")
        f.write(f"## Дата анализа: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write(f"## Обнаружено подозрительных событий: {len(events)}\n\n")
        f.write("## Подозрительные события\n\n")
        
        # Группируем события по типам
        events_by_type = {}
        for event in events:
            event_type = event['type']
            if event_type not in events_by_type:
                events_by_type[event_type] = []
            events_by_type[event_type].append(event)
        
        # Определяем порядок и заголовки для типов событий
        type_mapping = {
            'SECRET_ACCESS': '1. Доступ к секретам',
            'PRIVILEGED_POD': '2. Привилегированные поды',
            'EXEC_IN_KUBE_SYSTEM': '3. Использование kubectl exec в чужом поде',
            'CLUSTER_ADMIN_RB': '4. Создание RoleBinding с правами cluster-admin',
            'AUDIT_POLICY_TAMPERING': '5. Удаление audit-policy.yaml'
        }
        
        for event_type, title in type_mapping.items():
            if event_type in events_by_type:
                f.write(f"### {title}\n\n")
                
                for i, event in enumerate(events_by_type[event_type], 1):
                    f.write(f"**Событие {i}:**\n")
                    
                    if event_type == 'SECRET_ACCESS':
                        f.write(f"   - **Кто:** {event['user']}\n")
                        f.write(f"   - **Где:** namespace {event['namespace']}\n")
                        f.write(f"   - **Когда:** {event['timestamp']}\n")
                        f.write(f"   - **Почему подозрительно:** {event['reason']}\n\n")
                    
                    elif event_type == 'PRIVILEGED_POD':
                        f.write(f"   - **Кто:** {event['user']}\n")
                        f.write(f"   - **Под:** {event.get('pod_name', 'N/A')}\n")
                        f.write(f"   - **Когда:** {event['timestamp']}\n")
                        f.write(f"   - **Комментарий:** {event['reason']}\n\n")
                    
                    elif event_type == 'EXEC_IN_KUBE_SYSTEM':
                        f.write(f"   - **Кто:** {event['user']}\n")
                        f.write(f"   - **Где:** pod {event.get('pod', 'N/A')} в namespace {event.get('namespace', 'N/A')}\n")
                        f.write(f"   - **Когда:** {event['timestamp']}\n")
                        f.write(f"   - **Что делал:** {event['reason']}\n\n")
                    
                    elif event_type == 'CLUSTER_ADMIN_RB':
                        f.write(f"   - **Кто:** {event['user']}\n")
                        f.write(f"   - **RoleBinding:** {event.get('rb_name', 'N/A')}\n")
                        f.write(f"   - **Когда:** {event['timestamp']}\n")
                        f.write(f"   - **К чему привело:** {event['reason']}\n\n")
                    
                    elif event_type == 'AUDIT_POLICY_TAMPERING':
                        f.write(f"   - **Кто:** {event['user']}\n")
                        f.write(f"   - **Когда:** {event['timestamp']}\n")
                        f.write(f"   - **Возможные последствия:** {event['reason']}\n\n")
        
        f.write("## Вывод\n\n")
        
        if events:
            f.write("Обнаружены следующие проблемы безопасности:\n\n")
            
            # Суммируем выводы
            conclusions = []
            if any(e['type'] == 'SECRET_ACCESS' for e in events):
                conclusions.append("Несанкционированный доступ к секретам системных компонентов")
            
            if any(e['type'] == 'PRIVILEGED_POD' for e in events):
                conclusions.append("Создание привилегированных подов, что может привести к компрометации узлов")
            
            if any(e['type'] == 'EXEC_IN_KUBE_SYSTEM' for e in events):
                conclusions.append("Выполнение команд в системных подах без необходимости")
            
            if any(e['type'] == 'CLUSTER_ADMIN_RB' for e in events):
                conclusions.append("Эскалация привилегий через назначение cluster-admin сервисному аккаунту")
            
            if any(e['type'] == 'AUDIT_POLICY_TAMPERING' for e in events):
                conclusions.append("Попытка отключения аудита для сокрытия действий")
            
            for conclusion in conclusions:
                f.write(f"- {conclusion}\n")
            
            f.write("\n**Рекомендации:**\n")
            f.write("1. Усилить контроль доступа к секретам, особенно в kube-system\n")
            f.write("2. Запретить создание привилегированных подов через PodSecurityPolicy или Pod Security Standards\n")
            f.write("3. Ограничить доступ к kube-system namespace\n")
            f.write("4. Мониторить создание RoleBinding с административными правами\n")
            f.write("5. Защитить файлы конфигурации аудита от несанкционированного изменения\n")
            f.write("6. Реализовать регулярный анализ audit-логов в реальном времени\n")
        else:
            f.write("Подозрительные события не обнаружены.\n")
    
    print(f"Отчет сохранен в {output_file}")

def main():
    if len(sys.argv) != 2:
        print("Использование: python3 analyze-audit.py <audit.log>")
        print("Пример: python3 analyze-audit.py audit.log")
        sys.exit(1)
    
    log_file = sys.argv[1]
    
    if not os.path.exists(log_file):
        print(f"Ошибка: Файл {log_file} не найден", file=sys.stderr)
        print("Убедитесь, что audit.log находится в текущей директории", file=sys.stderr)
        sys.exit(1)
    
    print(f"Анализ файла аудита: {log_file}")
    
    # Анализируем лог
    events = analyze_audit_log(log_file)
    
    print(f"Найдено подозрительных событий: {len(events)}")
    
    # Генерируем отчеты
    generate_extract_json(events, 'audit-extract.json')
    generate_md_report(events, 'analysis.md')
    
    print("\nОтчеты созданы:")
    print("- analysis.md - краткий отчёт по выявленным событиям")
    print("- audit-extract.json - выжимка из audit.log с подозрительными событиями")
    
    # Выводим краткую статистику
    if events:
        print("\nСтатистика по типам событий:")
        event_types = {}
        for event in events:
            event_type = event['type']
            event_types[event_type] = event_types.get(event_type, 0) + 1
        
        for event_type, count in event_types.items():
            print(f"  {event_type}: {count} событий")

if __name__ == '__main__':
    main()