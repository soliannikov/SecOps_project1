#Soliannikov Vladyslav. Example of a module for threat intelligence analysis in Python.

# This module provides functions for analyzing and processing threat intelligence data.
# It includes functions for parsing threat reports, extracting indicators of compromise (IOCs),
# and generating actionable insights for cybersecurity teams.

import requests
import json

# 1. Конфигурация
# Это реальный IP-адрес, замеченный в брутфорс-атаках (можешь менять на любой)
IP_TO_CHECK = "121.15.140.235 " 
ABUSE_IPDB_API_KEY = "774ed973472dd4a8235a20bfc8bfa5dc07850620bb367add696938f6968919620f82991cf85ad58b"

def check_ip_reputation(ip, api_key):
    print(f"[*] Запускаю проверку IP-адреса: {ip}...")
    
    url = "https://api.abuseipdb.com/api/v2/check"
    
    # Параметры запроса (ищем жалобы за последние 90 дней)
    querystring = {
        'ipAddress': ip, 
        'maxAgeInDays': '90'
    }
    
    # Заголовки авторизации
    headers = {
        'Accept': 'application/json',
        'Key': api_key
    }
    
    try:
        # 2. Отправляем GET-запрос к API
        response = requests.request(method='GET', url=url, headers=headers, params=querystring)
        response.raise_for_status() # Проверка на ошибки (например, неверный ключ)
        
        # 3. Парсим JSON-ответ
        data = response.json()
        score = data['data']['abuseConfidenceScore']
        usage_type = data['data']['usageType']
        country = data['data']['countryCode']
        
        # 4. Логика принятия решений (SOAR)
        print("\n--- РЕЗУЛЬТАТЫ РАЗВЕДКИ ---")
        print(f"Страна: {country}")
        print(f"Тип: {usage_type}")
        print(f"Оценка угрозы (0-100): {score}")
        
        if score > 50:
            print("\n[!] АЛЕРТ: IP-адрес крайне подозрительный. Рекомендуется блокировка на Firewall.")
        else:
            print("\n[V] IP-адрес выглядит безопасным.")
            
    except Exception as e:
        print(f"Ошибка при подключении к API: {e}")

# Запуск функции
if __name__ == "__main__":
    check_ip_reputation(IP_TO_CHECK, ABUSE_IPDB_API_KEY)