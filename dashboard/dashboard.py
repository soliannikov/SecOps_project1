import streamlit as st
import requests

# 1. Настройка страницы (теперь на всю ширину экрана)
st.set_page_config(page_title="Threat Intel Dashboard", page_icon="🛡️", layout="wide")

# 2. БОКОВАЯ ПАНЕЛЬ (для настроек)
with st.sidebar:
    st.image("https://img.icons8.com/color/96/000000/cyber-security.png", width=80)
    st.header("⚙️ Настройки")
    api_key = st.text_input("🔑 API-ключ AbuseIPDB", type="password")
    st.markdown("---")
    st.info("Здесь мы позже можем добавить поля для Telegram-бота (Token и Chat ID).")

# 3. ОСНОВНОЙ ЭКРАН
st.title("🛡️ SecOps: Threat Intelligence")
st.markdown("Продвинутый дашборд для проверки репутации IP-адресов.")

ip_to_check = st.text_input("🌐 Введите IP-адрес для проверки", "121.15.140.235")

if st.button("🚀 Запустить разведку"):
    if not api_key:
        st.sidebar.error("Сначала введите API-ключ слева!") # Ошибка появится в сайдбаре
    else:
        with st.spinner("Анализируем базы данных хакеров..."):
            url = "https://api.abuseipdb.com/api/v2/check"
            querystring = {'ipAddress': ip_to_check, 'maxAgeInDays': '90'}
            headers = {'Accept': 'application/json', 'Key': api_key}
            
            try:
                response = requests.request(method='GET', url=url, headers=headers, params=querystring)
                response.raise_for_status() 
                data = response.json()
                
                score = data['data']['abuseConfidenceScore']
                country = data['data']['countryCode']
                usage_type = data['data']['usageType']
                isp = data['data'].get('isp', 'Неизвестно')
                
                st.markdown("---")
                st.subheader("📊 Результаты анализа")
                
                # Делаем 4 колонки для вывода
                col1, col2, col3, col4 = st.columns(4)
                
                # Добавляем цветовой индикатор (дельта) к оценке угрозы
                if score > 50:
                    col1.metric("Уровень угрозы", f"{score}/100", "Критично", delta_color="inverse")
                else:
                    col1.metric("Уровень угрозы", f"{score}/100", "В норме", delta_color="normal")
                    
                col2.metric("Страна", country)
                col3.metric("Тип сети", usage_type)
                col4.metric("Провайдер", isp)
                
                if score > 50:
                    st.error(f"🚨 АЛЕРТ: IP-адрес {ip_to_check} крайне подозрительный. Рекомендуется блокировка!")
                else:
                    st.success(f"✅ IP-адрес {ip_to_check} выглядит безопасным.")
                    st.balloons() # Запускаем шарики успеха!
                
                # Скрытый блок для инженеров
                with st.expander("🔍 Посмотреть сырые данные от сервера (JSON)"):
                    st.json(data)
                    
            except Exception as e:
                st.error(f"Ошибка при подключении к API: {e}")