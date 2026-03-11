import streamlit as st
import requests

# 1. Page configuration (now full-width)
st.set_page_config(page_title="Threat Intel Dashboard", page_icon="🛡️", layout="wide")

# 2. SIDEBAR (for settings)
with st.sidebar:
    st.image("https://img.icons8.com/color/96/000000/cyber-security.png", width=80)
    st.header("⚙️ Settings")
    api_key = st.text_input("🔑 AbuseIPDB API Key", type="password")
    st.markdown("---")
    st.info("Here we can later add fields for a Telegram bot (Token and Chat ID).")

# 3. MAIN SCREEN
st.title("🛡️ SecOps: Threat Intelligence")
st.markdown("Advanced dashboard for checking IP address reputation.")

ip_to_check = st.text_input("🌐 Enter IP address to check", "121.15.140.235")

if st.button("🚀 Launch Intel"):
    if not api_key:
        st.sidebar.error("Please enter your API key in the sidebar first!") # The error will appear in the sidebar
    else:
        with st.spinner("Analyzing threat databases..."):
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
                isp = data['data'].get('isp', 'Unknown')
                
                st.markdown("---")
                st.subheader("📊 Analysis Results")
                
                # Create 4 columns for output
                col1, col2, col3, col4 = st.columns(4)
                
                # Add a color indicator (delta) to the threat score
                if score > 50:
                    col1.metric("Threat Level", f"{score}/100", "Critical", delta_color="inverse")
                else:
                    col1.metric("Threat Level", f"{score}/100", "Normal", delta_color="normal")
                    
                col2.metric("Country", country)
                col3.metric("Network Type", usage_type)
                col4.metric("ISP", isp)
                
                if score > 50:
                    st.error(f"🚨 ALERT: IP address {ip_to_check} is highly suspicious. Blocking is recommended!")
                else:
                    st.success(f"✅ IP address {ip_to_check} appears safe.")
                    st.balloons() # Launch success balloons!
                
                # Hidden block for engineers
                with st.expander("🔍 View raw server data (JSON)"):
                    st.json(data)
                    
            except Exception as e:
                st.error(f"Error connecting to API: {e}")