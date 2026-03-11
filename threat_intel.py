# Soliannikov Vladyslav. Example of a module for threat intelligence analysis in Python.

# This module provides functions for analyzing and processing threat intelligence data.
# It includes functions for parsing threat reports, extracting indicators of compromise (IOCs),
# and generating actionable insights for cybersecurity teams.

import requests
import json

# 1. Configuration
# This is a real IP address observed in brute-force attacks
IP_TO_CHECK = "121.15.140.235" 
ABUSE_IPDB_API_KEY = "your_api_key_here"  # Replace with your actual API key from AbuseIPDB

def check_ip_reputation(ip, api_key):
    print(f"[*] Starting IP address check: {ip}...")
    
    url = "https://api.abuseipdb.com/api/v2/check"
    
    # Request parameters (looking for reports over the last 90 days)
    querystring = {
        'ipAddress': ip, 
        'maxAgeInDays': '90'
    }
    
    # Authorization headers
    headers = {
        'Accept': 'application/json',
        'Key': api_key
    }
    
    try:
        # 2. Send a GET request to the API
        response = requests.request(method='GET', url=url, headers=headers, params=querystring)
        response.raise_for_status() # Check for errors (e.g., invalid key)
        
        # 3. Parse the JSON response
        data = response.json()
        score = data['data']['abuseConfidenceScore']
        usage_type = data['data']['usageType']
        country = data['data']['countryCode']
        
        # 4. Decision-making logic (SOAR)
        print("\n--- THREAT INTEL RESULTS ---")
        print(f"Country: {country}")
        print(f"Usage Type: {usage_type}")
        print(f"Threat Score (0-100): {score}")
        
        if score > 50:
            print("\n[!] ALERT: Highly suspicious IP address. Firewall blocking recommended.")
        else:
            print("\n[V] The IP address appears safe.")
            
    except Exception as e:
        print(f"Error connecting to API: {e}")

# Execute the function
if __name__ == "__main__":
    check_ip_reputation(IP_TO_CHECK, ABUSE_IPDB_API_KEY)