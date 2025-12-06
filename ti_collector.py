import requests
import json
import os
from dotenv import load_dotenv

# --- CONFIGURATION & API SETUP ---
load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_API_KEY")

# -----------------------------------------------------
# 1. ABUSEIPDB: Extraction (E) and Partial Transformation (T)
# -----------------------------------------------------

def fetch_abuseipdb_blacklist(confidence_score=90, limit=1000):
    """
    Fetches the AbuseIPDB blacklist of IPs with a minimum confidence score.
    Endpoint: https://api.abuseipdb.com/api/v2/blacklist
    """
    print("--- 1. Fetching AbuseIPDB Blacklist ---")
    
    url = 'https://api.abuseipdb.com/api/v2/blacklist'
    
    querystring = {
        'confidenceMinimum': confidence_score,
        'limit': limit
    }
    
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_KEY
    }
    
    try:
        response = requests.request(method='GET', url=url, headers=headers, params=querystring, timeout=10)
        response.raise_for_status()  # Raise HTTPError for bad responses (4xx or 5xx)
        
        data = response.json().get('data', [])
        print(f"Successfully fetched {len(data)} malicious IPs.")
        
        # Normalize/Transform the data for consistency
        normalized_iocs = []
        for item in data:
            normalized_iocs.append({
                "ioc_type": "ipv4",
                "indicator": item.get('ipAddress'),
                "source": "AbuseIPDB",
                "severity_score": item.get('abuseConfidenceScore'),
                "country": item.get('countryCode'),
                "last_reported": item.get('lastReportedAt')
            })
        
        return normalized_iocs
    
    except requests.exceptions.RequestException as e:
        print(f"Error fetching AbuseIPDB data: {e}")
        return []

# -----------------------------------------------------
# 2. VIRUSTOTAL: Enrichment (T) for a single IP
# -----------------------------------------------------

def enrich_with_virustotal(ip_address):
    """
    Gets a detailed report for a single IP from VirusTotal.
    Endpoint: https://www.virustotal.com/api/v3/ip_addresses/{ip}
    """
    print(f"\n--- 2. Enriching IP: {ip_address} with VirusTotal ---")
    
    url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip_address}'
    
    headers = {
        'Accept': 'application/json',
        'x-apikey': VIRUSTOTAL_KEY
    }
    
    try:
        response = requests.request('GET', url, headers=headers, timeout=10)
        response.raise_for_status()
        
        vt_data = response.json().get('data', {})
        attributes = vt_data.get('attributes', {})
        
        # Extract key enrichment metrics (The Transformation)
        last_analysis = attributes.get('last_analysis_stats', {})
        
        vt_enrichment = {
            "vt_total_engines": last_analysis.get('malicious', 0) + last_analysis.get('suspicious', 0) + last_analysis.get('harmless', 0) + last_analysis.get('timeout', 0),
            "vt_malicious_count": last_analysis.get('malicious', 0),
            "vt_asn": attributes.get('asn'),
            "vt_isp": attributes.get('isp'),
        }
        
        return vt_enrichment
        
    except requests.exceptions.RequestException as e:
        print(f"Error enriching with VirusTotal for {ip_address}: {e}")
        return {}

# -----------------------------------------------------
# 3. Main Execution Function (The Data Pipeline)
# -----------------------------------------------------

def main():
    """
    Runs the full ETL pipeline for IOC collection and enrichment.
    """
    if not ABUSEIPDB_KEY or not VIRUSTOTAL_KEY:
        print("ERROR: API keys not loaded. Check your .env file.")
        return

    # E: Extraction - Get the list of bad IPs
    ioc_list = fetch_abuseipdb_blacklist(confidence_score=95, limit=5) # Start small for testing

    if not ioc_list:
        print("No IOCs to process. Exiting.")
        return

    final_dataset = []
    
    # T: Transformation/Enrichment - Loop through the list and enrich a few
    for ioc in ioc_list:
        print("-" * 30)
        print(f"Processing IOC: {ioc['indicator']}")
        
        # Only enrich the first 3 or 5 to stay under public API limits
        if len(final_dataset) < 3: 
            vt_enrichment = enrich_with_virustotal(ioc['indicator'])
            ioc.update(vt_enrichment) # Merge the VT data into the AbuseIPDB data
        
        final_dataset.append(ioc)

    # Output (T): Print the final normalized dataset (ready for Load L)
    print("\n--- Final Normalized Threat Intelligence Dataset (Sample) ---")
    print(json.dumps(final_dataset, indent=4))
    
    # --- NEXT STEP (L - LOAD): Save the JSON to a file for loading into Kibana/Splunk ---
    with open('ti_data_ready_for_load.json', 'w') as f:
        json.dump(final_dataset, f, indent=4)
        
    print("\n--- Saved data to ti_data_ready_for_load.json ---")
    
    # --- ACTIONABLE OUTPUT: Generate simple blocklist file ---
    blocklist_ips = [ioc['indicator'] for ioc in final_dataset if ioc.get('severity_score', 0) >= 95]
    with open('firewall_blocklist.txt', 'w') as f:
        f.write("# Automated daily blocklist from Threat Intelligence Dashboard\n")
        for ip in blocklist_ips:
            f.write(f"deny {ip};\n") # Example format for Nginx/other firewalls
            
    print(f"--- Generated actionable blocklist with {len(blocklist_ips)} entries: firewall_blocklist.txt ---")


if __name__ == "__main__":
    main()
