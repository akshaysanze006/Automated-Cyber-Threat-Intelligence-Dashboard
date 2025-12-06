# 🚀 Project: Automated Cyber Threat Intelligence Dashboard

## Overview
This project is an automated Threat Intelligence (TI) dashboard that aggregates, enriches, and visualizes Indicators of Compromise (IOCs) from multiple public threat feeds. Built to provide a real-time, global view of cyber threats to inform defensive measures.

## 🛠️ Tech Stack
* **Language:** Python 3.x
* **Libraries:** `requests` (for API calls), `pandas` (for data manipulation), `geopy` (for geo-location enrichment).
* **Database/Visualization:** Elasticsearch + Kibana (ELK) or Splunk.
* **Threat Feeds:** AlienVault OTX, VirusTotal API, AbuseIPDB.

## 🧱 Architecture

* **Feeds:** Raw data (IPs, hashes, domains) pulled via Python script.
* **Enrichment:** Script enriches raw IOCs with reputation score, geo-location, and MITRE ATT&CK mapping (if applicable).
* **Ingestion:** Data pushed to Elasticsearch/Splunk index.
* **Dashboard:** Kibana/Splunk visualizes the data (Geo-map, Top IOCs).

## 🚀 Key Features
* Automated daily data fetching via **Cron Job/Scheduler**.
* Geo-location mapping of malicious source IPs.
* Automatic generation of a **Firewall Block List** (TXT/CSV format).

## Installation & Setup
1. Clone the repository: `git clone [Your-Repo-Link]`
2. Install dependencies: `pip install -r requirements.txt`
3. Set API Keys: Update the `config.ini` file with your **Virustotal** and **AbuseIPDB** keys.
4. Run: `python ti_collector.py`
