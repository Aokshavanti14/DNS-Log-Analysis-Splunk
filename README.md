# DNS Log Analysis and Threat Detection Using Splunk SIEM

## Introduction

DNS (Domain Name System) logs provide valuable information about network communication and can help identify unusual activities, failed domain lookups, and potential security threats.

This project focuses on analysing DNS logs using **Splunk Cloud SIEM** to monitor DNS traffic, investigate suspicious client behaviour, and identify potential indicators of DNS-based threats.

The project uses a historical Zeek DNS dataset from the SecRepo MACCDC 2012 collection. Splunk Search Processing Language (SPL) is used to extract relevant fields, analyse DNS events, detect unusual patterns, and build an interactive security monitoring dashboard.

## Prerequisites
Before analyzing DNS logs in Splunk, ensure the following:
- Splunk instance is installed and configured.
- DNS log data sources are configured to forward logs to Splunk.

## Project Objectives

- Analyse DNS traffic and understand network communication patterns.
- Identify frequently queried domains and DNS query types.
- Detect clients generating excessive NXDOMAIN responses.
- Investigate failed DNS requests and unusual domain activity.
- Identify potential DNS beaconing and tunnelling indicators.
- Create a Splunk dashboard for security monitoring.
- Configure automated alerts for suspicious DNS activity.

## Tools and Technologies

- **SIEM Platform:** Splunk Cloud
- **Log Source:** Zeek DNS logs
- **Dataset:** SecRepo MACCDC 2012
- **Query Language:** Splunk Search Processing Language (SPL)
- **Operating System:** Windows 11

## Dataset Preparation

The DNS dataset was obtained from the SecRepo dataset collection.

**Dataset download:** [MACCDC 2012 DNS Log](https://www.secrepo.com/maccdc2012/dns.log.gz)

The compressed file was extracted and saved locally before being uploaded to Splunk Cloud.

The DNS log contains information such as:

- Timestamp
- Source IP address and port
- Destination IP address and port
- DNS query name
- Query type
- Response code
- DNS answers and TTL values

## Steps to Ingest DNS Logs into Splunk Cloud

### 1. Access Splunk Cloud

- Open the Splunk Cloud interface.
- Sign in to your Splunk account.
- Navigate to the **Add Data** option.

### 2. Upload the DNS Dataset

- Select **Upload** as the data input method.
- Choose the extracted `dns.log` file.
- Proceed to the source type configuration.

### 3. Configure Source Type

Configure the following settings:

| Setting | Value |
|---|---|
| Index | `main` |
| Source | `dns.log` |
| Sourcetype | `custom_dns` |

### 4. Review and Submit

- Review the selected file and data input settings.
- Submit the data for ingestion.
- Wait for Splunk to complete the upload.

### 5. Verify DNS Events

Run the following SPL query to verify that DNS events are available:

```spl
index=main sourcetype=custom_dns
```

## Steps to Analyse DNS Logs Using Splunk

### 1. Search DNS Events

Retrieve DNS events from the uploaded dataset:

```spl
index=main sourcetype=custom_dns earliest=0
```

### 2. Extract Relevant DNS Fields

The DNS log contains multiple fields stored in raw event data. The `rex` command is used to extract relevant information for further analysis.

Important fields include:

- `ts` – Event timestamp
- `src_ip` – Source IP address
- `dest_ip` – Destination IP address
- `query` – Requested domain or DNS name
- `qtype_name` – DNS query type
- `rcode_name` – DNS response code

Example:

```spl
index=main sourcetype=custom_dns earliest=0
| rex field=_raw "^(?<ts>\S+)\s+(?<uid>\S+)\s+(?<src_ip>\S+)\s+(?<src_port>\S+)\s+(?<dest_ip>\S+)\s+(?<dest_port>\S+)\s+(?<protocol>\S+)\s+(?<trans_id>\S+)\s+(?<query>\S+)\s+(?<qclass>\S+)\s+(?<qclass_name>\S+)\s+(?<qtype>\S+)\s+(?<qtype_name>\S+)\s+(?<rcode>\S+)\s+(?<rcode_name>\S+)"
```

### 3. Analyse DNS Traffic

Calculate the total number of DNS requests:

```spl
index=main sourcetype=custom_dns earliest=0
| stats count AS total_dns_queries
```

Identify the most active DNS clients:

```spl
index=main sourcetype=custom_dns earliest=0
| rex field=_raw "^\S+\s+\S+\s+(?<src_ip>\S+)"
| stats count AS dns_requests BY src_ip
| sort - dns_requests
| head 10
```

### 4. Analyse DNS Response Codes

Identify the distribution of DNS response codes:

```spl
index=main sourcetype=custom_dns earliest=0
| rex field=_raw "^\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?<rcode_name>\S+)"
| stats count BY rcode_name
| sort - count
```

This helps identify failed DNS requests, including NXDOMAIN and REFUSED responses.

### 5. Detect High NXDOMAIN Activity

NXDOMAIN responses indicate that a requested domain name could not be resolved.

The following query identifies clients generating 100 or more NXDOMAIN responses:

```spl
index=main sourcetype=custom_dns earliest=0
| rex field=_raw "^\S+\s+\S+\s+(?<src_ip>\S+)\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(?<rcode_name>\S+)"
| search rcode_name=NXDOMAIN
| stats count AS nxdomain_count BY src_ip
| where nxdomain_count >= 100
| sort - nxdomain_count
```

### 6. Investigate Unusual DNS Activity

DNS logs can contain patterns that deserve further investigation, such as:

- Unusually high DNS request volumes.
- Repeated failed DNS requests.
- Long or unusual DNS query names.
- Frequent requests at regular intervals.
- Clients generating excessive NXDOMAIN responses.

These patterns may indicate suspicious behaviour, but they do not independently confirm malicious activity.

## Splunk Dashboard Development

An interactive dashboard named **DNS Threat Detection Dashboard** was created to provide a centralized view of DNS activity and potential security indicators.

The dashboard includes:

1. **DNS Overview:** Total DNS queries, unique source IPs, failed DNS queries, high-volume clients, and suspicious DNS clients.
2. **DNS Traffic Analysis:** DNS query type distribution and traffic trends over time.
3. **DNS Failure Analysis:** DNS response failure rates and frequently unresolved domains.
4. **NXDOMAIN Investigation:** Top 10 clients generating NXDOMAIN responses.
5. **Suspicious DNS Activity:** Potential beaconing, tunnelling indicators, unusual DNS query patterns, and high-volume activity.

### Dashboard Screenshots

![Dashboard Overview](Dashboard/01-dashboard-overview.png)

![DNS Traffic Analysis](Dashboard/02-dns-traffic-analysis.png)

![NXDOMAIN Investigation](Dashboard/04-nxdomain-investigation.png)

![Suspicious DNS Activity](Dashboard/05-suspicious-dns-activity.png)

## Alert Configuration

A scheduled alert named **High NXDOMAIN Activity Detection** was configured in Splunk.

**Detection condition:**
- Identifies DNS clients generating 100 or more NXDOMAIN responses.
- Runs on a daily schedule.
- Triggers when matching results are found.
- Sends an email notification containing the alert details.

This demonstrates how Splunk can be configured to notify security analysts when suspicious DNS activity is detected.

### Alert Screenshots

![NXDOMAIN Alert Email](Alerts/06-nxdomain-alert-email.png)

## Key Findings

The analysis produced the following results:

| Metric | Result |
|---|---:|
| Total DNS Queries | 422,130 |
| Unique Source IPs | 249 |
| NXDOMAIN Responses | 49,923 |
| REFUSED Responses | 1,764 |
| Total Failed DNS Responses | 51,687 |
| DNS Failure Rate | 12.24% |

The investigation also identified clients with high NXDOMAIN counts, repeated DNS request patterns, and unusual DNS query names.

These observations provide useful investigation leads for further security analysis.

## Limitations

- The project uses historical DNS logs from March 2012 rather than live network traffic.
- The configured scheduled alert demonstrates alerting functionality and does not represent continuous real-time network monitoring.
- Suspicious DNS patterns require additional investigation and threat intelligence before being classified as malicious.

## Conclusion

This project demonstrates the practical use of Splunk Cloud SIEM for DNS log analysis and threat detection.

Through log ingestion, field extraction, SPL-based investigation, dashboard development, and alert configuration, the project provides a practical approach to identifying unusual DNS activity and supporting security investigations.

The project also provides hands-on experience with SIEM operations and fundamental SOC Analyst activities.
