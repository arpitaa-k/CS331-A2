# part_d_analysis.py 
"""Part D Analysis: DNS Resolution using Custom Iterative Resolver

This script performs DNS resolution analysis for four hosts using a custom 
iterative DNS resolver. It processes PCAP files to extract domain names, executes 
DNS queries, measures performance metrics, and generates a consolidated log file.
"""

import time
import json
import matplotlib.pyplot as plt
import pyshark
import os
from mininet.log import info, warn

# Configuration
PCAP_FILES = {
    'H1': 'PCAP_1_H1.pcap',
    'H2': 'PCAP_2_H2.pcap', 
    'H3': 'PCAP_3_H3.pcap',
    'H4': 'PCAP_4_H4.pcap',
}
PART_D_RESULTS_FILE = 'part_d_results.json'
RESOLVER_LOG_FILE = '/tmp/dns_resolver_log.json'

def extract_urls_from_pcap(pcap_file):
    """Extracts unique DNS query domain names from PCAP file."""
    info(f" -> Extracting domains from {pcap_file}...")
    domains = []
    try:
        cap = pyshark.FileCapture(pcap_file, display_filter='dns.flags.response == 0 and dns.qry.type == 1')
        
        for packet in cap:
            if 'DNS' in packet and hasattr(packet.dns, 'qry_name'):
                domain = packet.dns.qry_name
                if domain.endswith('.'):
                    domain = domain[:-1]
                domains.append(domain)
                
        cap.close()
        
        unique_domains = sorted(list(set(domains)))
        info(f" -> Found {len(unique_domains)} unique domains\n")
        return unique_domains
    
    except Exception as e:
        warn(f"Error reading PCAP {pcap_file}: {e}\n")
        return []

def analyze_resolver_logs(host_name, domains_queried):
    """Analyze resolver logs to extract performance data for plots"""
    try:
        with open(RESOLVER_LOG_FILE, 'r') as f:
            logs = [json.loads(line) for line in f.readlines()]
    except:
        return [], []
    
    # Filter logs for this host's queries
    host_logs = [log for log in logs if any(domain in log['domain_name'] for domain in domains_queried[:10])]
    
    latencies = []
    servers_visited = []
    
    for domain in domains_queried[:10]:
        domain_logs = [log for log in host_logs if log['domain_name'] == domain]
        if domain_logs:
            # Get the final resolution log for this domain
            final_log = domain_logs[-1]
            latencies.append(final_log['total_time_to_resolution_ms'])
            servers_visited.append(final_log['servers_visited'])
        else:
            latencies.append(0)
            servers_visited.append(0)
    
    return latencies, servers_visited

def run_dns_queries_part_d(host, pcap_file):
    """Run DNS queries using custom iterative resolver 10.0.0.5"""
    info(f'\n--- Running DNS queries for {host.name} (Custom Iterative Resolver: 10.0.0.5) ---\n')

    if not os.path.exists(pcap_file):
        warn(f"PCAP file not found: {pcap_file}. Skipping {host.name}.\n")
        return None, []

    urls = extract_urls_from_pcap(pcap_file)
    if not urls:
        warn(f'No domains found in {pcap_file} for {host.name}. Skipping.\n')
        return None, []

    total_latency_msec = 0
    success_count = 0
    fail_count = 0
    query_count = len(urls)
    start_time = time.time()
    total_bytes = 0
    
    for i, url in enumerate(urls):
        # Use custom iterative resolver
        cmd = f"dig @10.0.0.5 {url} A +time=10 +tries=2"
        output = host.cmd(cmd)
        
        total_bytes += len(output.encode())
        is_success = "status: NOERROR" in output and "ANSWER SECTION:" in output

        latency = 0
        if is_success:
            success_count += 1
            # Parse latency from dig output
            for line in output.splitlines():
                if "Query time:" in line:
                    try:
                        latency = int(line.split('Query time: ')[1].split(' ')[0])
                        total_latency_msec += latency
                        break
                    except (IndexError, ValueError):
                        latency = 0
            info(f' [{i+1}/{query_count}] {url} [SUCCESS] Latency: {latency} msec\n')
        else:
            fail_count += 1
            warn(f' [{i+1}/{query_count}] {url} [FAILED]\n')
        
        # Small delay to avoid overwhelming the resolver
        if i < len(urls) - 1:
            time.sleep(0.1)

    end_time = time.time()
    total_time_sec = end_time - start_time

    # Calculate Metrics
    avg_latency_msec = total_latency_msec / success_count if success_count > 0 else 0
    throughput = total_bytes / total_time_sec if total_time_sec > 0 else 0

    # Print Summary
    print('\n' + '='*80)
    print(f'   PART D: DNS RESOLUTION REPORT FOR {host.name} (Iterative Resolver: 10.0.0.5)')
    print('='*80)
    print('{:<25} {:>20}'.format('Total Queries:', query_count))
    print('{:<25} {:>20}'.format('Successfully Resolved:', success_count))
    print('{:<25} {:>20}'.format('Failed Resolutions:', fail_count))
    print('{:<25} {:>20.2f} msec'.format('Average Lookup Latency:', avg_latency_msec))
    print('{:<25} {:>20.2f} Bytes/sec'.format('Average Throughput:', throughput))
    print('='*80 + '\n')
    
    return {
        'host': host.name,
        'avg_latency': avg_latency_msec,
        'throughput': throughput,
        'success_count': success_count,
        'fail_count': fail_count,
        'total_queries': query_count
    }, urls

def run_part_d(h1, h2, h3, h4):
    """Main Part D analysis function with iterative resolver"""
    info('*** Starting Part D Analysis (Custom Iterative Resolver: 10.0.0.5) ***\n')

    results_d = {}
    h1_urls = []
    
    # Run queries for each host
    info('*** Processing H1 (PCAP_1_H1.pcap) ***\n')
    res_h1, urls_h1 = run_dns_queries_part_d(h1, PCAP_FILES['H1'])
    if res_h1:
        results_d['H1'] = res_h1
        h1_urls = urls_h1
    
    info('*** Processing H2 (PCAP_2_H2.pcap) ***\n')
    res_h2, _ = run_dns_queries_part_d(h2, PCAP_FILES['H2'])
    if res_h2:
        results_d['H2'] = res_h2
    
    info('*** Processing H3 (PCAP_3_H3.pcap) ***\n')
    res_h3, _ = run_dns_queries_part_d(h3, PCAP_FILES['H3'])
    if res_h3:
        results_d['H3'] = res_h3
    
    info('*** Processing H4 (PCAP_4_H4.pcap) ***\n')
    res_h4, _ = run_dns_queries_part_d(h4, PCAP_FILES['H4'])
    if res_h4:
        results_d['H4'] = res_h4
    
    # Save results
    final_results_d = {k: v for k, v in results_d.items() if v is not None}
    try:
        with open(PART_D_RESULTS_FILE, 'w') as f:
            json.dump(final_results_d, f, indent=4)
        info(f" Part D results saved to {PART_D_RESULTS_FILE}\n")
    except Exception as e:
        warn(f" Could not save Part D results: {e}\n")

    # Final report
    print('\n' + '#'*80)
    print('# CONSOLIDATED PART D REPORT (Iterative Resolver: 10.0.0.5) #')
    print('#'*80)
    print('{:<10} | {:<20} | {:<15} | {:<10} | {:<10}'.format(
        'Host', 'Avg Latency (msec)', 'Throughput (B/s)', 'Success', 'Failed'))
    print('-'*80)

    for host_name, res in final_results_d.items():
        print('{:<10} | {:<20.2f} | {:<15.2f} | {:<10} | {:<10}'.format(
            res['host'], res['avg_latency'], res['throughput'], 
            res['success_count'], res['fail_count']))
    print('#'*80)
    
    info('\nPart D analysis complete.\n')
    return final_results_d