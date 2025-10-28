#!/usr/bin/python3
"""
PART B: DNS Analysis Logic (Metrics Calculation)

Contains functions to extract domains from PCAPs and run the DNS queries on Mininet hosts, 
calculating latency, throughput, success, and failure counts using the default resolver (8.8.8.8).

This code saves results to part_b_results.json.
"""
from mininet.log import info, warn
import time
import os
import statistics
import pyshark
import json

# --- Configuration ---
DEFAULT_RESOLVER = '8.8.8.8' #Google's public DNS server
PCAP_FILES = {
    'H1': 'PCAP_1_H1.pcap',
    'H2': 'PCAP_2_H2.pcap',
    'H3': 'PCAP_3_H3.pcap',
    'H4': 'PCAP_4_H4.pcap',
}
RESULTS_FILE = 'part_b_results.json' # Output file for saving results

def extract_urls_from_pcap(pcap_file):
    """
    Extracts unique DNS query domain names (A records) from the given PCAP file using pyshark.
    Only extracts DNS queries (not responses) for A record types.
    """
    info(f" -> Extracting domains from {pcap_file}...")
    domains = []
    try:
        # Filter for DNS queries (Opcode: Standard Query, Type A record)
        # Used dns.flags.response == 0 to ensure it's a query, not a response.
        cap = pyshark.FileCapture(pcap_file, display_filter='dns.flags.response == 0 and dns.qry.type == 1')
        
        # Process each packet in the PCAP file
        for packet in cap:
            if 'DNS' in packet and hasattr(packet.dns, 'qry_name'):
                domain = packet.dns.qry_name
                
                # Remove trailing dot if present (e.g., "google.com."_
                if domain.endswith('.'):
                    domain = domain[:-1]
                domains.append(domain)
                
        cap.close()
        
        # Return unique domains to avoid redundant queries in the test
        return sorted(list(set(domains)))
    
    except Exception as e:
        warn(f"Error reading PCAP {pcap_file} with pyshark: {e}. Ensure tshark is installed.\n")
        return []


def run_dns_queries(host, pcap_file):
    """
    Runs 'dig' for every domain found in the PCAP file on the given host and reports performance metrics.
    """
    info(f'\n--- Running DNS queries for {host.name} ---\n')

    # Ensure PCAP file exists before extraction
    if not os.path.exists(pcap_file):
        warn(f"PCAP file not found: {pcap_file}. Skipping {host.name}.\n")
        return None

    urls = extract_urls_from_pcap(pcap_file)
    if not urls:
        warn(f'No domains found in {pcap_file} for {host.name}. Skipping.\n')
        return None

    # Initialize metrics
    total_latency_msec = 0 
    success_count = 0
    fail_count = 0
    query_count = len(urls)
    start_time = time.time()
    total_bytes = 0 
    
    # Configure host to use the default resolver (8.8.8.8)
    host.cmd(f'echo "nameserver {DEFAULT_RESOLVER}" > /etc/resolv.conf')
    
    for url in urls:
        cmd = f"dig @{DEFAULT_RESOLVER} {url} +time=5 +tries=1"
        output = host.cmd(cmd)
        
        # Estimate bytes based on output length for throughput calculation
        total_bytes += len(output.encode())
        
        is_success = "status: NOERROR" in output and "ANSWER SECTION:" in output

        if is_success:
            success_count += 1
            # Parse latency directly from dig's output
            latency = 0
            
            for line in output.splitlines():
                if "Query time:" in line:
                    try:
                        # latency in milliseconds
                        latency = int(line.split('Query time: ')[1].split(' msec')[0])
                        total_latency_msec += latency
                        
                    except (IndexError, ValueError):
                        warn(f"Warning: Could not parse latency for {url}. Assuming 0.\n")
                        latency = 0
                    break
            info(f' [{success_count}/{query_count}] {url} [SUCCESS] Latency: {latency} msec\n')
        
        else:
            fail_count += 1
            warn(f' [{success_count + fail_count}/{query_count}] {url} [FAILED]\n')

    # total time for throughput measurement
    end_time = time.time()
    total_time_sec = end_time - start_time

    avg_latency_msec = total_latency_msec / success_count if success_count > 0 else 0  
    throughput = total_bytes / total_time_sec if total_time_sec > 0 else 0  # Throughput (Bytes per second)

    # Summary Report for the host
    print('\n' + '='*80)
    print(f'           PART B: DNS RESOLUTION REPORT FOR {host.name} (Resolver: 8.8.8.8)')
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
    }


def run_part_b(h1, h2, h3, h4):
    """
    Main function for running the DNS query tests for Part B for all hosts and save results.
    """
    info('*** Starting Part B Analysis ***\n')

    # Each host processes its own PCAP file
    results = {}
    
    # Run queries for each host
    results['H1'] = run_dns_queries(h1, PCAP_FILES['H1'])
    results['H2'] = run_dns_queries(h2, PCAP_FILES['H2'])
    results['H3'] = run_dns_queries(h3, PCAP_FILES['H3'])
    results['H4'] = run_dns_queries(h4, PCAP_FILES['H4'])
    
    # Filter out None results and format for JSON save
    final_results = {k: v for k, v in results.items() if v is not None}
    
    # Results saved to JSON file
    try:
        with open(RESULTS_FILE, 'w') as f:
            json.dump(final_results, f, indent=4)
        info(f"\n*** Successfully saved Part B results to {RESULTS_FILE} ***\n")
    except Exception as e:
        warn(f"\n*** WARNING: Could not save Part B results to JSON: {e} ***\n")

    # Generate final consolidated table
    print('\n' + '#'*80)
    print('# CONSOLIDATED PART B REPORT (Data Saved to JSON) #')
    print('#'*80)
    print('{:<10} | {:<20} | {:<15} | {:<10} | {:<10}'.format(
        'Host', 'Avg Latency (msec)', 'Avg Throughput (B/s)', 'Success', 'Failed'))
    print('-'*80)

    for host_name, res in final_results.items():
        print('{:<10} | {:<20.2f} | {:<15.2f} | {:<10} | {:<10}'.format(
            res['host'], res['avg_latency'], res['throughput'], res['success_count'], res['fail_count']))
    print('#'*80)
    
    return final_results