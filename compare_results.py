# compare_results.py 
"""
Part B vs Part D comparison

Compares the DNS resolution results from Part B (using default resolver) and Part D (using custom resolver).
Generates a comparison table and plots for H1 analysis.
"""
import json
import matplotlib.pyplot as plt

def load_results(part_b_file='part_b_results.json', part_d_file='part_d_results.json'):
    """Load results from both parts"""
    try:
        with open(part_b_file, 'r') as f:
            part_b = json.load(f)
    except FileNotFoundError:
        print(f"Error: {part_b_file} not found")
        return {}, {}
        
    try:
        with open(part_d_file, 'r') as f:
            part_d = json.load(f)
    except FileNotFoundError:
        print(f"Error: {part_d_file} not found")
        return {}, {}
        
    return part_b, part_d

def load_resolver_logs(log_file='./dns_resolver_log.json'):
    """Load resolver logs for H1 analysis"""
    try:
        with open(log_file, 'r') as f:
            logs = [json.loads(line.strip()) for line in f if line.strip()]
        return logs
    except FileNotFoundError:
        print(f"Error: {log_file} not found")
        return []

def extract_h1_first_10_queries(logs):
    """Extract data for first 10 unique domain queries from H1"""
    h1_logs = [log for log in logs if log.get('client_ip') == '10.0.0.1' and log.get('step_of_resolution') == 'FINAL']
    
    unique_domains = []
    domain_data = {}
    
    for log in h1_logs:
        domain = log['domain_name']
        if domain not in unique_domains:
            unique_domains.append(domain)
            domain_data[domain] = {
                'total_time': log['total_time_to_resolution_ms'],
                'servers_visited': log['servers_visited']
            }
    
    # Take first 10 unique domains
    first_10_domains = unique_domains[:10]
    first_10_data = {domain: domain_data[domain] for domain in first_10_domains}
    
    return first_10_domains, first_10_data

def generate_h1_plots(logs):
    """Generate required plots for H1 first 10 URLs"""
    domains, domain_data = extract_h1_first_10_queries(logs)
    
    if not domains:
        print("Error: No H1 query data found in resolver logs")
        return
    
    # Prepare data for plotting
    latencies = [domain_data[domain]['total_time'] for domain in domains]
    servers_visited = [domain_data[domain]['servers_visited'] for domain in domains]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    
    # Plot 1: Latency per query
    bars1 = ax1.bar(range(len(domains)), latencies, color='lightblue', alpha=0.7)
    ax1.set_xlabel('Query Index')
    ax1.set_ylabel('Latency (ms)')
    ax1.set_title('Latency per Query for H1\n(First 10 URLs)')
    ax1.set_xticks(range(len(domains)))
    ax1.set_xticklabels([f'Q{i+1}' for i in range(len(domains))])
    ax1.grid(True, alpha=0.3)
    
    for bar, latency in zip(bars1, latencies):
        ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 5, 
                f'{latency:.0f}ms', ha='center', va='bottom', fontsize=8)
    
    # Plot 2: DNS servers visited
    bars2 = ax2.bar(range(len(domains)), servers_visited, color='lightcoral', alpha=0.7)
    ax2.set_xlabel('Query Index')
    ax2.set_ylabel('DNS Servers Visited')
    ax2.set_title('DNS Servers Visited per Query for H1\n(First 10 URLs)')
    ax2.set_xticks(range(len(domains)))
    ax2.set_xticklabels([f'Q{i+1}' for i in range(len(domains))])
    ax2.grid(True, alpha=0.3)
    
    for bar, servers in zip(bars2, servers_visited):
        ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.1, 
                f'{servers}', ha='center', va='bottom', fontsize=8)
    
    plt.tight_layout()
    plt.savefig('part_d_h1_analysis.png', dpi=300, bbox_inches='tight')
    print("H1 analysis plots saved as 'part_d_h1_analysis.png'")

def generate_comparison_table(part_b, part_d):
    """Generate comparison table"""
    print("\n" + "="*120)
    print("PART B (8.8.8.8) vs PART D (10.0.0.5) - DNS RESOLUTION COMPARISON")
    print("="*120)
    print(f"{'Host':<8} | {'Latency B':<12} | {'Latency D':<12} | {'Throughput B':<14} | {'Throughput D':<14} | {'Success B':<10} | {'Success D':<10} | {'Failed B':<10} | {'Failed D':<10}")
    print("-"*120)
    
    for host in ['H1', 'H2', 'H3', 'H4']:
        if host in part_b and host in part_d:
            b = part_b[host]
            d = part_d[host]
            print(f"{host:<8} | {b['avg_latency']:<12.2f} | {d['avg_latency']:<12.2f} | {b['throughput']:<14.2f} | {d['throughput']:<14.2f} | {b['success_count']:<10} | {d['success_count']:<10} | {b['fail_count']:<10} | {d['fail_count']:<10}")

def run_comparison():
    """Main function to run comparison"""
    # Load results
    part_b, part_d = load_results()
    
    if not part_b or not part_d:
        return
    
    #resolver logs for H1 analysis
    resolver_logs = load_resolver_logs()
    
    # Generates H1 specific plots
    if resolver_logs:
        generate_h1_plots(resolver_logs)
    
    # Generates comparison table
    generate_comparison_table(part_b, part_d)

if __name__ == '__main__':
    run_comparison()