# Repository Structure

dns_topo.py: Simulates the required topology with all hosts and switches, demonstrating basic connectivity. 

part_b.py: Contains functions to extract domains from PCAPs and run the DNS queries on Mininet hosts using the default resolver (8.8.8.8). Stores results of latency, throughput, success, and failure counts to part_b_results.json.

topo_b.py: Adds NAT to existing topology for robust external connectivity 

part_b_results.json: Stores results of latency, throughput, success, and failure counts of all 4 hosts.

topo_c.py: Sets DNS configuration to use custom resolver (10.0.0.5).

topo_d.py: Uses custom resolver (10.0.0.5).

custom_resolver.py: Implements a custom iterative resolver.

compare_results.py: Compares results of part B and D. Plots results of first 10 queries of PCAP_1_H1.

custom_resolver_log.json: Stores log messages of custom resolver with all the required fields.

part_d_h1_analysis.png: Shows plots of latency and no. of servers visited for first 10 queries of PCAP_1_H1.