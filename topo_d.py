# topo_d.py

"""PART D: Topology and Execution Script with Iterative DNS Resolver

Creates a Mininet topology with NAT and configures hosts to use a custom iterative DNS resolver.
"""

from mininet.net import Mininet
from mininet.node import OVSController
from mininet.link import TCLink
from mininet.log import setLogLevel, info, error 
from mininet.cli import CLI
import time
import os
import part_d_analysis

# --- Configuration ---
NAT_IP = '10.0.0.254'
CUSTOM_RESOLVER_IP = '10.0.0.5'
HOSTS_TO_CONFIGURE = ['H1', 'H2', 'H3', 'H4']

def create_topology():
    """Creates the custom topology with NAT."""
    LINK_CONFIG = dict(cls=TCLink, bw=100, r2q=10)
    net = Mininet(controller=OVSController, link=TCLink)
    net.addController('c0')

    # Add switches
    s1 = net.addSwitch('S1')
    s2 = net.addSwitch('S2')
    s3 = net.addSwitch('S3')
    s4 = net.addSwitch('S4')

    # Add hosts
    h1 = net.addHost('H1', ip='10.0.0.1/24', defaultRoute=f'via {NAT_IP}')
    h2 = net.addHost('H2', ip='10.0.0.2/24', defaultRoute=f'via {NAT_IP}')
    h3 = net.addHost('H3', ip='10.0.0.3/24', defaultRoute=f'via {NAT_IP}')
    h4 = net.addHost('H4', ip='10.0.0.4/24', defaultRoute=f'via {NAT_IP}')
    dns = net.addHost('dns', ip=f'{CUSTOM_RESOLVER_IP}/24', defaultRoute=f'via {NAT_IP}')

    # Add NAT
    net.addNAT(name='nat', ip=f'{NAT_IP}/24', connect=s4)
    
    # Create links
    net.addLink(h1, s1, delay='2ms', **LINK_CONFIG)
    net.addLink(h2, s2, delay='2ms', **LINK_CONFIG)
    net.addLink(h3, s3, delay='2ms', **LINK_CONFIG)
    net.addLink(h4, s4, delay='2ms', **LINK_CONFIG)
    net.addLink(dns, s2, delay='1ms', **LINK_CONFIG)
    net.addLink(s1, s2, delay='5ms', **LINK_CONFIG)
    net.addLink(s2, s3, delay='8ms', **LINK_CONFIG)
    net.addLink(s3, s4, delay='10ms', **LINK_CONFIG)

    info('*** Starting network and configuring NAT\n')
    net.start()
    
    # Configure NAT
    nat_node = net.get('nat')
    nat_node.cmd('sysctl -w net.ipv4.ip_forward=1')
    nat_node.cmd('iptables -t nat -F POSTROUTING')
    nat_node.cmd('iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE')
    nat_node.cmd('iptables -A FORWARD -j ACCEPT')

    # Set default routes
    for host in [h1, h2, h3, h4, dns]:
        host.setDefaultRoute(f'via {NAT_IP}')

    return net, net.get('H1'), net.get('H2'), net.get('H3'), net.get('H4'), net.get('dns')

def configure_hosts_for_custom_resolver(net):
    """Configures hosts to use the custom iterative resolver."""
    info(f'\n*** Part D: Configuring hosts for iterative resolver ({CUSTOM_RESOLVER_IP}) ***\n')
    
    for h_name in HOSTS_TO_CONFIGURE:
        host = net.get(h_name)
        host.cmd('echo "" > /etc/resolv.conf')
        host.cmd(f'echo "nameserver {CUSTOM_RESOLVER_IP}" >> /etc/resolv.conf')
        info(f'  {h_name}: Resolver set to {CUSTOM_RESOLVER_IP}\n')

def run_part_d_simulation():
    """Main function for Part D with iterative DNS resolver"""
    setLogLevel('info')

    try:
        net, h1, h2, h3, h4, dns = create_topology()
        
        # Configure hosts
        configure_hosts_for_custom_resolver(net)
        info('\n*** STEP 1: Starting iterative DNS resolver on dns host (10.0.0.5) ***\n')
        
        # enhanced iterative resolver start
        result = dns.cmd('python3 custom_resolver.py > /tmp/resolver_output.log 2>&1 &')
        info(f'Resolver start result: {result}\n')
        
        # Wait for resolver to start
        time.sleep(5)
        
        # Verify it's running
        listening = dns.cmd('netstat -tulpn | grep :53 | wc -l').strip()
        if listening == '0':
            error('DNS resolver may not be listening on port 53\n')
        else:
            info('DNS resolver confirmed listening on port 53\n')

        # Run Part D analysis
        info('\n*** STEP 2: Starting Part D DNS Query Analysis ***\n')
        part_d_analysis.run_part_d(h1, h2, h3, h4)

        info('\n*** STEP 3: Analysis complete. Starting CLI... ***\n')
        CLI(net)

    except Exception as e:
        error(f'\nError: {e}\n')

if __name__ == '__main__':
    run_part_d_simulation()