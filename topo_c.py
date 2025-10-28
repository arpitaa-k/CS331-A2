# topo_c.py
"""
Mininet Simulation for Assignment 2, Part C.
This script sets up the network, configures hosts to use 10.0.0.5, and provides CLI access for verification.
"""

from mininet.net import Mininet
from mininet.node import OVSController
from mininet.link import TCLink
from mininet.log import setLogLevel, info, error
from mininet.cli import CLI
import time

# --- Configuration ---
NAT_IP = '10.0.0.254'
CUSTOM_RESOLVER_IP = '10.0.0.5'
HOSTS_TO_CONFIGURE = ['H1', 'H2', 'H3', 'H4']

# --- Topology Definition ---
def create_topology():
    """
    Creates the custom topology and includes the NAT for verification.
    """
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
    dns = net.addHost('dns', ip=f'{CUSTOM_RESOLVER_IP}/24')

    # Add NAT
    nat_node = net.addNAT(
        name='nat', 
        ip=f'{NAT_IP}/24',
        connect=s4
    )
    
    # Create links
    net.addLink(h1, s1, delay='2ms', **LINK_CONFIG)
    net.addLink(h2, s2, delay='2ms', **LINK_CONFIG)
    net.addLink(h3, s3, delay='2ms', **LINK_CONFIG)
    net.addLink(h4, s4, delay='2ms', **LINK_CONFIG)
    net.addLink(dns, s2, delay='1ms', **LINK_CONFIG)
    net.addLink(s1, s2, delay='5ms', **LINK_CONFIG)
    net.addLink(s2, s3, delay='8ms', **LINK_CONFIG)
    net.addLink(s3, s4, delay='10ms', **LINK_CONFIG)

    info('*** Starting network\n')
    net.start()
    
    # CORRECT NAT Enforcement
    info('*** Enforcing NAT Rules (Fixing External Connectivity)\n')
    nat_node = net.get('nat')
    
    # Enable IP forwarding
    nat_node.cmd('sysctl -w net.ipv4.ip_forward=1')
    
    # Clear existing rules
    nat_node.cmd('iptables -t nat -F')
    nat_node.cmd('iptables -F FORWARD')

    nat_node.cmd('iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE')
    
    # Allow all forwarding
    nat_node.cmd('iptables -A FORWARD -j ACCEPT')
    
    info('*** Waiting for NAT configuration to settle...\n')
    time.sleep(2)

    return net, net.get('H1'), net.get('H2'), net.get('H3'), net.get('H4'), net.get('dns')

def configure_hosts_for_custom_resolver(net):
    """
    Configures H1-H4 to use the custom resolver (10.0.0.5).
    """
    info(f'\n*** Part C: Configuring hosts to use custom resolver ({CUSTOM_RESOLVER_IP}) ***\n')
    
    for h_name in HOSTS_TO_CONFIGURE:
        host = net.get(h_name)
        # Clear and set custom resolver IP
        host.cmd('echo "" > /etc/resolv.conf')
        host.cmd(f'echo "nameserver {CUSTOM_RESOLVER_IP}" >> /etc/resolv.conf')
        info(f'  {h_name}: Resolver set to {CUSTOM_RESOLVER_IP}\n')


def run_part_c():
    """
    Main function to setup network and configure hosts for Part C.
    """
    setLogLevel('info')

    try:
        net, h1, h2, h3, h4, dns = create_topology()
        
        # Set default routes for hosts that were not set during creation
        nat_ip = net.get('nat').IP()
        for host in [h1, h2, h3, h4, dns]:
            host.setDefaultRoute(f'via {nat_ip}')

        # Perform configuration required by Part C
        configure_hosts_for_custom_resolver(net)

        # To verify the setup 
        info('\n*** Network setup complete for Part C. ***\n')
        info('*** Next Steps to verify the setup:\n Start the custom DNS server on the \'dns\' host. (dns python3 custom_resolver.py &) ***\n')
        info('*** After starting the server, run: H1 ping -c 4 google.com ***\n')
        
        CLI(net)

    except Exception as e:
        error(f'\nAn error occurred during simulation: {e}\n')
        
    finally:
        info('\n*** Stopping network...\n')
        if 'net' in locals() and net:
            net.stop()

if __name__ == '__main__':
    run_part_c()