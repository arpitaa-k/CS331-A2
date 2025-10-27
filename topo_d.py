# topo_d.py
from mininet.net import Mininet
from mininet.node import OVSController
from mininet.link import TCLink
from mininet.log import setLogLevel, info, error
from mininet.cli import CLI
import time
import os
import compare_results # Import the analysis logic

# --- Configuration ---
NAT_IP = '10.0.0.254'
CUSTOM_RESOLVER_IP = '10.0.0.5'
HOSTS_TO_CONFIGURE = ['H1', 'H2', 'H3', 'H4']

def create_topology():
    """
    Creates the custom topology with NAT.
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
    # Note: Use 'dns' as the name to match the previous scripts' convention
    dns = net.addHost('dns', ip=f'{CUSTOM_RESOLVER_IP}/24', defaultRoute=f'via {NAT_IP}') 

    # Add NAT (connects to s4)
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

    info('*** Starting network and enforcing NAT rules\n')
    net.start()
    
    # Post-start configuration for NAT and routes
    nat_node = net.get('nat')
    nat_node.cmd('sysctl -w net.ipv4.ip_forward=1')
    nat_node.cmd('iptables -t nat -F POSTROUTING')
    # Assuming the NAT interface is eth0 (Mininet default for NAT)
    nat_node.cmd('iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE') 
    nat_node.cmd('iptables -A FORWARD -j ACCEPT')

    # Set default route for all hosts via the NAT node
    for host in [h1, h2, h3, h4, dns]:
        host.setDefaultRoute(f'via {NAT_IP}')

    return net, net.get('H1'), net.get('H2'), net.get('H3'), net.get('H4'), net.get('dns')

def configure_hosts_for_custom_resolver(net):
    """
    Configures H1-H4 to use the custom resolver (10.0.0.5).
    """
    info(f'\n*** Part D Setup: Configuring hosts to use custom resolver ({CUSTOM_RESOLVER_IP}) ***\n')
    
    for h_name in HOSTS_TO_CONFIGURE:
        host = net.get(h_name)
        # Clear and set custom resolver IP
        host.cmd('echo "" > /etc/resolv.conf')
        host.cmd(f'echo "nameserver {CUSTOM_RESOLVER_IP}" >> /etc/resolv.conf')
        info(f'  {h_name}: Resolver set to {CUSTOM_RESOLVER_IP}\n')

def run_part_d_simulation():
    """
    Main function to setup network, configure hosts, and run the DNS queries.
    """
    setLogLevel('info')

    try:
        net, h1, h2, h3, h4, dns = create_topology()
        
        # 1. Configure hosts for custom resolver (Part C/D setup)
        configure_hosts_for_custom_resolver(net)

        info('\n*** STEP 1: Starting the custom DNS server on the \'dns\' host (10.0.0.5) ***\n')
        # Start the custom resolver in the background on the 'dns' host
        dns.cmd('python3 custom_resolver.py &')
        time.sleep(3) # Wait for the server to initialize
        
        # 2. Run the Part D analysis and save results
        info('\n*** STEP 2: Starting Part D DNS Query Analysis ***\n')
        compare_results.run_part_d(h1, h2, h3, h4)

        info('\n*** STEP 3: Analysis complete. Resolver log and results saved. ***\n')
        info('*** Starting CLI for verification. Type \'exit\' to stop the network. ***\n')
        
        CLI(net)

    except Exception as e:
        error(f'\nAn error occurred during simulation: {e}\n')
        
    finally:
        # Kill the background resolver process on the 'dns' host
        os.system("killall python3") 
        info('\n*** Stopping network...\n')
        if 'net' in locals() and net:
            net.stop()

if __name__ == '__main__':
    run_part_d_simulation()