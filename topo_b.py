#!/usr/bin/python3
"""
PART B: Topology and Execution Script
Uses the net.addNAT() helper for robust external connectivity and sets the default route reliably on all hosts.
"""
from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, Controller
from mininet.link import TCLink
from mininet.log import setLogLevel, info, warn
from mininet.cli import CLI
import  part_b # Import the analysis logic

# --- Diagnostic Function ---
def check_nat_diagnostics(net, nat_ip, h1):
    """
    Runs commands on the NAT node and H1 to check connectivity components.
    """
    nat_node = net.get('nat')
    info('\n*** NAT DIAGNOSTICS START ***\n')

    # Check IP Forwarding (Must be 1)
    ip_forward = nat_node.cmd('sysctl net.ipv4.ip_forward').strip().split('=')[-1].strip()
    info(f' [NAT] IP Forwarding (sysctl): {ip_forward} (Should be 1)\n')
    
    # Check NAT iptables MASQUERADE Rule
    nat_rules = nat_node.cmd('iptables -t nat -L POSTROUTING -n --line-numbers').strip()
    masquerade_found = 'MASQUERADE' in nat_rules
    if masquerade_found:
        info(' [NAT] MASQUERADE Rule: FOUND\n')
    else:
        warn(' [NAT] MASQUERADE Rule: MISSING\n')

    # Check H1 Default Route (Must point to NAT)
    h1_route = h1.cmd('ip route show default').strip()
    if nat_ip in h1_route:
        info(f' [H1] Default Route: Correctly set to {nat_ip}\n')
    else:
        warn(f' [H1] Default Route: INCORRECT or missing. Output: {h1_route}\n')

    # Final External Connectivity Test
    ping_output = h1.cmd(f'ping -c 1 8.8.8.8')
    if "1 received" in ping_output:
        info("*** SUCCESS: External connectivity confirmed (Ping 8.8.8.8)!\n")
        return True
    else:
        warn(" *** FATAL ERROR: External ping failed. Cannot proceed reliably.\n")
        warn(f" Ping Output:\n {ping_output}\n")
        return False
        

def create_topology():
    """
    Creates the custom topology with NAT for Internet access.
    """
    net = Mininet(controller=Controller, switch=OVSKernelSwitch, link=TCLink)

    info('*** Adding controller\n')
    net.addController('c0')
    
    # NAT IP (the default gateway for all hosts)
    NAT_IP = '10.0.0.254'
    DEFAULT_R2Q = 10

    info('*** Adding switches\n')
    s1 = net.addSwitch('S1')
    s2 = net.addSwitch('S2')
    s3 = net.addSwitch('S3')
    s4 = net.addSwitch('S4')

    info('*** Adding hosts\n')
    # Added hosts with a dummy defaultRoute to allow setDefaultRoute to work later
    h1 = net.addHost('H1', ip='10.0.0.1/24', defaultRoute=f'via {NAT_IP}')
    h2 = net.addHost('H2', ip='10.0.0.2/24', defaultRoute=f'via {NAT_IP}')
    h3 = net.addHost('H3', ip='10.0.0.3/24', defaultRoute=f'via {NAT_IP}')
    h4 = net.addHost('H4', ip='10.0.0.4/24', defaultRoute=f'via {NAT_IP}')
    dns = net.addHost('dns', ip='10.0.0.5/24', defaultRoute=f'via {NAT_IP}') # The custom resolver host
    
    # Add NAT device for internet access
    net.addNAT(
        name='nat', 
        ip=f'{NAT_IP}/24', 
        connect=s4
    ) 

    info('*** Creating links\n')
    # Host-Switch links (bw=100, delay='2ms')
    net.addLink(h1, s1, bw=100, delay='2ms')
    net.addLink(h2, s2, bw=100, delay='2ms')
    net.addLink(h3, s3, bw=100, delay='2ms')
    net.addLink(h4, s4, bw=100, delay='2ms')
    
    # DNS Resolver link (S2-DNS)
    net.addLink(dns, s2, bw=100, delay='1ms')

    # Switch-Switch links
    net.addLink(s1, s2, bw=100, delay='5ms')
    net.addLink(s2, s3, bw=100, delay='8ms')
    net.addLink(s3, s4, bw=100, delay='10ms')

    info('*** Starting network\n')
    net.start()

    # Configure NAT and routing
    info('*** Enforcing Default Routes and NAT Rules (Fixing External Connectivity)\n')
    nat_node = net.get('nat') 
    
    # Set default routes for all hosts
    for h in [h1, h2, h3, h4, dns]:
        h.setDefaultRoute(f'via {NAT_IP}')
        
    # IP forwarding is enabled on the NAT node
    nat_node.cmd('sysctl -w net.ipv4.ip_forward=1')

    nat_node.cmd('iptables -t nat -F POSTROUTING')
    nat_node.cmd('iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE')
    nat_node.cmd('iptables -A FORWARD -j ACCEPT')
    
    # Connectivity check
    connectivity_ok = check_nat_diagnostics(net, NAT_IP, h1)

    if not connectivity_ok:
        warn("\n*** WARNING: Due to NAT failure, the analysis results will show timeouts. ***\n")
        warn("Please ensure your WSL firewall and Windows firewall allow outbound traffic.\n")
    
    # DNS analysis from part_b module
    part_b.run_part_b(h1, h2, h3, h4)

    info('*** Running CLI\n')
    CLI(net)

    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_topology()