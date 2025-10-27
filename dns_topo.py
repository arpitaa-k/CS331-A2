#!/usr/bin/python3
"""
Mininet Topology Setup for Assignment 2, Part A.

Simulates the required S1-S2-S3-S4 topology with all hosts and link parameters.
This script demonstrates basic connectivity.
"""
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.link import TCLink
from mininet.node import OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
import time

class DNSTopology(Topo):
    """
    Implements the S1-S2-S3-S4 topology with h1, h2, h3, h4, and dns hosts.
    Link parameters are set as specified in the assignment diagram.
    The defaultRoute is set assuming a gateway at 10.0.0.254 (required for internet access in Part B).
    """
    def build(self):
        # The defaultRoute is important for external access (e.g., in Part B)
        DEFAULT_GATEWAY = 'via 10.0.0.254'

        # Add hosts with static IPs
        h1 = self.addHost('h1', ip='10.0.0.1/24', defaultRoute=DEFAULT_GATEWAY) 
        h2 = self.addHost('h2', ip='10.0.0.2/24', defaultRoute=DEFAULT_GATEWAY)
        h3 = self.addHost('h3', ip='10.0.0.3/24', defaultRoute=DEFAULT_GATEWAY)
        h4 = self.addHost('h4', ip='10.0.0.4/24', defaultRoute=DEFAULT_GATEWAY)
        # DNS host is the resolver for Part C/D, no external route needed.
        dns_host = self.addHost('dns', ip='10.0.0.5/24')
        
        # Add switches
        s1 = self.addSwitch('s1', cls=OVSKernelSwitch)
        s2 = self.addSwitch('s2', cls=OVSKernelSwitch)
        s3 = self.addSwitch('s3', cls=OVSKernelSwitch)
        s4 = self.addSwitch('s4', cls=OVSKernelSwitch)

        # Host-Switch links (Bandwidth=100Mbps, Delay='2ms', r2q=10 is optional but kept for fidelity)
        self.addLink(h1, s1, cls=TCLink, bw=100, delay='2ms', r2q=10)
        self.addLink(h2, s2, cls=TCLink, bw=100, delay='2ms', r2q=10)
        self.addLink(h3, s3, cls=TCLink, bw=100, delay='2ms', r2q=10)
        self.addLink(h4, s4, cls=TCLink, bw=100, delay='2ms', r2q=10)

        # Switch-Switch links
        self.addLink(s1, s2, cls=TCLink, bw=100, delay='5ms', r2q=10)
        self.addLink(s2, s3, cls=TCLink, bw=100, delay='8ms', r2q=10)
        self.addLink(s3, s4, cls=TCLink, bw=100, delay='10ms', r2q=10)

        # DNS Resolver link (S2-DNS)
        self.addLink(s2, dns_host, cls=TCLink, bw=100, delay='1ms', r2q=10)

def run():
    topo = DNSTopology()
    # Adding a simple controller is good practice when using OVSKernelSwitch
    net = Mininet(topo=topo, link=TCLink, switch=OVSKernelSwitch, autoSetMacs=True, autoStaticArp=True)
    
    net.start()

    info('\n*** PART A: Testing connectivity among all hosts...\n')
    time.sleep(2)  
    result = net.pingAll()

    if result == 0:
        info('\n*** PART A SUCCESS: All nodes can communicate successfully! ***\n')
    else:
        info(f'\n*** PART A WARNING: Packet loss detected: {result}% ***\n')

    info('\n*** Topology setup complete. Use CLI for manual testing.\n')
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    run()
