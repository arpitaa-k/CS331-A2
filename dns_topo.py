#!/usr/bin/python3
"""
Mininet Topology Setup for Assignment 2, Part A.
Simulates the S1-S2-S3-S4 topology with all hosts and link parameters.
This script demonstrates basic connectivity.
"""
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import OVSController
from mininet.link import TCLink
from mininet.node import OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
import time


class DNSTopology(Topo):
    """
    Creates network with 4 switches, 4 regular hosts, and 1 DNS host
    """
    def build(self):
  
        # All hosts with static IPs 
        h1 = self.addHost('h1', ip='10.0.0.1/24') 
        h3 = self.addHost('h3', ip='10.0.0.3/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        h4 = self.addHost('h4', ip='10.0.0.4/24')
        dns_host = self.addHost('dns', ip='10.0.0.5/24')
        
        # All switches 
        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')
        s3 = self.addSwitch('s3')
        s4 = self.addSwitch('s4')
        
        # link settings for different connection types
        LINK_PARAMS = dict(bw=100, delay='2ms')  # Host-to-switch links
        SW_LINK_PARAMS = dict(bw=100) # Switch-to-switch links; only bw is shared; delay is unique

        # Host-Switch links 
        self.addLink(h1, s1, **LINK_PARAMS)
        self.addLink(h2, s2, **LINK_PARAMS)
        self.addLink(h3, s3, **LINK_PARAMS)
        self.addLink(h4, s4, **LINK_PARAMS)

        # Switch-Switch links in a chain: S1-S2-S3-S4
        self.addLink(s1, s2, **SW_LINK_PARAMS, delay='5ms')
        self.addLink(s2, s3, **SW_LINK_PARAMS, delay='8ms')
        self.addLink(s3, s4, **SW_LINK_PARAMS, delay='10ms')

        # DNS Resolver link - connected DNS host to switch S2
        self.addLink(s2, dns_host, **SW_LINK_PARAMS, delay='1ms')


def run():
    # Creating and starting the network
    topo = DNSTopology() 
    net = Mininet(topo=topo, controller=OVSController, link=TCLink, switch=OVSKernelSwitch) 
    net.start()

    # Test if all hosts can communicate with each other
    info('\n*** PART A: Testing connectivity among all hosts... (pingall)\n')
    time.sleep(2)  
    result = net.pingAll()

    # Checking ping results
    if result == 0:
        info('\n*** PART A SUCCESS: All nodes can communicate successfully! ***\n')
    else:
        info(f'\n*** PART A WARNING: Packet loss detected: {result}% ***\n')


    # Opens command line interface for manual testing
    info('\n*** Topology setup complete. Use CLI for manual testing.\n')
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info') # Shows progress messages
    run()
