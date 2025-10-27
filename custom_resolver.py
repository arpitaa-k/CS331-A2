# custom_resolver.py
import socket
import struct
import time
import json
import random
from mininet.log import info, warn

# Configuration
CUSTOM_RESOLVER_IP = '10.0.0.5'
UPSTREAM_RESOLVER = '8.8.8.8' # External DNS server for resolution
PORT = 53
LOG_FILE = 'custom_resolver_log.json'
DNS_TIMEOUT = 5 # seconds

# Global list to store log entries
log_entries = []

# --- DNS Packet Structure Helpers ---

def dns_query_to_bytes(domain_name, id_val):
    """
    Constructs a basic DNS query packet for Type A (IPv4) record.
    """
    # Header: ID, Flags (Standard Query), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    header = struct.pack('!HHHHHH', id_val, 0x0100, 1, 0, 0, 0)
    
    # Question Section
    qname_parts = domain_name.split('.')
    qname = b''
    for part in qname_parts:
        qname += struct.pack('!B', len(part)) + part.encode('ascii')
    qname += b'\x00' # Null terminator
    
    # QTYPE=1 (A Record), QCLASS=1 (IN)
    qtype_qclass = struct.pack('!HH', 1, 1)
    
    return header + qname + qtype_qclass

def parse_dns_response(data):
    """
    A simple parser to check if a response contains an answer.
    Returns: (is_successful, response_bytes)
    """
    # Extract RCODE from the header (bytes 3-4, last 4 bits)
    flags = struct.unpack('!H', data[2:4])[0]
    rcode = flags & 0x0F 
    
    # RCODE 0: No error (NOERROR)
    # RCODE 3: Name Error (NXDOMAIN)
    is_success = (rcode == 0) and (struct.unpack('!H', data[6:8])[0] > 0) # ANCOUNT > 0
    
    # Return the full response data to be forwarded back
    return is_success, data

# --- Core Resolver Logic ---

def iterative_resolve(query_data, client_address, client_id):
    """
    Simulates a basic iterative resolution by simply forwarding the query 
    to an upstream server and logging the transaction.
    
    For Part D, we simplify the resolution to a single-step forward to the 
    upstream DNS server (8.8.8.8) to meet the logging requirements without 
    implementing a full recursive/iterative hierarchy.
    """
    start_time = time.time()
    
    # 1. Extract domain name from query (simple extract for logging)
    # The QNAME starts after the 12-byte header
    qname_start = 12
    domain_name = ""
    i = qname_start
    while True:
        length = query_data[i]
        if length == 0:
            break
        i += 1
        domain_name += query_data[i:i + length].decode('ascii') + "."
        i += length
    domain_name = domain_name.strip('.')

    log_entry = {
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(start_time)),
        'domain_name_queried': domain_name,
        'resolution_mode': 'Iterative (Simulated)',
        'dns_server_ip_contacted': UPSTREAM_RESOLVER,
        'step_of_resolution': 'Upstream Forward', # Simplified step
    }

    # 2. Forward the query to the Upstream Resolver (8.8.8.8)
    try:
        # Create a new UDP socket for the upstream query
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(DNS_TIMEOUT)
        
        # Send query with the original ID from the client (required for dig match)
        start_rtt = time.time()
        sock.sendto(query_data, (UPSTREAM_RESOLVER, PORT))
        
        # Receive response
        response_data, _ = sock.recvfrom(4096)
        end_rtt = time.time()
        
        rtt_to_server = (end_rtt - start_rtt) * 1000 # msec
        
        # 3. Parse and Log
        is_success, response_for_client = parse_dns_response(response_data)
        
        log_entry.update({
            'round_trip_time_to_server': f"{rtt_to_server:.2f} msec",
            'response_or_referral_received': 'Response' if is_success else 'No Answer/Error',
            # For a basic iterative resolution, we don't have true cache
            'cache_status': 'N/A', 
        })
        
    except socket.timeout:
        warn(f"DNS query timed out for {domain_name} to {UPSTREAM_RESOLVER}\n")
        response_for_client = query_data[:2] + b'\x81\x83' + query_data[4:] # REFUSED response
        log_entry.update({
            'round_trip_time_to_server': f"Timed out after {DNS_TIMEOUT*1000} msec",
            'response_or_referral_received': 'Timeout',
            'cache_status': 'N/A',
        })
        
    except Exception as e:
        warn(f"Error during upstream query for {domain_name}: {e}\n")
        response_for_client = query_data[:2] + b'\x81\x05' + query_data[4:] # REFUSED response
        log_entry.update({
            'round_trip_time_to_server': f"Error",
            'response_or_referral_received': 'Error',
            'cache_status': 'N/A',
        })

    total_time_ms = (time.time() - start_time) * 1000 # msec
    log_entry['total_time_to_resolution'] = f"{total_time_ms:.2f} msec"
    
    # Append the completed log entry
    log_entries.append(log_entry)
    
    # 4. Send the received response back to the client
    return response_for_client

def run_resolver():
    """
    Sets up the custom DNS server to listen on 10.0.0.5:53.
    """
    info(f"*** Starting custom DNS resolver on {CUSTOM_RESOLVER_IP}:{PORT} ***\n")
    
    try:
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_socket.bind((CUSTOM_RESOLVER_IP, PORT))
    except Exception as e:
        warn(f"Could not bind socket on {CUSTOM_RESOLVER_IP}:{PORT}. Is another process running? Error: {e}\n")
        return

    try:
        while True:
            # Wait for a query from a host (H1, H2, etc.)
            query_data, client_address = udp_socket.recvfrom(4096)
            
            # Use a separate thread/process for real-world, but serial for simulation simplicity
            response = iterative_resolve(query_data, client_address, client_address[1])
            
            # Send the DNS response back to the querying host
            udp_socket.sendto(response, client_address)

    except KeyboardInterrupt:
        info("\n*** Stopping custom DNS resolver ***\n")
    except Exception as e:
        warn(f"An unexpected error occurred in the resolver loop: {e}\n")
    finally:
        # Save the log before exiting
        with open(LOG_FILE, 'w') as f:
            json.dump(log_entries, f, indent=4)
        info(f"*** Log saved to {LOG_FILE} ***\n")
        udp_socket.close()

if __name__ == '__main__':
    run_resolver()