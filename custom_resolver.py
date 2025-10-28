# custom_resolver.py
"""
Implements a custom DNS resolver that processes DNS queries iteratively. 
It follows the DNS hierarchy from root servers to authoritative servers to 
resolve domain names and logs detailed resolution metrics for analysis.
"""
import socket
import logging
from datetime import datetime
import time
import dns.message
import dns.query
import dns.rdatatype
import dns.name
import json

# --- Configuration ---
RESOLVER_IP = '10.0.0.5'
RESOLVER_PORT = 53 # Standard DNS port
PRIMARY_ROOT_SERVER = '198.41.0.4'  # a.root-servers.net - starting point for DNS resolution

# File to store DNS query logs
QUERY_LOG_PATH = './dns_resolver_log.json'

# Logging setup
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(message)s',
    datefmt='%H:%M:%S'
)

def record_resolution_step(timestamp, domain, client_addr, mode, dns_server, step, response_type, 
                         latency, total_duration, cache_state, server_count):
    """Record query details for Part D analysis"""
    

    #Dictionary with all resolution details
    resolution_record = {
        'timestamp': timestamp,
        'domain_name': domain,
        'client_ip': client_addr,
        'resolution_mode': mode,
        'dns_server_contacted': dns_server,
        'step_of_resolution': step,
        'response_or_referral': response_type,
        'round_trip_time_ms': latency,
        'total_time_to_resolution_ms': total_duration,
        'cache_status': cache_state,
        'servers_visited': server_count
    }
    
    try:
        with open(QUERY_LOG_PATH, 'a') as log_file:
            log_file.write(json.dumps(resolution_record) + '\n')
    except Exception as log_error:
        logging.error(f"Log write failed: {log_error}")
    
    # print to console for checking
    logging.info(f"Query: {domain} | Phase: {step} | Server: {dns_server} | Latency: {latency:.2f}ms")

def resolve_ns_domain(ns_domain):
    """Resolve NS domain to IP address iteratively"""
    current_server = PRIMARY_ROOT_SERVER
    ns_query = dns.message.make_query(dns.name.from_text(ns_domain), dns.rdatatype.A)
    
    while True:
        try:
            response = dns.query.udp(ns_query, current_server, timeout=5) # Send query to current DNS server with 5 second timeout
            
            # Check for answer
            if response.answer:
                for answer in response.answer:
                    if answer.rdtype == dns.rdatatype.A:
                        return answer[0].address
            
            # Check for referral
            elif response.additional:
                for additional in response.additional:
                    if additional.rdtype == dns.rdatatype.A:
                        current_server = additional[0].address
                        break
                else:
                    break
            else:
                break
                
        except Exception as e:
            logging.error(f"NS resolution error for {ns_domain}: {e}")
            break
    
    return None

def perform_dns_resolution(dns_query, target_domain, requester_ip):
    """Execute iterative DNS resolution following the hierarchy"""
    
    resolution_start = time.time()
    current_time = datetime.now().isoformat()
    
    logging.info(f"Starting resolution process for: {target_domain} from {requester_ip}") 
    
    current_server = PRIMARY_ROOT_SERVER
    resolution_phase = "Root"
    servers_contacted = 0
    original_domain = target_domain
    query_type = dns_query.question[0].rdtype

    resolution_sequence = []
    
    while True:
        try:
            servers_contacted += 1
            query_start = time.time()

            # Send DNS query to current server
            server_response = dns.query.udp(dns_query, current_server, timeout=5)
            query_latency = (time.time() - query_start) * 1000
            total_resolution_time = (time.time() - resolution_start) * 1000
            
            resolution_sequence.append({
                'server': current_server,
                'phase': resolution_phase,
                'latency': query_latency
            })

            # Check if we got an answer
            if server_response.answer:
                # Create proper response
                final_response = dns.message.make_response(dns_query)
                for answer in server_response.answer:
                    final_response.answer.append(answer)
                
                # Copy authority and additional sections if present
                if server_response.authority:
                    for auth in server_response.authority:
                        final_response.authority.append(auth)
                if server_response.additional:
                    for add in server_response.additional:
                        final_response.additional.append(add)
                
                # Log FINAL resolution result
                record_resolution_step(
                    timestamp=current_time,
                    domain=target_domain,
                    client_addr=requester_ip,
                    mode="ITERATIVE",
                    dns_server=current_server,
                    step="FINAL",
                    response_type="ANSWER",
                    latency=query_latency,
                    total_duration=total_resolution_time,
                    cache_state="MISS",
                    server_count=servers_contacted
                )
                
                logging.info(f"Resolution completed: {target_domain}")
                logging.info(f"Total duration: {total_resolution_time:.2f}ms | Servers: {servers_contacted}")
                return final_response, servers_contacted, resolution_sequence

            # Check for referral with additional records (IP addresses)
            elif server_response.additional:
                next_server_ip = None
                for additional in server_response.additional:
                    if additional.rdtype == dns.rdatatype.A:
                        next_server_ip = additional[0].address
                        break
                
                if next_server_ip:
                    # Log intermediate step
                    record_resolution_step(
                        timestamp=current_time,
                        domain=target_domain,
                        client_addr=requester_ip,
                        mode="ITERATIVE",
                        dns_server=current_server,
                        step=resolution_phase,
                        response_type="REFERRAL",
                        latency=query_latency,
                        total_duration=total_resolution_time,
                        cache_state="MISS",
                        server_count=servers_contacted
                    )
                    
                    current_server = next_server_ip
                    if resolution_phase == "Root":
                        resolution_phase = "TLD"
                    else:
                        resolution_phase = "Authoritative"
                    continue

            # Check for referral with authority records
            elif server_response.authority:
                ns_domains = []
                for authority in server_response.authority:
                    if authority.rdtype == dns.rdatatype.NS:
                        for ns_record in authority:
                            ns_domains.append(ns_record.target.to_text())
                
                if ns_domains:
                    # Log intermediate step
                    record_resolution_step(
                        timestamp=current_time,
                        domain=target_domain,
                        client_addr=requester_ip,
                        mode="ITERATIVE",
                        dns_server=current_server,
                        step=resolution_phase,
                        response_type="REFERRAL",
                        latency=query_latency,
                        total_duration=total_resolution_time,
                        cache_state="MISS",
                        server_count=servers_contacted
                    )
                    
                    # Trying each NS domain until we find one that resolves
                    for ns_domain in ns_domains:
                        logging.info(f"Resolving NS domain: {ns_domain}")
                        ns_ip = resolve_ns_domain(ns_domain)
                        if ns_ip:
                            current_server = ns_ip
                            resolution_phase = "Authoritative"
                            break
                    else:
                        logging.error("All NS domain resolutions failed")
                        break
                    continue

            # No answer and no referral - resolution failed
            logging.error("No answer or valid referral received")
            break

        except dns.exception.Timeout:
            logging.error(f"Server timeout: {current_server}")
            break
        except Exception as resolution_error:
            logging.error(f"Resolution error: {resolution_error}")
            break

    # Resolution failed
    total_resolution_time = (time.time() - resolution_start) * 1000
    logging.error(f"Resolution failed for: {original_domain}")
    logging.error(f"Total time: {total_resolution_time:.2f}ms | Servers contacted: {servers_contacted}")

    # Generate failure response
    error_response = dns.message.make_response(dns_query)
    error_response.set_rcode(dns.rcode.SERVFAIL)
    
    # Log final failure result
    record_resolution_step(
        timestamp=current_time,
        domain=original_domain,
        client_addr=requester_ip,
        mode="ITERATIVE",
        dns_server="FAILED",
        step="FINAL",
        response_type="FAILED", 
        latency=0,
        total_duration=total_resolution_time,
        cache_state="MISS",
        server_count=servers_contacted
    )
    
    return error_response, servers_contacted, resolution_sequence

def initialize_resolver():
    """Initialize and run the DNS resolver service"""
    resolver_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    resolver_socket.bind((RESOLVER_IP, RESOLVER_PORT))
    
    # Initialize log file
    open(QUERY_LOG_PATH, 'w').close()
    
    logging.info(f"DNS Resolution Service active on {RESOLVER_IP}:{RESOLVER_PORT}")
    logging.info(f"Query logging enabled: {QUERY_LOG_PATH}")

    query_counter = 0
    
    try:
        while True:
            # Accept incoming DNS queries
            query_data, client_address = resolver_socket.recvfrom(512)
            client_ip = client_address[0]
            query_counter += 1
            
            logging.info(f"\nProcessing Query #{query_counter} from {client_ip}")
            
            try:
                # Parse incoming DNS query
                parsed_query = dns.message.from_wire(query_data)
                query_domain = parsed_query.question[0].name
                domain_string = query_domain.to_text(omit_final_dot=True)
                
                # Log incoming query
                current_time = datetime.now().isoformat()
                record_resolution_step(
                    timestamp=current_time,
                    domain=domain_string,
                    client_addr=client_ip,
                    mode="RECEIVED",
                    dns_server="RESOLVER",
                    step="QUERY_RECEIVED",
                    response_type="INCOMING",
                    latency=0,
                    total_duration=0,
                    cache_state="N/A",
                    server_count=0
                )
                
                # Perform DNS resolution
                final_response, server_count, resolution_path = perform_dns_resolution(
                    parsed_query, domain_string, client_ip
                )
                
                # Send response back to client
                resolver_socket.sendto(final_response.to_wire(), client_address)
                
                # Log response sent
                record_resolution_step(
                    timestamp=current_time,
                    domain=domain_string,
                    client_addr=client_ip,
                    mode="COMPLETED",
                    dns_server="RESOLVER",
                    step="RESPONSE_SENT",
                    response_type="FINAL",
                    latency=0,
                    total_duration=(time.time() - time.time()) * 1000,
                    cache_state="N/A",
                    server_count=server_count
                )
                
                logging.info(f"Response delivered to {client_ip} | Servers in path: {server_count}")
                
            except Exception as query_error:
                logging.error(f"Query processing error: {query_error}")
                # Send error response
                try:
                    error_response = dns.message.make_response(dns.message.from_wire(query_data))
                    error_response.set_rcode(dns.rcode.SERVFAIL)
                    resolver_socket.sendto(error_response.to_wire(), client_address)
                except:
                    pass

    except KeyboardInterrupt:
        logging.info("\nShutting down DNS Resolution Service")
    finally:
        resolver_socket.close()

if __name__ == "__main__":
    initialize_resolver()