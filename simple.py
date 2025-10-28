# custom_resolver_simple.py
import socket
import time

def start_dns_forwarder():
    # Create UDP socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('10.0.0.5', 53))
    print("DNS Forwarder running on 10.0.0.5:53")
    
    # Forward to Google DNS
    forward_server = ('8.8.8.8', 53)
    
    while True:
        try:
            # Receive query from client
            data, addr = sock.recvfrom(512)
            print(f"Received DNS query from {addr}")
            
            # Forward to Google DNS
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as forward_sock:
                forward_sock.settimeout(5)
                forward_sock.sendto(data, forward_server)
                response, _ = forward_sock.recvfrom(512)
            
            # Send response back to client
            sock.sendto(response, addr)
            print(f"Forwarded response to {addr}")
            
        except Exception as e:
            print(f"Error: {e}")
            continue

if __name__ == '__main__':
    start_dns_forwarder()

