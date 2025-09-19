import os
from scapy.all import sniff, IP, TCP, UDP

# -----------------------------
# Define firewall rules
# -----------------------------
blocked_ips = ["192.168.1.100"]       # Example: block traffic from this IP
blocked_ports = [22, 23]             # Example: block SSH (22), Telnet (23)

def apply_iptables_rule(ip=None, port=None):
    """
    Adds a blocking rule in iptables dynamically.
    """
    if ip:
        os.system(f"iptables -A INPUT -s {ip} -j DROP")
        print(f"🚫 Dropped all packets from {ip} (iptables rule added).")

    if port:
        os.system(f"iptables -A INPUT -p tcp --dport {port} -j DROP")
        print(f"🚫 Dropped all packets on port {port} (iptables rule added).")

def packet_filter(packet):
    """
    Function to check packets and enforce rules.
    """
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Rule 1: Block by IP
        if src_ip in blocked_ips:
            apply_iptables_rule(ip=src_ip)
            return

        # Rule 2: Block by port
        if TCP in packet or UDP in packet:
            dst_port = packet[TCP].dport if TCP in packet else packet[UDP].dport
            if dst_port in blocked_ports:
                apply_iptables_rule(port=dst_port)
                return

        # Allowed traffic
        print(f"✅ Allowed packet {src_ip} -> {dst_ip}")

# -----------------------------
# Start firewall
# -----------------------------
print("🚀 Extended Firewall is running... (Press CTRL+C to stop)")
print("⚠️ Requires root privileges and Linux with iptables.")
sniff(prn=packet_filter, store=0)
