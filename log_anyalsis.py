
#30/11/26


import re

# Function to analyse Apache web server log
def analyse_apache_log():

    total_events = 0
    ip_addresses = []
    error_404 = 0

    file = open("apache_access.log", "r")

    for line in file:

        total_events = total_events + 1

        # Get the IP address
        ip = line.split()[0]

        if ip not in ip_addresses:
            ip_addresses.append(ip)

        # Check for 404 errors
        if re.search(r'"\s*404\s', line):
            error_404 = error_404 + 1

    file.close()

    return total_events, ip_addresses, error_404


# Function to analyse firewall log
def analyse_firewall_log():

    total_events = 0
    ip_addresses = []
    allowed = 0
    denied = 0

    file = open("firewall.log", "r")

    for line in file:

        total_events = total_events + 1

        # Find IP addresses in the firewall log
        ips = re.findall(
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line
        )

        for ip in ips:
            if ip not in ip_addresses:
                ip_addresses.append(ip)

        # Count allowed connections
        if "ALLOW" in line.upper() or "ACCEPT" in line.upper():
            allowed = allowed + 1

        # Count denied connections
        elif ("DENY" in line.upper()
              or "DROP" in line.upper()
              or "BLOCK" in line.upper()):
            denied = denied + 1

    file.close()

    return total_events, ip_addresses, allowed, denied


# Main program
def main():

    # Analyse Apache log
    apache_total, apache_ips, error_404 = analyse_apache_log()

    # Analyse firewall log
    firewall_total, firewall_ips, allowed, denied = analyse_firewall_log()

    # Combine IP addresses from both files
    all_ips = apache_ips + firewall_ips

    unique_ips = []

    for ip in all_ips:
        if ip not in unique_ips:
            unique_ips.append(ip)

    # Display results
    print("\n===================================")
    print("       LOG ANALYSIS REPORT")
    print("===================================")

    print("\nAPACHE WEB SERVER LOG")
    print("-----------------------------------")

    print("Total number of events:", apache_total)
    print("Unique IP addresses:", len(apache_ips))
    print("Number of 404 errors:", error_404)

    print("\nFIREWALL LOG")
    print("-----------------------------------")

    print("Total number of events:", firewall_total)
    print("Unique IP addresses:", len(firewall_ips))
    print("Allowed connections:", allowed)
    print("Denied connections:", denied)

    print("\nCOMBINED RESULTS")
    print("-----------------------------------")

    print("Total unique IP addresses in both logs:",
          len(unique_ips))

    print("\n===================================")
    print("       ANALYSIS COMPLETE")
    print("===================================")


# Start the program
if __name__ == "__main__":
    main()