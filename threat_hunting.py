import requests
import re
import ipaddress
from bs4 import BeautifulSoup


# Website containing the threat intelligence information
website = "https://raman-singh84.github.io/threat-hunting/"


# Function to get IP addresses from the website
def get_threat_ips():

    threat_ips = []

    try:

        response = requests.get(website, timeout=15)

        response.raise_for_status()

        # Read the webpage
        soup = BeautifulSoup(response.text, "html.parser")

        # Find IP addresses on the webpage
        text = soup.get_text()

        found_ips = re.findall(
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text
        )

        # Check if the IP addresses are valid
        for ip in found_ips:

            try:

                ipaddress.ip_address(ip)

                if ip not in threat_ips:
                    threat_ips.append(ip)

            except ValueError:
                continue

    except requests.exceptions.RequestException as error:

        print("Could not access threat intelligence website:", error)

    return threat_ips


# Function to search Apache log
def search_apache_log(threat_ips):

    matches = []

    file = open("apache_access.log", "r")

    for line in file:

        words = line.split()

        if len(words) > 0:

            ip = words[0]

            if ip in threat_ips:

                # Get timestamp from Apache log
                timestamp = "Timestamp not found"

                time_match = re.search(r'\[([^\]]+)\]', line)

                if time_match:
                    timestamp = time_match.group(1)

                matches.append((ip, timestamp, line.strip()))

    file.close()

    return matches


# Function to search firewall log
def search_firewall_log(threat_ips):

    matches = []

    file = open("firewall.log", "r")

    for line in file:

        # Find IP addresses in firewall log
        found_ips = re.findall(
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line
        )

        for ip in found_ips:

            try:

                ipaddress.ip_address(ip)

                if ip in threat_ips:

                    # Get timestamp from firewall log
                    timestamp = "Timestamp not found"

                    time_match = re.search(
                        r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}',
                        line
                    )

                    if time_match:
                        timestamp = time_match.group()

                    else:
                        time_match = re.search(
                            r'\[([^\]]+)\]', line
                        )

                        if time_match:
                            timestamp = time_match.group(1)

                    matches.append((ip, timestamp, line.strip()))

                    break

            except ValueError:
                continue

    file.close()

    return matches


# Main program
def main():

    print("\n======================================")
    print("          THREAT HUNTING")
    print("======================================")

    # Get IP addresses from the website
    print("\nGetting IP addresses from threat intelligence website...")

    threat_ips = get_threat_ips()

    if len(threat_ips) == 0:

        print("No valid IP addresses found.")
        return

    print("\nTHREAT INTELLIGENCE IP ADDRESSES")
    print("--------------------------------------")

    for ip in threat_ips:
        print(ip)

    # Search Apache log
    print("\nSEARCHING APACHE WEB SERVER LOG")
    print("--------------------------------------")

    apache_matches = search_apache_log(threat_ips)

    if len(apache_matches) == 0:

        print("No matching IP addresses found in Apache log.")

    else:

        for match in apache_matches:

            print("\nMalicious IP:", match[0])
            print("Timestamp:", match[1])
            print("Event:", match[2])

    # Search firewall log
    print("\nSEARCHING FIREWALL LOG")
    print("--------------------------------------")

    firewall_matches = search_firewall_log(threat_ips)

    if len(firewall_matches) == 0:

        print("No matching IP addresses found in firewall log.")

    else:

        for match in firewall_matches:

            print("\nMalicious IP:", match[0])
            print("Timestamp:", match[1])
            print("Event:", match[2])

    # Display final results
    print("\n======================================")
    print("          HUNTING SUMMARY")
    print("======================================")

    print("IP addresses collected:", len(threat_ips))

    print("Matches in Apache log:", len(apache_matches))

    print("Matches in firewall log:", len(firewall_matches))

    print("\nTHREAT HUNTING COMPLETE")


# Run the module
if __name__ == "__main__":
    main()