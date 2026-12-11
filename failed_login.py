#30/11/26


# Failed Login Detection Module

# Function to find failed logins in Apache log
def check_apache_log():

    failed_ips = {}

    file = open("apache_access.log", "r")

    for line in file:

        line = line.lower()

        # Check if the line contains a failed login event
        if ("failed login" in line or
            "login failed" in line or
            "authentication failure" in line or
            "login=failed" in line):

            ip = line.split()[0]

            # Count failed attempts for each IP
            if ip in failed_ips:
                failed_ips[ip] = failed_ips[ip] + 1
            else:
                failed_ips[ip] = 1

    file.close()

    return failed_ips


# Function to find failed logins in firewall log
def check_firewall_log():

    failed_ips = {}

    file = open("firewall.log", "r")

    for line in file:

        line = line.lower()

        # Check if the line contains a failed login event
        if ("failed login" in line or
            "login failed" in line or
            "authentication failure" in line or
            "login=failed"):

            # Find the IP address in the line
            words = line.split()

            for word in words:

                if word.count(".") == 3:

                    ip = word.strip(",;")

                    # Count failed attempts for each IP
                    if ip in failed_ips:
                        failed_ips[ip] = failed_ips[ip] + 1
                    else:
                        failed_ips[ip] = 1

                    break

    file.close()

    return failed_ips


# Function to find suspicious IP addresses
def find_suspicious_ips(failed_ips):

    suspicious_ips = {}

    for ip in failed_ips:

        if failed_ips[ip] > 3:
            suspicious_ips[ip] = failed_ips[ip]

    return suspicious_ips


# Main program
def main():

    # Check both log files
    apache_failed = check_apache_log()
    firewall_failed = check_firewall_log()

    # Find suspicious IP addresses
    apache_suspicious = find_suspicious_ips(apache_failed)
    firewall_suspicious = find_suspicious_ips(firewall_failed)

    print("\n======================================")
    print("       FAILED LOGIN DETECTION")
    print("======================================")

    # Display Apache results
    print("\nAPACHE WEB SERVER FAILED LOGINS")
    print("--------------------------------------")

    if len(apache_suspicious) == 0:
        print("No suspicious IP addresses found.")

    else:
        for ip in apache_suspicious:
            print(ip, "-", apache_suspicious[ip], "failed attempts")

    # Display Firewall results
    print("\nFIREWALL FAILED LOGINS")
    print("--------------------------------------")

    if len(firewall_suspicious) == 0:
        print("No suspicious IP addresses found.")

    else:
        for ip in firewall_suspicious:
            print(ip, "-", firewall_suspicious[ip], "failed attempts")

    # Compare suspicious IP addresses
    print("\nIP ADDRESSES FOUND IN BOTH LOG FILES")
    print("--------------------------------------")

    found_match = False

    for ip in apache_suspicious:

        if ip in firewall_suspicious:

            print(ip)
            found_match = True

    if found_match == False:
        print("No matching suspicious IP addresses found.")

    print("\n======================================")
    print("       ANALYSIS COMPLETE")
    print("======================================")


# Run the program
if __name__ == "__main__":
    main()