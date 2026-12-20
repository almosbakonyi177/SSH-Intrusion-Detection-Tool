import re
import numpy

from Attempt import Attempt


def readFile(path)->list[Attempt]:
    with open(path, "r") as file:
        attempts = []
        # First read in the file
        for line in file:
            parts=line.strip().split()
                        
            if len(parts)<3:
                continue
                
            # Check if the line is a login attempt (either failed or successful)
            if("Failed password" in line or "Accepted password" in line):
                
                timeStampParts=parts[2].strip().split(":")
                timeStamp=int(timeStampParts[0])*3600+int(timeStampParts[1])*60+int(timeStampParts[2])
                IP_address=re.search(r'from\s+([0-9a-fA-F:\.]+)', line)
                username = re.search(r'for\s+(?:invalid user\s+)?(\S+)\s+from', line)
                            
                if IP_address is None or username is None:
                    continue
                IP_address=IP_address.group(1)
                username=username.group(1)
                
                attempt = Attempt(
                    date=parts[0]+" "+parts[1],
                    timestamp=timeStamp,
                    username=username,
                    ip_address=IP_address,
                    is_successful='Failed password' not in line
                )
                
                attempts.append(attempt)
            
        return attempts


def readWhiteIPs(path) -> set:
    try:
        with open(path, "r") as file:
            whiteIPs = set(line.strip() for line in file)

    except Exception as e:
        whiteIPs = set()

    return whiteIPs

def checkIfWhiteIP(ip_address, whiteIPs) -> bool:
    """
    Checks if the given IP address is in the white list.
    Returns True if it is, False otherwise.
    """
    return ip_address in whiteIPs

def filterWhiteIPs(attempts, whiteIPs) -> list:
    """
    Filters out attempts from white-listed IP addresses.
    Returns a list of attempts that are not from white-listed IPs.
    """
    return [attempt for attempt in attempts if not checkIfWhiteIP(attempt.ip_address, whiteIPs)]

def checkBruteForce(attempts, date) -> dict:
    """
    Checks for brute-force login attempts in the given list of attempts.
    Returns a dictionary of suspicious IP addresses and their timestamps.
    """
    failed_IPs = {}
    suspicious = {}
    
    for attempt in attempts:
        if not attempt.is_successful:
            failed_IPs[attempt.ip_address] = failed_IPs.get(attempt.ip_address, [])
            failed_IPs[attempt.ip_address].append(attempt.timestamp)

    for ip_address, timestamps in failed_IPs.items():
        brute_force_timestamp = checkBruteForceForIp(timestamps)
        if brute_force_timestamp is not None:
            suspicious[ip_address] = suspicious.get(ip_address, []) + [brute_force_timestamp]

    return suspicious

# Looks for brute-force login tries in one IP's timestamps list using sliding window
def checkBruteForceForIp(timeList, windowSize=3600, threshold=5) -> int:
    timeList=sorted(timeList)
    left=0

    for right in range(len(timeList)):
        while timeList[right]-timeList[left]>windowSize:
            left+=1
        counter=right-left+1
        if counter>=threshold:
            return timeList[right]
        
    return None


def checkAnomalies(attempts, date, min_threshold)->set:
    failed_IPs = {}
    suspicious = set()

    for attempt in attempts:
        if not attempt.is_successful:
            failed_IPs[attempt.ip_address] = failed_IPs.get(attempt.ip_address, [])
            failed_IPs[attempt.ip_address].append(attempt.timestamp)

    #if there are no failed login attempts, return an empty set
    if not failed_IPs:
        return suspicious
    
    # Calculate the 95th percentile of failed login attempts for the day
    percentile=numpy.percentile(list(len(timeStamps) for timeStamps in failed_IPs.values()), 95)

    # Go through on each IP address attempts and check if it exceeds the 95th percentile
    for IP_address, timeStamps in failed_IPs.items():
        if len(timeStamps)>percentile:
            if len(timeStamps)>=min_threshold:
                suspicious.add(IP_address)

    return suspicious


def checkUsernames(attempts, threshold, date)->set:
    username_counts = {}
    usernames_in_danger = set()

    for attempt in attempts:
        if not attempt.is_successful:
            username_counts[attempt.username] = username_counts.get(attempt.username, 0) + 1

    for username, count in username_counts.items():
        if count >= threshold:
            usernames_in_danger.add(date+"\t: "+username+" - Username multiple failed login attempts")
    return usernames_in_danger



def successfulLogins(attempts, IP) -> list:
    """
    Given a list of attempts and an IP address, returns a list of timestamps for successful login attempts from that IP.
    If there are no successful attempts, returns None.
    """
    timeStamps = [attempt.timestamp for attempt in attempts if attempt.ip_address == IP and attempt.is_successful]
    return timeStamps if timeStamps else None

def successfulLoginIPs(suspiciousIPs, attempts) -> set:
    """
    Given a set of suspicious IP addresses, returns a set of those that had successful login attempts.
    """
    successful_ips = set()
    for ip in suspiciousIPs:
        successful_timestamps = successfulLogins(attempts, ip)
        brute_force_timestamp = checkBruteForceForIp([attempt.timestamp for attempt in attempts if attempt.ip_address == ip and not attempt.is_successful])
        if successful_timestamps:
            for timestamp in successful_timestamps:
                if brute_force_timestamp <= timestamp:
                    successful_ips.add(ip)
                    break
    return successful_ips