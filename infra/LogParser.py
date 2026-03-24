import json
import requests

file_path = "/logs/example.json" # this will need to be dynamic

def parse(log):

    eventID = log.get('eventid')
    timestamp = log.get('timestamp')
    sourceIP = log.get('src_ip')
    dstIP = log.get('dst_ip')
    username = log.get('username')
    password = log.get('password')
    cli_input = log.get('input')
    url = log.get('url')
    session = log.get('session')
    outfile = log.get('outfile')

    print(f"EventID: {eventID}")
    print(f"Timestamp: {timestamp}")
    print(f"Source IP: {sourceIP}")
    print(f"Destination IP: {dstIP}")
    print(f"Username: {username}")
    print(f"Password: {password}")
    print(f"Input: {cli_input}")
    print(f"URL: {url}")
    print(f"SessionID: {session}")
    print (f"OutFile: {outfile}")

    process_events(eventID, timestamp, sourceIP, dstIP, username, password, cli_input, url, session, outfile)

def process_events(eventID, timestamp, sourceIP, dstIP, username, password, cli_input, url, session, outfile):
    EventRules(eventID)
    timestampRules(timestamp)
    sourceIpRules(sourceIP)
    destIpRules(dstIP)
    usernameRules(username)
    passwordRules(password)
    cli_inputRules(cli_input)
    urlRules(url)
    sessionRules(session)
    outfileRules(outfile)


# ----- Rules functions -------- 

def EventRules(eventID):
    # count certain event ids 
    pass

def timestampRules(timestamp):
    # not sure what to do here
    pass

def sourceIpRules(sourceIP):
    # count how many times an IP address appears
    pass

def destIpRules(dstIP):
    # count how many times an IP address appears
    pass

def usernameRules(username):
    pass

def passwordRules(password):
    pass

def cli_inputRules(cli_input):
    pass

def urlRules(url):
    pass

def sessionRules(session):
    pass 

def outfileRules(outfile):
    pass 


def send_to_database():
    # Figure out how to send parsed data to flask
    pass


def main():

    with open(file_path, "r") as file:
        data = json.load(file)

    for log in data:
        parse(log)

if __name__ == "__main__":
    main()