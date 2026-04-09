import json
import mysql.connector
import logging
from collections import defaultdict
import sys

# Logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

class Database:
    def __init__(self):
        self.conn = mysql.connector.connect(
            host="localhost",
            user="user",
            password= "password",
            database = "honeypot"
        )
        self.cursor = self.conn.cursor()
        self.create_tables()

    def create_tables(self):
        self.cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            eventID VARCHAR(50),
            timestamp VARCHAR(50),
            src_ip VARCHAR(45),
            dst_ip VARCHAR(45),
            username VARCHAR(255),
            password VARCHAR(255),
            input TEXT,
            url TEXT,
            session VARCHAR(255),
            outfile TEXT
        )
            """)

        self.cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts(
            id INT AUTO_INCREMENT PRIMARY KEY,
            alert_type VARCHAR(100),
            message TEXT,
            src_ip VARCHAR(45),
            username VARCHAR(255),
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        """)

        self.conn.commit()

    def insert_log(self, log):
        query = """
        INSERT INTO logs (
        eventID, timestamp, src_ip, dst_ip,
        username, password, input, url,
        session, outfile
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """
        values = (
            log.get('eventID'),
            log.get('timestamp'),
            log.get('src_ip'),
            log.get('dst_ip'),
            log.get('username'),
            log.get('password'),
            log.get('input'),
            log.get('url'),
            log.get('session'),
            log.get('outfile')
        )
        
        self.cursor.execute(query, values)
    
    def insert_alert(self, alert_type, message, src_ip=None, username= None):
        query = """
        INSERT INTO alerts (alert_type, message, src_ip, username)
        VALUES(%s, %s, %s, %s)
        """
        values = (alert_type, message, src_ip, username)

        self.cursor.execute(query, values)


class LogProcessor:
    def __init__(self, db):
        self.db = db
        self.source_ip_counts = defaultdict(int)
        self.username_counts = defaultdict(int)
        self.password_counts = defaultdict(int)

    def process(self, log):
        parsed = self.normalize(log)
        self.apply_rules(parsed)
        self.db.insert_log(parsed)
    
    def normalize(self, log):
        return {
            "eventID": log.get('eventid'),
            "timestamp": log.get('timestamp'),
            "src_ip": log.get('src_ip'),
            "dst_ip": log.get('dst_ip'),
            "username": log.get('username'),
            "password": log.get('password'),
            "input": log.get('input'),
            "url": log.get('url'),
            "session": log.get('session'),
            "outfile": log.get('outfile')
        }
    
    def apply_rules(self, log):
        self.source_ip_rules(log.get("src_ip"))
        self.credential_rules(log.get("username"), log.get("password"))
        self.command_rules(log.get("input"))

    # RULES 

    def source_ip_rules(self, ip):
        if not ip:
            return
        
        self.source_ip_counts[ip] += 1
        if self.source_ip_counts[ip] == 11:
            msg = f"Brute force suspected from {ip}."
            logging.warning(f"[ALERT] {msg}")
            self.db.insert_alert("brute_force_ip", msg, src_ip=ip)

    def credential_rules(self, username, password):
        if not username or not password:
            return
        
        self.username_counts[username] += 1
        self.password_counts[password] += 1

        common_creds = [("root", "root"), ("admin", "admin"), ("username", "password"), ("test", "test"), ("guest", "guest")]
        if (username, password) in common_creds:
            msg = f"Default credentials used for {username}"
            logging.warning(f"[ALERT] {msg}")
            self.db.insert_alert("default_credentials", msg, username=username)

        if self.username_counts[username] == 5:
            msg = f"Brute force on username {username}"
            logging.warning(f"[ALERT] {msg}")
            self.db.insert_alert("brute_force_username", msg, username=username)

        if self.password_counts[password] == 5:
            msg = "Password spraying detected"
            logging.warning(f"[ALERT] {msg}")
            self.db.insert_alert("password_spraying", msg)

    def command_rules(self, cli_input):
        if not cli_input:
            return
        suspicious = ["wget", "curl", "chmod", "bash", "sh"]

        for word in suspicious:
            if word in cli_input:
                msg = f"Suspicious command: {cli_input}"
                logging.warning(f"[ALERT] {msg}")
                self.db.insert_alert("suspicious_command", msg)
                break
            
    
def main():
    if len(sys.argv) < 2:
        print("Usage: python parser.py <logfile.json>")
        sys.exit(1)

    file_path = sys.argv[1]

    db = Database()
    processor = LogProcessor(db)

    try:
        with open(file_path, "r") as file:
            data = json.load(file)

        BATCH_SIZE = 100

        for i, log in enumerate(data, start = 1):
            processor.process(log)
            if i % BATCH_SIZE == 0:
                db.conn.commit()
                logging.info(f"Committed {i} logs")
            
        db.conn.commit()
        logging.info("Finished processing logs.")

    except Exception as e:
        logging.error(f"Error processing file: {e}")
    finally:
        db.conn.close()


if __name__ == "__main__":
    main()


