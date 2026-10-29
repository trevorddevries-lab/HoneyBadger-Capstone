from flask import Flask, request, jsonify, render_template
from pathlib import Path
import mysql.connector
import os
from openai import OpenAI
import json
import docker
import ipaddress
import docker.errors
import re

app = Flask(__name__)

docker_client = docker.from_env()

Network_Name = "honeypot_network"
subnet = ipaddress.ip_network("192.168.10.0/24")
reserved = ipaddress.ip_address("192.168.10.21") # first honeypot should be 192.168.10.22

HOST_PROJECT_DIR = "/Users/erio/Documents/GitHub/HoneyBadger-Capstone/infra/docker"

# just a test, remove before pushing 
@app.route("/docker-test")
def docker_test():
    try:
        docker_client.ping()
        containers = docker_client.containers.list(all=True)

        return jsonify({
            "docker_connected": True,
            "containers": [
                {
                    "name": container.name,
                    "status": container.status
                }
                for container in containers
            ]
        })

    except Exception as e:
        return jsonify({
            "docker_connected": False,
            "error": str(e)
        }), 500
## end of the test

MANAGED_NAME = re.compile(r"^cowrie_\d+$") # this will make sure the original honeypot can't be deleted 
 
@app.route("/api/cowrie/<name>", methods=["DELETE"])
def delete_cowrie(name):
    if not MANAGED_NAME.match(name):
        return jsonify({"success": False, "error": "This honeypot is protected"}), 403
    try:
        container = docker_client.containers.get(name)
        container.remove(force=True)
        return jsonify({"success": True, "name": name})
    except docker.errors.NotFound:
        return jsonify({"success": False, "error": "Honeypot not found"}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

#create the new honeypot and assign it an IP address
def get_used_ips():
    used = set()
    network = docker_client.networks.get(Network_Name)
    network.reload()
    for c in network.attrs.get("Containers", {}).values():
        used.add(c["IPv4Address"].split("/")[0])
    for c in docker_client.containers.list(all=True, filters={"name": "cowrie"}):
        ep = c.attrs["NetworkSettings"]["Networks"].get(Network_Name, {})
        ip = (ep.get("IPAMConfig") or {}).get("IPv4Address") or ep.get("IPAddress")
        if ip:
            used.add(ip)
    return used
def next_ip():
    used = get_used_ips()
    candidate = reserved + 1
    while candidate in subnet:
        if str(candidate) not in used:
            return str(candidate)
        candidate += 1
    raise RuntimeError("No free IPs left in the honeypot subnet")
#give the honeypot a set name
def next_name():
    names = {c.name for c in docker_client.containers.list(all=True, filters={"name": "cowrie_"})}
    n = 1
    while f"cowrie_{n}" in names:
        n += 1
    return f"cowrie_{n}"
@app.route("/api/cowrie", methods=["POST"])
def create_cowrie():
    try:
        try:
            docker_client.images.get("cowrie/cowrie")
        except docker.errors.ImageNotFound:
            docker_client.images.pull("cowrie/cowrie")

        name = next_name()
        ip = next_ip()

        host_config = docker_client.api.create_host_config(
            binds={
                f"{HOST_PROJECT_DIR}/cowrie-logs": {"bind": "/cowrie/var/log/cowrie", "mode": "rw"},
                f"{HOST_PROJECT_DIR}/cowrie.cfg": {"bind": "/cowrie/cowrie-git/etc/cowrie.cfg", "mode": "rw"},
            },
            network_mode=Network_Name,
        )
        networking_config = docker_client.api.create_networking_config({
            Network_Name: docker_client.api.create_endpoint_config(ipv4_address=ip)
        })

        created = docker_client.api.create_container(
            image="cowrie/cowrie",
            name=name,
            host_config=host_config,
            networking_config=networking_config,
        )
        cid = created["Id"]

        try:
            docker_client.api.start(cid)
        except docker.errors.APIError as e:
            docker_client.api.remove_container(cid, force=True)
            return jsonify({"success": False, "error": e.explanation or str(e)}), 500

        return jsonify({"success": True, "container_id": cid, "name": name, "ip": ip})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500
    

def get_db():
    return mysql.connector.connect(
        host="mysql_db",
        user="root",
        password="toor",
        database="honeypot")


@app.route('/')
def hello_world():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/logs')
def logs():
    return render_template('Logs.html')

@app.route('/ai')
def ai():
    return render_template('AI.html')

@app.route('/binary-analysis')
def binary_analysis():
    report_path = Path('/app/ghidra-reports/test-analysis.json')

    if not report_path.is_file():
        return render_template(
            'binary_analysis.html',
            analysis=None,
            error='No Ghidra analysis report found.'
        )

    try:
        with report_path.open('r', encoding='utf-8') as file:
            analysis = json.load(file)

        return render_template(
            'binary_analysis.html',
            analysis=analysis,
            error=None
        )

    except (OSError, ValueError) as e:
        app.logger.error("Failed to load Ghidra report: %s", e)
        return render_template(
            'binary_analysis.html',
            analysis=None,
            error='Unable to load the Ghidra analysis report.'
        )
    
@app.route('/api/logs') # for logs.html``
def api_logs():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT 
            s.starttime AS timestamp,
            s.ip AS src_ip,
            i.input
        FROM sessions s
        LEFT JOIN input i ON s.id = i.session
        ORDER BY s.starttime DESC
        LIMIT 50
    """)
    logs = cursor.fetchall()
    conn.close()

    return jsonify(logs)

@app.route('/api/top_ips') # for dashboard.html
def top_ips():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT ip AS src_ip, COUNT(*) AS count
        FROM sessions
        GROUP BY ip
        ORDER BY count DESC
        LIMIT 10
    """)
    
    data = cursor.fetchall()
    conn.close()

    return jsonify(data)

# for the dashboard
@app.route('/api/summary')
def summary():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT s.ip, COUNT(*) as count
        FROM sessions s
        JOIN input i ON s.id = i.session
        GROUP BY s.ip
                   """)
    
    data = cursor.fetchall()
    conn.close()

    return jsonify(data)

# for the main page
@app.route('/api/hps')
def get_honeypots():
    containers = docker_client.containers.list(
        all=True,
        filters={"name":"cowrie"}
    )
    honeypots = []

    for container in containers:
        container.reload()

        networks = container.attrs["NetworkSettings"]["Networks"]
        ip = None

        if "honeypot_network" in networks:
            ip = networks["honeypot_network"]["IPAddress"]
        honeypots.append({
            "name": container.name,
            "ip": ip,
            "status": container.status
        })

    return jsonify(honeypots)

#-------------
# AI Route
#-------------

@app.route('/api/ai_summary')
def ai_summary():
    conn = None
    try:
        api_key = os.getenv("OPENAI_API_KEY")

        if not api_key:
            return jsonify({"error": "OPENAI_API_KEY not set"}), 500
        
        client = OpenAI(api_key=api_key)
        
        conn = get_db()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT 
                s.starttime AS timestamp,
                s.ip AS src_ip,
                i.input
            FROM sessions s
            JOIN input i ON s.id = i.session
            ORDER BY s.starttime DESC
            LIMIT 20
        """)

        logs = cursor.fetchall()

        if not logs:
            return jsonify({"summary": "No logs available"})

        log_text = "\n".join([
            f"{log['timestamp']} - {log['src_ip']} - {log['input']}"
            for log in logs
        ])

        response = client.responses.create(
            model="gpt-4.1-mini",
            input=f"""
You are a cybersecurity analyst.

Return your answer as JSON with:
- threat_level (Low, Medium, High)
- summary (short paragraph)
- patterns (list)
- recommendations (list)

Logs:
{log_text}
"""
        )

        summary = response.output[0].content[0].text.strip()

        if summary.startswith("```"):
            summary = summary.strip("`")          # remove backticks
            summary = summary.replace("json", "", 1).strip()
        
        try:
            parsed = json.loads(summary)
            return jsonify(parsed)
        except json.JSONDecodeError:
            return jsonify({
                "threat_level": "unknown",
                "summary": summary,
                "patterns": [],
                "recommendations": []
            })

    except Exception as e:
        return jsonify({"error": str(e)}), 500

    finally:
        if conn:
            conn.close()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9001)

    # run docker compose up --build