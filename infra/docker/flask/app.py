from flask import Flask, request, jsonify, render_template
import mysql.connector
import os
from openai import OpenAI
import json
import docker

app = Flask(__name__)

docker_client = docker.from_env()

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

def get_db():
    return mysql.connector.connect(
        host="mysql_db",
        user="root",
        password="toor",
        database="honeypot")

# adds another cowrie honeypot when the user wants to
@app.route("/api/cowrie", methods=["POST"])
def create_cowrie():

    existing = docker_client.containers.list(
        all=True,
        filters={"name": "cowrie_"}
    )

    cowrie_number = len(existing) + 1

    container_name = f"cowrie_{cowrie_number}"

    container = docker_client.containers.run(
        "cowrie/cowrie",
        name=container_name,
        detach=True,

        volumes={
            os.path.abspath("./cowrie-logs"): {
                "bind": "/cowrie/var/log/cowrie",
                "mode": "rw"
            },
            os.path.abspath("./cowrie.cfg"): {
                "bind": "/cowrie/cowrie-git/etc/cowrie.cfg",
                "mode": "ro"
            }
        },

        network="honeypot_network"
    )

    return jsonify({
        "success": True,
        "container_id": container.id,
        "name": container.name
    })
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