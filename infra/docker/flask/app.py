from flask import Flask, request, jsonify, render_template
import mysql.connector
import os
from openai import OpenAI



app = Flask(__name__)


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

@app.route('/api/logs') # for logs.html``
def api_logs():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
                   SELECT starttime AS timestamp, ip AS src_ip, id AS input
                   FROM sessions
                   ORDER BY timestamp DESC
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
        SELECT session AS src_ip, COUNT(*) AS count
        FROM input
        GROUP BY src_ip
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
        SELECT success, COUNT(*) as count
        FROM input
        GROUP BY SUCCESS
                   """)
    
    data = cursor.fetchall()
    conn.close()

    return jsonify(data)

# for the main page
@app.route('/api/hps')
def get_honeypots():
    honeypots = [
        {"name": "SSH Honeypot", "ip": "192.168.1.18", "count": 0, "time": "2h"}
    ]
    return jsonify(honeypots)

#-------------
# AI Route
#-------------

@app.route('/api/ai_summary')
def ai_summary():
    try:
        api_key = os.getenv("OPENAI_API_KEY")

        if not api_key:
            return jsonify({"error": "OPENAI_API_KEY not set"}), 500
        
        client = OpenAI(api_key=api_key)
        
        conn = get_db()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT timestamp, src_ip, input
            FROM input
            ORDER BY timestamp DESC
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

Analyze these honeypot logs and provide:
- Summary of attacker behavior
- Notable patterns
- Threat level (Low/Medium/High)

Logs:
{log_text}
"""
        )

        summary = response.output[0].content[0].text

        return jsonify({"summary": summary})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

    finally:
        if conn:
            conn.close()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9001)

    # run docker compose up --build