from flask import Flask, request, jsonify, render_template
import mysql.connector
import os
from openai import OpenAI
import json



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
        SELECT 
            s.starttime AS timestamp,
            s.ip AS src_ip,
            i.input
        FROM sessions s
        JOIN input i ON s.id = i.session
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
    honeypots = [
        {"name": "SSH Honeypot", "ip": "192.168.1.18", "count": 10, "time": "0h"}
    ]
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
    app.run(host="0.0.0.0", port=9001, debug=True)

    # run docker compose up --build