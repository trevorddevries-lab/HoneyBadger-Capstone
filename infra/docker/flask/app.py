from flask import Flask, request, jsonify, render_template
import mysql.connector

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

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9001)

    # run docker compose up --build