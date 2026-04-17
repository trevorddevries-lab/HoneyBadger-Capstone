from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

@app.route('/')
def hello_world():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/Logs')
def Logs():
    return render_template('Logs.html')

@app.route('/AI')
def AI():
    return render_template('AI.html')

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9001)