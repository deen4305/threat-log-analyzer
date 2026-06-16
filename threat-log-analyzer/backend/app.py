from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os
import tempfile
from analyzer import analyze_file

app = Flask(__name__, static_folder='../frontend', static_url_path='')
CORS(app)

UPLOAD_FOLDER = tempfile.gettempdir()
ALLOWED_EXTENSIONS = {'csv', 'log', 'txt'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/')
def index():
    return send_from_directory('../frontend', 'index.html')

@app.route('/dashboard')
def dashboard():
    return send_from_directory('../frontend', 'dashboard.html')

@app.route('/api/analyze', methods=['POST'])
def analyze():
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400

    if not allowed_file(file.filename):
        return jsonify({'error': 'Only .csv, .log, .txt files allowed'}), 400

    tmp_path = os.path.join(UPLOAD_FOLDER, 'uploaded_log.csv')
    file.save(tmp_path)

    result = analyze_file(tmp_path)

    if 'error' in result:
        return jsonify(result), 400

    return jsonify(result)

@app.route('/api/demo', methods=['GET'])
def demo():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    demo_path = os.path.join(base, 'data', 'sample_logs.csv')
    result = analyze_file(demo_path)
    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
