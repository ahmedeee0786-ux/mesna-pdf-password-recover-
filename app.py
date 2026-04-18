import os
import time
import datetime
import concurrent.futures
import io
import uuid
import threading
from pathlib import Path

import pikepdf
from flask import Flask, request, jsonify, render_template, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = Path(os.environ.get('UPLOAD_FOLDER', BASE_DIR / 'uploads')).resolve()
ALLOWED_EXTENSIONS = {'.pdf'}
MAX_PIN_LENGTH = 8
MIN_PIN_LENGTH = 4

app.config['UPLOAD_FOLDER'] = str(UPLOAD_FOLDER)
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('MAX_CONTENT_LENGTH_MB', '50')) * 1024 * 1024
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

def cleanup_task():
    """Background task to delete files older than 1 hour from the uploads folder."""
    while True:
        try:
            now = time.time()
            cutoff = now - 3600  # 1 hour in seconds
            for file_path in UPLOAD_FOLDER.glob('*'):
                if file_path.is_file():
                    # Check if file is older than the cutoff
                    if file_path.stat().st_mtime < cutoff:
                        file_path.unlink()
        except Exception:
            pass
        time.sleep(900)  # Run every 15 minutes


def allowed_file(filename):
    return Path(filename).suffix.lower() in ALLOWED_EXTENSIONS


def build_unique_path(filename, prefix=''):
    safe_name = secure_filename(filename) or 'document.pdf'
    return UPLOAD_FOLDER / f"{prefix}{uuid.uuid4().hex}_{safe_name}"


def remove_file(path):
    if not path:
        return

    try:
        Path(path).unlink(missing_ok=True)
    except Exception:
        pass


def check_chunk(args):
    pdf_bytes, chunk = args
    tested = 0
    for pwd in chunk:
        tested += 1
        try:
            with pikepdf.open(io.BytesIO(pdf_bytes), password=pwd):
                pass
            return pwd, tested
        except (pikepdf.PasswordError, pikepdf.PdfError):
            continue
        except Exception:
            continue
    return None, tested

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/download/<path:filename>')
def download_file(filename):
    safe_name = secure_filename(filename)
    if not safe_name.startswith('unlocked_'):
        return jsonify({'error': 'Invalid download request.'}), 400

    file_path = UPLOAD_FOLDER / safe_name
    if not file_path.exists():
        return jsonify({'error': 'File not found or expired.'}), 404

    return send_from_directory(app.config['UPLOAD_FOLDER'], safe_name, as_attachment=True)

@app.route('/crack', methods=['POST'])
def crack_pdf():
    if 'pdf_file' not in request.files:
        return jsonify({'error': 'No PDF file provided'}), 400
    
    pdf_file = request.files['pdf_file']
    crack_mode = request.form.get('crack_mode', 'dict')
    passwords_text = request.form.get('passwords', '')
    
    try:
        pin_length = int(request.form.get('pin_length', 6))
    except ValueError:
        pin_length = 6

    if pdf_file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    if not allowed_file(pdf_file.filename):
        return jsonify({'error': 'Only PDF files are supported'}), 400

    if crack_mode not in {'dict', 'numeric', 'dob'}:
        return jsonify({'error': 'Unsupported cracking mode'}), 400

    if crack_mode == 'dict' and not passwords_text.strip():
        return jsonify({'error': 'No passwords provided for the dictionary attack'}), 400

    if crack_mode == 'numeric':
        pin_length = max(MIN_PIN_LENGTH, min(MAX_PIN_LENGTH, pin_length))

    source_path = build_unique_path(pdf_file.filename)
    pdf_file.save(source_path)

    try:
        try:
            with pikepdf.open(source_path):
                remove_file(source_path)
                return jsonify({'success': False, 'message': 'This PDF is not protected by a password! It is already unlocked.'})
        except pikepdf.PasswordError:
            pass

        if crack_mode == 'numeric':
            passwords = (f"{i:0{pin_length}d}" for i in range(10**pin_length))
            total_passwords = 10**pin_length
        elif crack_mode == 'dob':
            start_date = datetime.date(1900, 1, 1)
            end_date = datetime.date.today() + datetime.timedelta(days=365)
            delta = datetime.timedelta(days=1)

            def dob_generator():
                curr_date = start_date
                seen = set()
                while curr_date < end_date:
                    formats = ["%d%m%Y", "%m%d%Y", "%Y%m%d", "%d%m%y", "%m%d%y"]
                    for fmt in formats:
                        pwd = curr_date.strftime(fmt)
                        if pwd not in seen:
                            seen.add(pwd)
                            yield pwd
                    curr_date += delta

            passwords = dob_generator()
            total_passwords = (end_date - start_date).days * 5
        else:
            p_list = [p.strip() for p in passwords_text.split('\n') if p.strip()]
            passwords = iter(p_list)
            total_passwords = len(p_list)

        with source_path.open('rb') as f:
            pdf_bytes = f.read()

        num_cores = max(1, (os.cpu_count() or 4) - 1)
        if total_passwords > 1000000:
            chunk_size = 10000
        elif total_passwords > 100000:
            chunk_size = 5000
        else:
            chunk_size = 2000

        def chunked_iterable(iterable, size):
            it = iter(iterable)
            while True:
                chunk = []
                try:
                    for _ in range(size):
                        chunk.append(next(it))
                    yield chunk
                except StopIteration:
                    if chunk:
                        yield chunk
                    break

        chunks = chunked_iterable(passwords, chunk_size)

        start_time = time.time()
        found_password = None
        attempts_count = 0

        with concurrent.futures.ProcessPoolExecutor(max_workers=num_cores) as executor:
            active_futures = set()

            for _ in range(num_cores * 2):
                try:
                    chunk = next(chunks)
                    active_futures.add(executor.submit(check_chunk, (pdf_bytes, chunk)))
                except StopIteration:
                    break

            while active_futures:
                done, active_futures = concurrent.futures.wait(
                    active_futures, return_when=concurrent.futures.FIRST_COMPLETED
                )

                for future in done:
                    res, tested = future.result()
                    attempts_count += tested

                    if res is not None:
                        found_password = res
                        for f in active_futures:
                            f.cancel()
                        active_futures = set()
                        break

                    try:
                        next_chunk = next(chunks)
                        active_futures.add(executor.submit(check_chunk, (pdf_bytes, next_chunk)))
                    except StopIteration:
                        pass

        elapsed = time.time() - start_time

        unlocked_url = None
        if found_password:
            unlocked_path = build_unique_path(source_path.name, prefix='unlocked_')
            try:
                with pikepdf.open(source_path, password=found_password) as pdf:
                    pdf.save(unlocked_path)
                unlocked_url = f"/download/{unlocked_path.name}"
            except Exception:
                unlocked_url = None

        remove_file(source_path)

        if found_password:
            return jsonify({
                'success': True,
                'password': found_password,
                'unlocked_url': unlocked_url,
                'time_taken': f"{elapsed:.2f}s",
                'attempts': attempts_count
            })
        else:
            return jsonify({
                'success': False,
                'message': 'Password not found in the selected range or dictionary.',
                'time_taken': f"{elapsed:.2f}s",
                'attempts': attempts_count
            })

    except Exception:
        remove_file(source_path)
        app.logger.exception('Failed to process PDF cracking request')
        return jsonify({'error': 'Unable to process this PDF right now.'}), 500

@app.errorhandler(Exception)
def handle_exception(e):
    if isinstance(e, HTTPException):
        return e

    app.logger.exception('Unhandled exception')
    return jsonify({
        'success': False,
        'error': 'An internal server error occurred.',
    }), 500

if __name__ == '__main__':
    try:
        print("\n" + "="*50)
        print("MESNA PDF CRACKER IS STARTING...")
        print("Link: http://127.0.0.1:5000")
        print("="*50 + "\n")
        
        # Start background cleanup thread
        cleanup_thread = threading.Thread(target=cleanup_task, daemon=True)
        cleanup_thread.start()
        
        app.run(host='0.0.0.0', debug=True, port=5000)
    except Exception as e:
        print(f"ERROR: Could not start server on port 5000. It might be in use by another app.")
        print(f"Technical details: {e}")
