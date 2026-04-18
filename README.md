# Mesna PDF Cracker

Mesna PDF Cracker is a local Flask app for recovering passwords from PDF files you own or are authorized to access. It supports dictionary-based recovery, numeric PIN brute force, and common date-of-birth patterns, with a lightweight single-page UI.

## What Improved

- Safer upload handling with unique filenames inside the project `uploads/` directory
- Better request validation for file type, cracking mode, and PIN length
- More reliable attempt reporting based on actual tested passwords
- Cleaner error responses that avoid exposing internal exception details
- Frontend result rendering that no longer injects server data directly into `innerHTML`

## Requirements

- Python 3.10+
- A C/C++ build environment may be needed when installing `pikepdf` on some systems

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000).

## Configuration

- `UPLOAD_FOLDER`
  Defaults to the local `uploads/` directory beside `app.py`
- `MAX_CONTENT_LENGTH_MB`
  Defaults to `50`

## Notes

- This app is intended for local use on documents you control.
- Large brute-force searches can consume significant CPU time.
- Unlocked files are written to `uploads/` so you can download them after recovery.

## Disclaimer

Use this tool only on PDF files you legally own or have explicit permission to recover.
