# ReconX Installation Guide

## Prerequisites
- Python 3.12+
- pip 24+
- Git

## Quick Install
```bash
git clone https://github.com/yourusername/reconx.git
cd reconx
python -m venv venv
source venv/bin/activate  # Linux/macOS
# or: venv\Scripts\activate  (Windows)
pip install -r requirements.txt
```

## Optional: Screenshots (Playwright)
```bash
pip install playwright && playwright install chromium
```

## Platform Notes

### Kali / Ubuntu
```bash
sudo apt install python3-dev libxcb-xinerama0 libxcb1
```

### Windows
Ensure Visual C++ Build Tools are installed.

## Running
```bash
python main.py                           # GUI
python main.py scan example.com         # CLI
python main.py scan example.com --help  # CLI help
```
