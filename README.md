# Mail Armor

An email forensics and analysis dashboard built with Python and Flask.

## Features
- Email header and metadata inspection
- DNS and domain verification using `dnspython`
- Attachment file-type detection using `filetype`
- Web dashboard served via Flask (`templates/` and `static/`)

## Tech Stack
- **Backend:** Python, Flask, Flask-CORS, Requests, dnspython, filetype
- **Frontend:** HTML/CSS/JS (`templates/`, `static/`)

## Getting Started
```bash
git clone https://github.com/KATYAL07/Mail-armor.git
cd Mail-armor
pip install flask flask-cors dnspython filetype requests
python app.py
```
---
