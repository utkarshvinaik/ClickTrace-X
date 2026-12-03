# ClickTrace X
## Universal QR Security Analyzer

### Project Overview
ClickTrace X is a Python Flask-based cybersecurity project designed to decode and analyze different types of QR codes. It identifies potential security risks and provides recommendations to help users make safer decisions.

### Supported QR Types
- Website URLs
- UPI Payments
- Wi-Fi Networks
- Geographic Locations
- Contact Information
- Text and Communication QR Codes

### Key Features
- QR image upload and decoding
- Automatic QR content classification
- Rule-based URL security analysis
- Risk scores and security warnings
- QR phishing attack simulation
- Application-level blocking decision
- Downloadable PDF investigation reports

### Technologies Used
- Python
- Flask
- OpenCV
- NumPy
- HTML, CSS and JavaScript
- ReportLab

### How to Run
1. Install Python 3.
2. Open the project folder in Terminal.
3. Create and activate a virtual environment.
4. Install dependencies:

   pip install -r requirements.txt

5. Start the application:

   python -m flask --app app run --host 127.0.0.1 --port 8080

6. Open http://127.0.0.1:8080/ in your browser.

### Security Limitations
ClickTrace X uses rule-based analysis. A low risk score does not guarantee that a QR code is safe. UPI recipient identity and website authenticity cannot be independently verified by this prototype.

### Project Developers
Utkarsh Vinaik and Isha Negi

### Purpose
Educational demonstration of QR phishing detection, security analysis and safer user decisions.
