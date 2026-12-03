# ClickTrace X — Universal QR Security Analyzer

ClickTrace X is a web-based cybersecurity application designed to analyze QR codes and identify potential security risks before users access their destinations.

## Features

- Universal QR code detection and decoding
- Phishing URL analysis
- Rule-based heuristic risk scoring
- Manual URL analysis
- PDF investigation report generation
- Educational attack and defense simulation
- Consent-based location sharing

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend logic |
| Flask | Web framework and APIs |
| OpenCV | QR detection and decoding |
| NumPy | Image data processing |
| HTML, CSS, JavaScript | Frontend development |
| ReportLab | PDF report generation |

## Algorithm

The application uses a Weighted Rule-Based Heuristic Risk Scoring Algorithm to identify potential URL security risks.

| Risk Indicator | Weight |
|---|---:|
| HTTP connection | +20 |
| IP-based URL | +25 |
| Suspicious keyword | +15 |
| URL longer than 120 characters | +15 |
| Embedded credentials | +20 |

- Time Complexity: O(n)
- Auxiliary Space Complexity: O(n)

Complexity applies to URL scoring with a fixed keyword list.

## Installation

```bash
git clone https://github.com/utkarshvinaik/ClickTrace-X.git
cd ClickTrace-X
python -m venv .venv
```

Activate the virtual environment and install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python -m flask --app app run --port 8080
```

Open http://127.0.0.1:8080/ in your browser.

## Limitations

- Rule-based detection cannot identify every malicious URL.
- Blurry or damaged QR images may not be decoded.
- Risk scores are heuristic estimates, not verified threat probabilities.
- Location sharing requires informed user consent.
- This academic prototype is not production-ready.

## Future Improvements

- Real-time URL reputation checks
- Improved QR image processing
- Advanced phishing detection
- Secure cloud deployment

## Developers

- Utkarsh Vinaik
- Isha Negi

University of Petroleum and Energy Studies (UPES)

## Disclaimer

This project was developed for academic and educational cybersecurity purposes. It is intended for authorized testing and security awareness.
## Project Screenshots

### Homepage
![Homepage](screenshots/homepage.webp.png)

### Application Demonstration
![Demo 1](screenshots/Screenshot%202026-12-03%20144239.png)

![Demo 2](screenshots/Screenshot%202026-12-03%20144250.png)

![Demo 3](screenshots/Screenshot%202026-12-03%20144405.png)
## Live Demo
[Launch ClickTrace X](https://clicktrace-x.onrender.com/)
