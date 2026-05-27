# 🛡️ CipherGuard — Virus Scanner

> A professional desktop antivirus application built with Python that scans entire drives, folders, files and URLs for malware using the VirusTotal API.

![Python](https://img.shields.io/badge/Python-3.x-blue?style=flat-square&logo=python)
![VirusTotal](https://img.shields.io/badge/API-VirusTotal-red?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## 📋 Overview

CipherGuard is a cybersecurity desktop tool that allows users to scan their entire PC, specific folders, individual files, and URLs for viruses and malware. It leverages the VirusTotal API to check against 70+ antivirus engines simultaneously, providing detailed threat reports in real time.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🖥️ **PC Scanner** | Scan entire drives (C:\\, D:\\) or any folder recursively |
| 📁 **File Scanner** | Scan any individual file against 70+ antivirus engines |
| 🌐 **URL Scanner** | Detect malicious, phishing, and suspicious links |
| 📋 **Scan History** | Automatically saves all previous scan results |
| 🚨 **Live Threat Feed** | Threats appear in real time as scan progresses |
| ⏹️ **Stop Scan** | Cancel any running scan at any time |
| 🎨 **Dark UI** | Professional cybersecurity-themed interface |

---

## 🖥️ Screenshots

```
┌─────────────────────────────────────────────────────┐
│  🛡️ CIPHER GUARD                    ● SYSTEM ACTIVE │
├──────────┬──────────────┬────────────┬──────────────┤
│ 🖥️ PC    │ 📁 FILE      │ 🌐 URL     │ 📋 HISTORY   │
├─────────────────────────────────────────────────────┤
│  > FULL PC / DRIVE / FOLDER SCANNER                 │
│                                                     │
│  [🖥️ SCAN ENTIRE C:\] [📁 FOLDER] [💾 DRIVE]       │
│                                                     │
│  ✅ High-risk files only (faster, recommended)      │
│                                                     │
│  [🔍 START SCAN]  [⏹ STOP]                         │
│                                                     │
│  ┌──────┬──────┬──────┬──────┬──────┬──────┐       │
│  │  247 │  198 │   2  │   1  │ 195  │  49  │       │
│  │FILES │SCAND │ 🚨   │  ⚠️  │  ✅  │SKIP  │       │
│  └──────┴──────┴──────┴──────┴──────┴──────┘       │
└─────────────────────────────────────────────────────┘
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.x
- Internet connection
- Free VirusTotal API key

### Installation

**1. Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/cipherguard-virus-scanner.git
cd cipherguard-virus-scanner
```

**2. Install dependencies**
```bash
pip install requests
```

**3. Get your free VirusTotal API key**
- Go to [https://www.virustotal.com](https://www.virustotal.com)
- Create a free account
- Go to your profile → API Key
- Copy your key

**4. Add your API key**

Open `virusguard.py` and replace the API key on line 13:
```python
API_KEY = "your_api_key_here"
```

**5. Run the application**
```bash
python virusguard.py
```

---

## 🔍 How It Works

```
User selects target (PC / Folder / File / URL)
           │
           ▼
   Files collected & listed
           │
           ▼
  SHA-256 hash calculated
           │
           ▼
  Hash checked on VirusTotal ──► Known file → instant result
           │
      Unknown file
           │
           ▼
   File uploaded to VirusTotal
           │
           ▼
  Scanned by 70+ AV engines
           │
           ▼
  Result: CLEAN / SUSPICIOUS / DANGEROUS
           │
           ▼
   Saved to scan history
```

---

## ⚠️ Important Notes

- The free VirusTotal API allows **4 requests per minute**
- The app automatically paces requests to respect this limit
- **High-risk files only** mode is recommended for faster scans
- Scanning all of C:\ may take a long time — start with a specific folder

---

## 🛠️ Technologies Used

- **Python 3** — Core language
- **Tkinter** — Desktop GUI framework
- **VirusTotal API v3** — Malware detection engine
- **hashlib** — SHA-256 file hashing
- **threading** — Non-blocking background scans
- **requests** — HTTP API calls

---

## 📁 Project Structure

```
cipherguard-virus-scanner/
└── virusguard.py       # Main application
```

---

## 🤝 Contributing

Pull requests are welcome! For major changes, please open an issue first.

---

## 📄 License

This project is licensed under the MIT License.

---

## 👨‍💻 Author

Built as a cybersecurity portfolio project to demonstrate:
- API integration skills
- Desktop GUI development
- Cybersecurity concepts
- Multi-threading in Python
