
CYBERGUARD – THREAT SCANNER

DESCRIPTION

CyberGuard is a Python-based desktop cybersecurity application designed to detect and respond
to potential threats on a Windows system. The application provides file scanning, process
monitoring, network connection inspection, quarantine management, and forensic logging
through a user-friendly graphical interface built with Tkinter.

This tool is intended for academic and educational use, demonstrating core cybersecurity
concepts such as malware detection, incident response, and digital forensics.

KEY FEATURES

• File scanning for suspicious file extensions
• SHA-256 hashing for file integrity verification
• Process monitoring and termination of suspicious processes
• Network connection inspection and hostname resolution
• Secure quarantine vault with password protection
• Read-only forensic logging with timestamped reports
• GUI-based interaction for ease of use

SYSTEM REQUIREMENTS

• Windows 10 or later
• Python 3.7 or higher (64-bit recommended)
• Minimum 4GB RAM

REQUIRED LIBRARIES

Install dependencies using pip:

pip install psutil pillow

NOTE:
Tkinter is included by default with Python on Windows.

PROJECT FILE STRUCTURE

The following files must be in the same folder:

• CyberGuard Final.py
• background.png

Additional folders are created automatically:
• C:\CyberGuard_Quarantine\Vault
• C:\Users\Public\Restored_Files

HOW TO RUN

1. Ensure Python is installed and added to PATH
2. Place background.png in the same directory as CyberGuard Final.py
3. Open Command Prompt in the project folder
4. Run: python "CyberGuard Final.py"

DEFAULT PASSWORDS

Vault & Log Access Password:
P@55w0rd

DISCLAIMER

This application is developed strictly for academic and educational purposes.
It is not intended to replace professional antivirus or endpoint protection software.
