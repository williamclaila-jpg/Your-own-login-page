ARES LOGIN LAB — TERMUX SETUP
=============================

1) Install Termux packages:
   pkg update && pkg upgrade -y
   pkg install python -y

2) Extract the ZIP into your Termux home directory.
   If you downloaded it to Android Downloads:
   termux-setup-storage
   cp ~/storage/downloads/ares_login_lab.zip ~/
   cd ~
   unzip ares_login_lab.zip
   cd ares_login_lab

3) Install Python dependency:
   python -m pip install -r requirements.txt

4) Start the server:
   python app.py

5) Open this address in your phone browser:
   http://127.0.0.1:5000

6) Select "Create one", register your own account, then sign in.

STOP SERVER:
   Press CTRL+C in Termux.

RESET THE LAB DATABASE:
   Stop the server, then run:
   rm ares.db
   python app.py

SECURITY NOTES
--------------
- The server binds only to 127.0.0.1, not your Wi-Fi interface.
- Do not change the host to 0.0.0.0 or expose this training app to the internet.
- Passwords are stored as Werkzeug password hashes, not plaintext.
- The simulator creates sample log entries only. It does not guess or test passwords.
- Temporary lockout occurs after five incorrect attempts on an existing account.
- This is a learning project, not a production authentication service.
- Keep the project and database private. Do not use real passwords.
