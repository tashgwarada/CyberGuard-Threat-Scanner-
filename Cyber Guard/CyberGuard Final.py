import os
import shutil
import hashlib
import socket
from datetime import datetime
import psutil
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, simpledialog
from PIL import Image, ImageTk

# === File Scanner ===
def scan_files(directory, malware_extensions={".exe", ".bat", ".vbs", ".scr", ".cmd", ".py"}):
    suspicious_files = []
    for root, _, files in os.walk(directory):
        for file in files:
            if os.path.splitext(file)[1].lower() in malware_extensions:
                suspicious_files.append(os.path.join(root, file))
    return suspicious_files

def get_file_hash(filepath):
    try:
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except FileNotFoundError:
        return "File not found"
    except Exception as e:
        return f"Error: {e}"

# === Process & Network Scanner ===
def check_suspicious_processes():
    suspicious = []
    for proc in psutil.process_iter(['name', 'pid']):
        try:
            name = proc.info['name'].lower()
            if "crypto" in name or "keylog" in name:
                suspicious.append(proc.info)
        except:
            continue
    return suspicious

def check_network_connections():
    suspicious = []
    for conn in psutil.net_connections():
        try:
            if conn.status == 'ESTABLISHED' and conn.raddr:
                ip = conn.raddr.ip
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except socket.herror:
                    hostname = ip  # fallback if hostname not resolved

                suspicious.append({
                    "Local Address": f"{conn.laddr.ip}:{conn.laddr.port}",
                    "Remote Address": f"{hostname} ({ip}):{conn.raddr.port}",
                    "PID": conn.pid
                })
        except:
            continue
    return suspicious

# === Quarantine & Logging ===
def log_forensic_data(files, procs, conns):
    log_path = "forensic_log.txt"
    with open(log_path, "a") as f:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"\n===== Scan Report ({now}) =====\n")
        for x in files:
            f.write(f"[FILE] {x} | SHA256: {get_file_hash(x)}\n")
        for p in procs:
            f.write(f"[PROC] {p}\n")
        for c in conns:
            f.write(f"[NET] {c}\n")
        f.write("=" * 50 + "\n")
    try:
        os.system(f'attrib +h "{log_path}"')
    except Exception as e:
        print(f"Error hiding log file: {e}")

def quarantine_file(path):
    dest = "C:\\CyberGuard_Quarantine\\Vault"
    os.makedirs(dest, exist_ok=True)
    try:
        shutil.move(path, os.path.join(dest, os.path.basename(path)))
    except Exception as e:
        print(f"Could not quarantine {path}: {e}")

# === Vault Access ===
def open_vault():
    password = simpledialog.askstring("Vault Access", "Enter the vault password:", show='*')
    if password != "P@55w0rd":
        messagebox.showerror("Access Denied", "Incorrect password.")
        return

    vault_path = "C:\\CyberGuard_Quarantine\\Vault"
    if not os.path.exists(vault_path):
        messagebox.showinfo("Vault", "Vault is empty or does not exist.")
        return

    vault_files = os.listdir(vault_path)
    if not vault_files:
        messagebox.showinfo("Vault", "No files in the vault.")
        return

    vault_win = tk.Toplevel(root)
    vault_win.title("CyberGuard - Vault")
    vault_win.geometry("600x400")

    listbox = tk.Listbox(vault_win, selectmode=tk.SINGLE, width=80, height=20)
    listbox.pack(padx=10, pady=10)

    for file in vault_files:
        listbox.insert(tk.END, file)

    def restore_file():
        selected = listbox.curselection()
        if selected:
            file_name = listbox.get(selected[0])
            file_path = os.path.join(vault_path, file_name)
            restore_path = "C:\\Users\\Public\\Restored_Files"
            os.makedirs(restore_path, exist_ok=True)
            try:
                shutil.move(file_path, os.path.join(restore_path, file_name))
                messagebox.showinfo("Restore", f"{file_name} has been restored.")
                listbox.delete(selected)
            except Exception as e:
                messagebox.showerror("Error", f"Failed to restore file: {e}")
        else:
            messagebox.showwarning("No selection", "Please select a file to restore.")

    restore_btn = tk.Button(vault_win, text="Restore Selected File", command=restore_file)
    restore_btn.pack(pady=10)

# === Upload and Get AI Advice ===
def upload_and_get_advice(files, procs, conns):
    advice = "\n=== Security Advice ===\n"
    if files:
        advice += " - Suspicious files were quarantined. Perform antivirus analysis for further inspection.\n"
    if procs:
        advice += " - Suspicious processes found. Terminate unknown ones and check startup entries.\n"
    if conns:
        advice += " - Unusual connections detected. Review remote IPs for any foreign or blacklisted origins.\n"
    if not (files or procs or conns):
        advice += " - No threats found. Your system appears clean.\n"

    output_box.insert(tk.END, f"\n{advice}")

# === Start Scan ===
def start_scan():
    directory = entry.get().strip() or "C:\\Users\\Public"
    output_box.delete(1.0, tk.END)
    output_box.insert(tk.END, f"Scanning {directory}...\n")

    files, procs, conns = [], [], []

    if file_var.get():
        files = scan_files(directory)
        for f in files:
            quarantine_file(f)

    if proc_var.get():
        procs = check_suspicious_processes()

    if net_var.get():
        conns = check_network_connections()

    log_forensic_data(files, procs, conns)

    result = "\nScan Summary:\n\n"
    if file_var.get():
        if files:
            result += f"{len(files)} suspicious file(s) found and quarantined:\n"
            for f in files:
                result += f" - {os.path.basename(f)}\n"
        else:
            result += "No suspicious files found.\n"

    if proc_var.get():
        if procs:
            result += f"\n{len(procs)} suspicious process(es):\n"
            for p in procs:
                result += f" - {p['name']} (PID: {p['pid']})\n"
        else:
            result += "\nNo suspicious processes.\n"

    if net_var.get():
        if conns:
            result += f"\n{len(conns)} unusual connections:\n"
            for c in conns:
                result += f" - {c['Remote Address']} from {c['Local Address']} (PID {c['PID']})\n"
        else:
            result += "\nNo suspicious network connections.\n"

    output_box.insert(tk.END, result)

    if files or procs or conns:
        upload_and_get_advice(files, procs, conns)

# === Kill Suspicious Processes ===
def kill_suspicious_processes():
    killed = []
    for proc in psutil.process_iter(['name', 'pid']):
        try:
            name = proc.info['name'].lower()
            if "crypto" in name or "keylog" in name:
                psutil.Process(proc.info['pid']).terminate()
                killed.append(proc.info)
        except:
            continue
    output_box.insert(tk.END, f"\nTerminated {len(killed)} suspicious process(es).\n")

# === Show Log Window ===
def show_log_window(event=None):
    entered_password = simpledialog.askstring("Password Required", "Enter the admin password:", show='*')

    if entered_password != "P@55w0rd":
        messagebox.showerror("Access Denied", "Incorrect password.")
        return

    log_path = "forensic_log.txt"
    if not os.path.exists(log_path):
        messagebox.showinfo("Log Viewer", "No log file found.")
        return

    log_win = tk.Toplevel(root)
    log_win.title("CyberGuard - Forensic Log")
    log_win.geometry("800x500")
    log_win.configure(bg="#e6f2ff")

    text = tk.Text(log_win, wrap="word", bg="#f0f8ff", fg="#003366", font=("Consolas", 10))
    text.pack(expand=True, fill="both", padx=10, pady=10)

    with open(log_path, "r") as f:
        text.insert(tk.END, f.read())

    text.config(state=tk.DISABLED)

# === GUI Setup ===
root = tk.Tk()
root.title("CyberGuard - Threat Scanner")
root.geometry("870x750")

# Background image
script_dir = os.path.dirname(os.path.abspath(__file__))
bg_image = Image.open(os.path.join(script_dir, "background.png"))
bg_photo = ImageTk.PhotoImage(bg_image.resize((870, 750)))
bg_label = tk.Label(root, image=bg_photo)
bg_label.place(x=0, y=0, relwidth=1, relheight=1)

style = ttk.Style()
style.theme_use("clam")

header = ttk.Label(root, text="CyberGuard - Threat Detection Utility",
                   font=("Segoe UI", 16, "bold"), background="#e6f2ff", foreground="#003366")
header.pack(pady=10)
header = ttk.Label(root, text="Done By Cyber Class",
                   font=("Segoe UI", 14, "bold"), background="#e6f2ff", foreground="#003366")
header.pack(pady=10)
header = ttk.Label(root, text="Tashinga, Sean, Paschal, Alexander & Panacea",
                   font=("Segoe UI", 10, "italic"), background="#e6f2ff", foreground="#003366")
header.pack(pady=5)
frame = tk.Frame(root, bg="#cce6ff")
frame.pack(pady=5)

ttk.Label(frame, text="Directory to Scan:", background="#cce6ff", foreground="#00264d").grid(row=0, column=0, sticky="w")
entry = ttk.Entry(frame, width=70)
entry.grid(row=1, column=0, columnspan=3, padx=5, pady=5)

file_var = tk.BooleanVar(value=True)
proc_var = tk.BooleanVar(value=True)
net_var = tk.BooleanVar(value=True)

chk_frame = tk.Frame(root, bg="#cce6ff")
chk_frame.pack(pady=5)

tk.Checkbutton(chk_frame, text="File Scan", variable=file_var, bg="#cce6ff", fg="#00264d").grid(row=0, column=0, padx=10)
tk.Checkbutton(chk_frame, text="Process Scan", variable=proc_var, bg="#cce6ff", fg="#00264d").grid(row=0, column=1, padx=10)
tk.Checkbutton(chk_frame, text="Network Scan", variable=net_var, bg="#cce6ff", fg="#00264d").grid(row=0, column=2, padx=10)

btn_frame = tk.Frame(root, bg="#cce6ff")
btn_frame.pack(pady=10)

def style_button(btn):
    btn.configure(background="#3399ff", foreground="white", relief="flat", activebackground="#66b3ff")

btn1 = tk.Button(btn_frame, text="Start Scan", command=start_scan)
btn2 = tk.Button(btn_frame, text="Cancel Suspicious Processes", command=kill_suspicious_processes)
btn3 = tk.Button(btn_frame, text="Clear Output", command=lambda: output_box.delete(1.0, tk.END))
btn_vault = tk.Button(btn_frame, text="Open Vault", command=open_vault, bg="red", fg="white")

for b in [btn1, btn2, btn3, btn_vault]:
    style_button(b)

btn1.grid(row=0, column=0, padx=5)
btn2.grid(row=0, column=1, padx=5)
btn3.grid(row=0, column=2, padx=5)
btn_vault.grid(row=0, column=3, padx=5)

output_box = scrolledtext.ScrolledText(root, width=100, height=25, font=("Consolas", 10),
                                       bg="#f0f8ff", fg="#000033", insertbackground="black")
output_box.pack(padx=10, pady=10)

root.bind("<Control-l>", show_log_window)

root.mainloop()
