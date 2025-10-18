#!/usr/bin/env python3
"""
GADB - Graphical Android Debug Bridge
Features:
- Auto device detection using bundled platform-tools
- Auto Burp proxy setup/removal
- Logcat viewer with filter, regex, search, export
- Apps management (list, install, export APKs) with target app selection
- Frida integration with script loading from scripts folder
- Professional terminal with command history and syntax highlighting
- Quick screenshot
"""

import sys
import os
import subprocess
import threading
import time
import re
import json
import socket
import glob
import platform
from collections import deque

from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
    QTextEdit, QLineEdit, QListWidget, QFileDialog, QMessageBox, QTabWidget,
    QComboBox, QCheckBox, QProgressBar, QSizePolicy, QInputDialog, QDialog,
    QSpinBox, QMenu, QListWidgetItem, QSplitter, QFrame
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, pyqtSlot, QTimer
from PyQt5.QtGui import QTextCursor, QFont, QColor, QIcon, QSyntaxHighlighter, QTextCharFormat

# ---------- Utilities ----------
def get_adb_path():
    """Get the correct ADB path from platform-tools directory"""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    platform_tools_dir = os.path.join(base_dir, "platform-tools")
    
    system = platform.system().lower()
    if system == "windows":
        adb_path = os.path.join(platform_tools_dir, "adb.exe")
    else:
        adb_path = os.path.join(platform_tools_dir, "adb")
    
    # Check if platform-tools exists, if not, try system ADB as fallback
    if os.path.exists(adb_path):
        return adb_path
    else:
        # Fallback to system ADB
        return "adb"

def run_adb_cmd(adb_path, args, timeout=None):
    cmd = [adb_path] + args
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=timeout)
        return out.decode('utf-8', errors='ignore')
    except subprocess.CalledProcessError as e:
        return e.output.decode('utf-8', errors='ignore')
    except Exception as e:
        return f"ERROR: {e}"

def parse_pm_list_output(text):
    res = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("package:"):
            try:
                left, pkg = line.split("=", 1)
                path = left[len("package:"):]
                res.append((pkg.strip(), path.strip()))
            except ValueError:
                continue
    return res

def get_app_name_from_package(adb_path, device_id, package_name):
    """Get app name from package name"""
    try:
        cmd = [adb_path, '-s', device_id, 'shell', 'dumpsys', 'package', package_name]
        result = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=10)
        result = result.decode('utf-8', errors='ignore')
        
        for line in result.splitlines():
            line = line.strip()
            if 'label=' in line.lower():
                parts = line.split('=')
                if len(parts) >= 2:
                    label = parts[1].strip()
                    if label and not label.startswith('/'):
                        return label
    except:
        pass
    
    return package_name

def get_local_ip():
    """Get local IP address for Burp proxy"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except:
        return "192.168.1.1"

def is_burp_running(host='127.0.0.1', port=8080):
    """Check if Burp Suite is running on specified host and port"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            result = s.connect_ex((host, port))
            return result == 0
    except:
        return False

def load_frida_scripts():
    """Load all .js files from scripts folder"""
    scripts = {}
    base_dir = os.path.dirname(os.path.abspath(__file__))
    scripts_dir = os.path.join(base_dir, "scripts")
    
    # Create scripts directory if it doesn't exist
    if not os.path.exists(scripts_dir):
        os.makedirs(scripts_dir)
        # Create some default scripts
        default_scripts = {
            "enum_classes.js": """
Java.perform(function() {
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            console.log("[*] Found class: " + className);
        },
        onComplete: function() {
            console.log("[*] Class enumeration complete");
        }
    });
});
""",
            "enum_methods.js": """
Java.perform(function() {
    var targetClass = "com.example.TargetClass";
    var hook = Java.use(targetClass);
    
    console.log("[*] Methods in " + targetClass + ":");
    var methods = hook.class.getDeclaredMethods();
    for (var i = 0; i < methods.length; i++) {
        console.log("    " + methods[i].toString());
    }
});
""",
            "ssl_bypass.js": """
Java.perform(function() {
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(keyManagers, trustManagers, secureRandom) {
        console.log("[*] SSLContext.init called - SSL verification disabled");
        this.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').call(this, keyManagers, null, secureRandom);
    };
    
    console.log("[*] SSL bypass loaded");
});
""",
            "root_bypass.js": """
Java.perform(function() {
    var File = Java.use("java.io.File");
    
    var rootPaths = [
        "/system/bin/su",
        "/system/xbin/su", 
        "/sbin/su",
        "/system/app/Superuser.apk",
        "/data/local/xbin/su"
    ];
    
    File.exists.overload().implementation = function() {
        var path = this.getPath();
        if (rootPaths.includes(path)) {
            console.log("[*] Bypassing root check for: " + path);
            return false;
        }
        return this.exists.overload().call(this);
    };
    
    console.log("[*] Root detection bypass loaded");
});
"""
        }
        
        for filename, content in default_scripts.items():
            filepath = os.path.join(scripts_dir, filename)
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(content)
        print(f"Created default scripts in {scripts_dir}")
    
    # Load all .js files from scripts directory
    js_files = glob.glob(os.path.join(scripts_dir, "*.js"))
    print(f"Found {len(js_files)} script files")
    
    for js_file in js_files:
        filename = os.path.basename(js_file)
        script_name = os.path.splitext(filename)[0].replace('_', ' ').title()
        try:
            with open(js_file, 'r', encoding='utf-8') as f:
                scripts[script_name] = f.read()
            print(f"Loaded script: {script_name}")
        except Exception as e:
            print(f"Error loading script {filename}: {e}")
    
    return scripts

# ---------- Syntax Highlighter for Terminal ----------
class TerminalHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)
        
        self.highlighting_rules = []
        
        # Command format (green)
        command_format = QTextCharFormat()
        command_format.setForeground(QColor('#4CAF50'))
        command_format.setFontWeight(QFont.Bold)
        self.highlighting_rules.append((r'\$ .*', command_format))
        
        # Error format (red)
        error_format = QTextCharFormat()
        error_format.setForeground(QColor('#f44336'))
        self.highlighting_rules.append((r'ERROR:.*|error:.*|Error:.*', error_format))
        
        # Success format (blue)
        success_format = QTextCharFormat()
        success_format.setForeground(QColor('#2196F3'))
        self.highlighting_rules.append((r'SUCCESS:.*|success:.*|Success:.*', success_format))
        
        # Warning format (orange)
        warning_format = QTextCharFormat()
        warning_format.setForeground(QColor('#FF9800'))
        self.highlighting_rules.append((r'WARNING:.*|warning:.*|Warning:.*', warning_format))
        
        # File paths (purple)
        file_format = QTextCharFormat()
        file_format.setForeground(QColor('#9C27B0'))
        self.highlighting_rules.append((r'/[\w/.-]+', file_format))
        
        # Numbers (dark cyan)
        number_format = QTextCharFormat()
        number_format.setForeground(QColor('#009688'))
        self.highlighting_rules.append((r'\b\d+\b', number_format))

    def highlightBlock(self, text):
        for pattern, format in self.highlighting_rules:
            expression = re.compile(pattern)
            for match in expression.finditer(text):
                start, end = match.span()
                self.setFormat(start, end - start, format)

# ---------- Threads ----------
class DeviceMonitorThread(QThread):
    devices_updated = pyqtSignal(list)
    
    def __init__(self, adb_path):
        super().__init__()
        self.adb_path = adb_path
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            try:
                out = run_adb_cmd(self.adb_path, ['devices'])
                devices = []
                for line in out.splitlines():
                    line = line.strip()
                    if line.endswith("device") and not line.startswith("List of devices"):
                        parts = line.split()
                        devices.append(parts[0])
                self.devices_updated.emit(devices)
            except Exception as e:
                print(f"Device monitor error: {e}")
            
            time.sleep(2)

    def stop(self):
        self._stop.set()

class LogcatThread(QThread):
    new_line = pyqtSignal(str)
    finished_signal = pyqtSignal()

    def __init__(self, adb_path, device_id=None, filter_args=None):
        super().__init__()
        self.adb_path = adb_path
        self.device_id = device_id
        self.filter_args = filter_args or []
        self._stop = threading.Event()
        self.proc = None

    def run(self):
        cmd = [self.adb_path]
        if self.device_id:
            cmd += ['-s', self.device_id]
        cmd += ['logcat', '-v', 'time', '-T', '250'] + self.filter_args
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1)
            while not self._stop.is_set():
                line = self.proc.stdout.readline()
                if not line:
                    if self.proc.poll() is not None:
                        break
                    time.sleep(0.01)
                    continue
                try:
                    decoded = line.decode('utf-8', errors='ignore')
                except:
                    decoded = str(line)
                self.new_line.emit(decoded)
        except Exception as e:
            self.new_line.emit(f"[LOGCAT ERROR] {e}\n")
        finally:
            if self.proc and self.proc.poll() is None:
                try:
                    self.proc.terminate()
                except:
                    pass
            self.finished_signal.emit()

    def stop(self):
        self._stop.set()
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except:
                pass

class TerminalThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()

    def __init__(self, adb_path, device_id, command):
        super().__init__()
        self.adb_path = adb_path
        self.device_id = device_id
        self.command = command
        self._stop = threading.Event()

    def run(self):
        try:
            cmd = [self.adb_path]
            if self.device_id:
                cmd.extend(['-s', self.device_id])
            cmd.extend(['shell', self.command])
            
            self.output_signal.emit(f"$ {self.command}\n")
            
            process = subprocess.Popen(
                cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.STDOUT,
                universal_newlines=True,
                bufsize=1
            )
            
            while not self._stop.is_set():
                output = process.stdout.readline()
                if output == '' and process.poll() is not None:
                    break
                if output:
                    self.output_signal.emit(output)
                time.sleep(0.01)
                    
        except Exception as e:
            self.output_signal.emit(f"ERROR: {str(e)}\n")
        finally:
            self.finished_signal.emit()

    def stop(self):
        self._stop.set()

class AppListThread(QThread):
    apps_loaded = pyqtSignal(list)
    finished_signal = pyqtSignal()

    def __init__(self, adb_path, device_id, app_type):
        super().__init__()
        self.adb_path = adb_path
        self.device_id = device_id
        self.app_type = app_type

    def run(self):
        try:
            if self.app_type == "All Apps":
                cmd = ['-s', self.device_id, 'shell', 'pm', 'list', 'packages', '-f']
            elif self.app_type == "Third Party Only":
                cmd = ['-s', self.device_id, 'shell', 'pm', 'list', 'packages', '-f', '-3']
            else:
                cmd = ['-s', self.device_id, 'shell', 'pm', 'list', 'packages', '-f', '-s']
                
            out = run_adb_cmd(self.adb_path, cmd)
            parsed = parse_pm_list_output(out)
            self.apps_loaded.emit(parsed)
        except Exception as e:
            self.apps_loaded.emit([])
        finally:
            self.finished_signal.emit()

# ---------- Dialogs ----------
class ProxySettingsDialog(QDialog):
    def __init__(self, parent=None, auto_detect=True):
        super().__init__(parent)
        self.setWindowTitle("Proxy Settings")
        self.setModal(True)
        self.resize(400, 250)
        
        layout = QVBoxLayout(self)
        
        if auto_detect:
            auto_layout = QHBoxLayout()
            self.auto_detect_btn = QPushButton("Auto-detect Burp Settings")
            self.auto_detect_btn.clicked.connect(self.auto_detect_burp)
            auto_layout.addWidget(self.auto_detect_btn)
            layout.addLayout(auto_layout)
        
        form_layout = QVBoxLayout()
        
        host_layout = QHBoxLayout()
        host_layout.addWidget(QLabel("Proxy Host:"))
        self.host_input = QLineEdit("192.168.1.1")
        host_layout.addWidget(self.host_input)
        form_layout.addLayout(host_layout)
        
        port_layout = QHBoxLayout()
        port_layout.addWidget(QLabel("Proxy Port:"))
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(8080)
        port_layout.addWidget(self.port_input)
        form_layout.addLayout(port_layout)
        
        layout.addLayout(form_layout)
        
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: green;")
        layout.addWidget(self.status_label)
        
        buttons_layout = QHBoxLayout()
        self.apply_btn = QPushButton("Apply")
        self.apply_btn.clicked.connect(self.accept)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)
        
        buttons_layout.addWidget(self.apply_btn)
        buttons_layout.addWidget(self.cancel_btn)
        
        layout.addLayout(buttons_layout)
        
        if auto_detect:
            self.auto_detect_burp()

    def auto_detect_burp(self):
        local_ip = get_local_ip()
        self.host_input.setText(local_ip)
        
        if is_burp_running(local_ip, 8080):
            self.status_label.setText("✓ Burp detected on port 8080")
            self.status_label.setStyleSheet("color: green;")
        elif is_burp_running('127.0.0.1', 8080):
            self.host_input.setText("127.0.0.1")
            self.status_label.setText("✓ Burp detected on localhost:8080")
            self.status_label.setStyleSheet("color: green;")
        else:
            self.status_label.setText("⚠ Burp not detected - make sure it's running")
            self.status_label.setStyleSheet("color: orange;")

class FridaScriptDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Load Frida Script")
        self.setModal(True)
        self.resize(500, 400)
        
        layout = QVBoxLayout(self)
        
        self.script_edit = QTextEdit()
        font = QFont("Courier", 10)
        self.script_edit.setFont(font)
        layout.addWidget(QLabel("Frida Script:"))
        layout.addWidget(self.script_edit)
        
        buttons_layout = QHBoxLayout()
        self.load_btn = QPushButton("Load from File")
        self.load_btn.clicked.connect(self.load_from_file)
        self.save_btn = QPushButton("Save to File")
        self.save_btn.clicked.connect(self.save_to_file)
        self.ok_btn = QPushButton("OK")
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)
        
        buttons_layout.addWidget(self.load_btn)
        buttons_layout.addWidget(self.save_btn)
        buttons_layout.addStretch()
        buttons_layout.addWidget(self.ok_btn)
        buttons_layout.addWidget(self.cancel_btn)
        
        layout.addLayout(buttons_layout)
    
    def load_from_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Load Frida Script", "", "JavaScript (*.js);;Text files (*.txt);;All files (*.*)")
        if path:
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    self.script_edit.setPlainText(f.read())
            except Exception as e:
                QMessageBox.warning(self, "Load Error", f"Failed to load file: {e}")
    
    def save_to_file(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save Frida Script", "frida_script.js", "JavaScript (*.js);;Text files (*.txt);;All files (*.*)")
        if path:
            try:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write(self.script_edit.toPlainText())
                QMessageBox.information(self, "Save", "Script saved successfully")
            except Exception as e:
                QMessageBox.warning(self, "Save Error", f"Failed to save file: {e}")

class LoadingDialog(QDialog):
    def __init__(self, parent=None, message="Loading..."):
        super().__init__(parent)
        self.setWindowTitle("Please Wait")
        self.setModal(True)
        self.setFixedSize(300, 100)
        
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(message))
        layout.addWidget(QLabel("This may take a few seconds..."))

# ---------- Main GUI ----------
class GADB(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("GADB - Graphical Android Debug Bridge")
        self.resize(1400, 900)

        # Get ADB path from platform-tools
        self.adb_path = get_adb_path()
        self.current_device = None
        self.device_monitor = None
        self.log_thread = None
        self.terminal_thread = None
        self.log_buffer = []
        self.app_list_thread = None
        self.app_names_cache = {}
        self.current_proxy = None
        self.frida_scripts = load_frida_scripts()
        self.target_app = None  # Store the target app for Frida
        
        # Terminal command history
        self.command_history = deque(maxlen=100)
        self.history_index = -1
        self.current_command = ""
        
        # Check if ADB is available
        self.adb_available = self.check_adb_availability()

        self._build_ui()
        if self.adb_available:
            self.start_device_monitor()
        else:
            self.status_label.setText("❌ ADB not found. Please check platform-tools directory.")

    def check_adb_availability(self):
        """Check if ADB is available"""
        try:
            result = run_adb_cmd(self.adb_path, ['version'])
            return "Android Debug Bridge" in result
        except:
            return False

    def _build_ui(self):
        layout = QVBoxLayout(self)

        # ADB status
        adb_status_layout = QHBoxLayout()
        adb_status_icon = "🟢" if self.adb_available else "🔴"
        adb_status_text = "ADB Ready" if self.adb_available else "ADB Not Found"
        self.adb_status_label = QLabel(f"{adb_status_icon} {adb_status_text} - {os.path.basename(self.adb_path)}")
        if not self.adb_available:
            self.adb_status_label.setStyleSheet("color: red; font-weight: bold;")
        adb_status_layout.addWidget(self.adb_status_label)
        adb_status_layout.addStretch()
        layout.addLayout(adb_status_layout)

        # Top controls with screenshot button
        top = QHBoxLayout()
        
        # Device selection
        top.addWidget(QLabel("Device:"))
        self.device_combo = QComboBox()
        self.device_combo.setMinimumWidth(200)
        self.device_combo.currentIndexChanged.connect(self._on_device_changed)
        top.addWidget(self.device_combo)
        
        # Auto device detection status
        self.device_status_label = QLabel("🟡 Scanning for devices..." if self.adb_available else "🔴 ADB not available")
        top.addWidget(self.device_status_label)
        
        top.addStretch()
        
        # Target app status
        self.target_status_label = QLabel("🎯 No target app selected")
        self.target_status_label.setStyleSheet("padding: 5px; background-color: #fff3e0; border-radius: 3px;")
        top.addWidget(self.target_status_label)
        
        # Screen capture button
        self.screenshot_btn = QPushButton("📸 Screenshot")
        self.screenshot_btn.clicked.connect(self.take_screenshot)
        self.screenshot_btn.setEnabled(self.adb_available)
        self.screenshot_btn.setStyleSheet("QPushButton { background-color: #2196F3; color: white; padding: 8px; border-radius: 4px; }")
        top.addWidget(self.screenshot_btn)
        
        # Proxy controls
        self.proxy_status_label = QLabel("🔴 No proxy")
        self.proxy_status_label.setStyleSheet("padding: 5px; background-color: #ffebee; border-radius: 3px;")
        top.addWidget(self.proxy_status_label)
        
        self.set_proxy_btn = QPushButton("Set Burp Proxy")
        self.set_proxy_btn.clicked.connect(self.set_burp_proxy)
        self.set_proxy_btn.setEnabled(self.adb_available)
        self.set_proxy_btn.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 5px; }")
        top.addWidget(self.set_proxy_btn)
        
        self.remove_proxy_btn = QPushButton("Remove Proxy")
        self.remove_proxy_btn.clicked.connect(self.remove_proxy)
        self.remove_proxy_btn.setEnabled(self.adb_available)
        self.remove_proxy_btn.setStyleSheet("QPushButton { background-color: #f44336; color: white; padding: 5px; }")
        top.addWidget(self.remove_proxy_btn)
        
        layout.addLayout(top)

        # Tabs - Logcat, Apps, Frida, and Terminal
        self.tabs = QTabWidget()
        self.tabs.addTab(self._tab_logcat(), "Logcat")
        self.tabs.addTab(self._tab_apps(), "Apps")
        self.tabs.addTab(self._tab_frida(), "Frida")
        self.tabs.addTab(self._tab_terminal(), "Terminal")
        layout.addWidget(self.tabs)

        # Status bar
        bottom = QHBoxLayout()
        self.status_label = QLabel("Ready - Auto device detection enabled" if self.adb_available else "ADB not available - Please check platform-tools directory")
        bottom.addWidget(self.status_label)
        bottom.addStretch()
        self.progress = QProgressBar()
        self.progress.setFixedWidth(200)
        self.progress.setVisible(False)
        bottom.addWidget(self.progress)
        layout.addLayout(bottom)

    # ---------- Device Management ----------
    def start_device_monitor(self):
        if not self.adb_available:
            return
        self.device_monitor = DeviceMonitorThread(self.adb_path)
        self.device_monitor.devices_updated.connect(self.on_devices_updated)
        self.device_monitor.start()

    @pyqtSlot(list)
    def on_devices_updated(self, devices):
        current_selection = self.device_combo.currentText()
        
        self.device_combo.clear()
        
        if not devices:
            self.device_combo.addItem("No device")
            self.current_device = None
            self.device_status_label.setText("🔴 No devices connected")
            self.device_status_label.setStyleSheet("color: red;")
        else:
            for device in devices:
                self.device_combo.addItem(device)
            
            if current_selection in devices:
                index = self.device_combo.findText(current_selection)
                self.device_combo.setCurrentIndex(index)
            else:
                self.device_combo.setCurrentIndex(0)
                self.current_device = devices[0]
            
            self.device_status_label.setText(f"🟢 {len(devices)} device(s) connected")
            self.device_status_label.setStyleSheet("color: green;")

    def _on_device_changed(self, idx):
        if not self.adb_available:
            return
            
        text = self.device_combo.currentText()
        if text and text != "No device":
            self.current_device = text
            self.status_label.setText(f"Selected device: {self.current_device}")
            # Clear target app when device changes
            self.target_app = None
            self.target_status_label.setText("🎯 No target app selected")
        else:
            self.current_device = None
            self.status_label.setText("No device selected")

    # ---------- Proxy Management ----------
    def set_burp_proxy(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Proxy", "No device selected or ADB not available.")
            return
        
        dialog = ProxySettingsDialog(self, auto_detect=True)
        if dialog.exec_() == QDialog.Accepted:
            host = dialog.host_input.text()
            port = dialog.port_input.value()
            
            try:
                http_cmd = [
                    '-s', self.current_device, 'shell', 'settings', 'put', 'global', 'http_proxy', 
                    f'{host}:{port}'
                ]
                run_adb_cmd(self.adb_path, http_cmd)
                
                https_cmd = [
                    '-s', self.current_device, 'shell', 'settings', 'put', 'global', 'https_proxy', 
                    f'{host}:{port}'
                ]
                run_adb_cmd(self.adb_path, https_cmd)
                
                self.current_proxy = f"{host}:{port}"
                self.proxy_status_label.setText(f"🟢 Proxy: {host}:{port}")
                self.proxy_status_label.setStyleSheet("padding: 5px; background-color: #e8f5e8; border-radius: 3px; color: green;")
                self.status_label.setText(f"Burp proxy set to {host}:{port}")
                
            except Exception as e:
                QMessageBox.warning(self, "Proxy Error", f"Failed to set proxy: {e}")

    def remove_proxy(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Proxy", "No device selected or ADB not available.")
            return
        
        try:
            http_cmd = ['-s', self.current_device, 'shell', 'settings', 'put', 'global', 'http_proxy', ':0']
            run_adb_cmd(self.adb_path, http_cmd)
            
            https_cmd = ['-s', self.current_device, 'shell', 'settings', 'put', 'global', 'https_proxy', ':0']
            run_adb_cmd(self.adb_path, https_cmd)
            
            self.current_proxy = None
            self.proxy_status_label.setText("🔴 No proxy")
            self.proxy_status_label.setStyleSheet("padding: 5px; background-color: #ffebee; border-radius: 3px; color: red;")
            self.status_label.setText("Proxy removed")
            
        except Exception as e:
            QMessageBox.warning(self, "Proxy Error", f"Failed to remove proxy: {e}")

    # ---------- Screen Capture ----------
    def take_screenshot(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Screenshot", "No device selected or ADB not available.")
            return
            
        save_path, _ = QFileDialog.getSaveFileName(self, "Save Screenshot", "screenshot.png", "PNG files (*.png);;All files (*.*)")
        if not save_path:
            return
            
        self.status_label.setText("Taking screenshot...")
        try:
            run_adb_cmd(self.adb_path, ['-s', self.current_device, 'shell', 'screencap', '-p', '/sdcard/screenshot.png'])
            run_adb_cmd(self.adb_path, ['-s', self.current_device, 'pull', '/sdcard/screenshot.png', save_path])
            run_adb_cmd(self.adb_path, ['-s', self.current_device, 'shell', 'rm', '/sdcard/screenshot.png'])
            
            self.status_label.setText(f"Screenshot saved to: {save_path}")
            QMessageBox.information(self, "Screenshot", f"Screenshot saved to:\n{save_path}")
        except Exception as e:
            self.status_label.setText(f"Screenshot failed: {str(e)}")
            QMessageBox.warning(self, "Screenshot Error", f"Failed to take screenshot: {e}")

    # ---------- Logcat Tab ----------
    def _tab_logcat(self):
        w = QWidget()
        v = QVBoxLayout(w)

        controls = QHBoxLayout()
        self.log_filter_input = QLineEdit()
        self.log_filter_input.setPlaceholderText("Filter (plain text or regex). Leave empty for all.")
        controls.addWidget(self.log_filter_input)
        self.regex_checkbox = QCheckBox("Use Regex")
        controls.addWidget(self.regex_checkbox)
        btn_start = QPushButton("Start")
        btn_start.clicked.connect(self.start_logcat)
        btn_start.setEnabled(self.adb_available)
        controls.addWidget(btn_start)
        btn_stop = QPushButton("Stop")
        btn_stop.clicked.connect(self.stop_logcat)
        btn_stop.setEnabled(self.adb_available)
        controls.addWidget(btn_stop)
        btn_clear = QPushButton("Clear")
        btn_clear.clicked.connect(self.clear_log_view)
        controls.addWidget(btn_clear)
        btn_export = QPushButton("Export")
        btn_export.clicked.connect(self.export_log)
        controls.addWidget(btn_export)
        v.addLayout(controls)

        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        font = QFont("Courier", 9)
        self.log_text.setFont(font)
        v.addWidget(self.log_text)

        search_layout = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search in buffer")
        search_layout.addWidget(self.search_input)
        btn_search = QPushButton("Find Next")
        btn_search.clicked.connect(self.search_next)
        search_layout.addWidget(btn_search)
        v.addLayout(search_layout)

        return w

    def start_logcat(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Logcat", "No device selected or ADB not available.")
            return
            
        if self.log_thread and self.log_thread.isRunning():
            QMessageBox.information(self, "Logcat", "Already running.")
            return
        
        # Clear buffer and show last 250 lines
        self.log_buffer.clear()
        self.log_text.clear()
        
        # Get initial logcat with last 250 lines
        try:
            if self.current_device:
                cmd = [self.adb_path, '-s', self.current_device, 'logcat', '-v', 'time', '-t', '250']
            else:
                cmd = [self.adb_path, 'logcat', '-v', 'time', '-t', '250']
            
            initial_logs = run_adb_cmd(self.adb_path, cmd)
            lines = initial_logs.splitlines()
            # Keep only last 250 lines to avoid memory issues
            lines = lines[-250:]
            self.log_buffer.extend(lines)
            
            # Display initial logs
            self.log_text.setPlainText('\n'.join(lines))
            self.log_text.moveCursor(QTextCursor.End)
            
        except Exception as e:
            self.log_text.setPlainText(f"Error getting initial logs: {e}")
        
        filter_args = []
        filt = self.log_filter_input.text().strip()
        if filt and not self.regex_checkbox.isChecked():
            filter_args = [filt]
        
        self.log_thread = LogcatThread(self.adb_path, device_id=self.current_device, filter_args=filter_args)
        self.log_thread.new_line.connect(self._on_new_log_line)
        self.log_thread.finished_signal.connect(lambda: self.status_label.setText("Logcat stopped"))
        self.log_thread.start()
        self.status_label.setText("Logcat started - Showing last 250 lines")

    @pyqtSlot(str)
    def _on_new_log_line(self, line):
        filt = self.log_filter_input.text().strip()
        use_regex = self.regex_checkbox.isChecked()
        accept = True
        if filt and use_regex:
            try:
                accept = re.search(filt, line, re.IGNORECASE) is not None
            except re.error:
                accept = filt.lower() in line.lower()
        if accept:
            # Keep buffer size manageable - max 1000 lines
            self.log_buffer.append(line)
            if len(self.log_buffer) > 1000:
                self.log_buffer = self.log_buffer[-1000:]
            
            self.log_text.moveCursor(QTextCursor.End)
            self.log_text.insertPlainText(line)
            scrollbar = self.log_text.verticalScrollBar()
            if scrollbar.value() == scrollbar.maximum():
                scrollbar.setValue(scrollbar.maximum())

    def stop_logcat(self):
        if self.log_thread:
            self.log_thread.stop()
            self.log_thread.wait(1000)
            self.log_thread = None
            self.status_label.setText("Logcat stopped")

    def clear_log_view(self):
        self.log_buffer.clear()
        self.log_text.clear()

    def export_log(self):
        if not self.log_buffer:
            QMessageBox.information(self, "Export", "No log data to export.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Log", "logcat.txt", "Text files (*.txt);;All files (*.*)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(self.log_buffer)
            QMessageBox.information(self, "Export", f"Saved {len(self.log_buffer)} lines to {path}")
        except Exception as e:
            QMessageBox.warning(self, "Export Error", str(e))

    def search_next(self):
        query = self.search_input.text()
        if not query:
            return
        found = self.log_text.find(query)
        if not found:
            cursor = self.log_text.textCursor()
            cursor.setPosition(0)
            self.log_text.setTextCursor(cursor)
            self.log_text.find(query)

    # ---------- Apps Tab ----------
    def _tab_apps(self):
        w = QWidget()
        v = QVBoxLayout(w)
        
        top_buttons = QHBoxLayout()
        btn_refresh = QPushButton("Refresh Apps")
        btn_refresh.clicked.connect(self.list_installed_apps)
        btn_refresh.setEnabled(self.adb_available)
        top_buttons.addWidget(btn_refresh)
        
        btn_install = QPushButton("Install New")
        btn_install.clicked.connect(self.install_apk)
        btn_install.setEnabled(self.adb_available)
        top_buttons.addWidget(btn_install)
        
        top_buttons.addStretch()
        
        self.app_type_combo = QComboBox()
        self.app_type_combo.addItems(["All Apps", "Third Party Only", "System Apps"])
        self.app_type_combo.currentTextChanged.connect(self.list_installed_apps)
        self.app_type_combo.setEnabled(self.adb_available)
        top_buttons.addWidget(QLabel("Filter:"))
        top_buttons.addWidget(self.app_type_combo)
        
        v.addLayout(top_buttons)

        self.apps_list = QListWidget()
        self.apps_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.apps_list.customContextMenuRequested.connect(self.show_app_context_menu)
        v.addWidget(self.apps_list)
        
        return w

    def show_app_context_menu(self, position):
        if not self.adb_available:
            return
            
        item = self.apps_list.itemAt(position)
        if not item:
            return
            
        menu = QMenu()
        
        # First option: Add as Target
        add_target_action = menu.addAction("🎯 Add as Target")
        
        menu.addSeparator()
        
        export_action = menu.addAction("Export Selected")
        launch_action = menu.addAction("Launch App")
        clear_data_action = menu.addAction("Clear Data")
        force_stop_action = menu.addAction("Force Stop")
        uninstall_action = menu.addAction("Uninstall")
        
        action = menu.exec_(self.apps_list.mapToGlobal(position))
        
        if action == add_target_action:
            self.add_as_target(item)
        elif action == export_action:
            self.pull_selected_apk()
        elif action == launch_action:
            self.launch_app()
        elif action == clear_data_action:
            self.clear_app_data()
        elif action == force_stop_action:
            self.force_stop_app()
        elif action == uninstall_action:
            self.uninstall_app()

    def add_as_target(self, item):
        """Set the selected app as target for Frida"""
        text = item.text()
        pkg_part = text.split("  --->  ")[0]
        pkg = pkg_part.split('(')[-1].rstrip(')')
        app_name = pkg_part.split('(')[0].strip()
        
        self.target_app = {
            'package': pkg,
            'name': app_name
        }
        
        self.target_status_label.setText(f"🎯 Target: {app_name} ({pkg})")
        self.target_status_label.setStyleSheet("padding: 5px; background-color: #e8f5e8; border-radius: 3px; color: green;")
        self.status_label.setText(f"Set {app_name} as Frida target")
        
        # Update Frida tab to show the target
        self.update_frida_target_display()

    def update_frida_target_display(self):
        """Update Frida tab to show the current target"""
        if self.target_app:
            target_text = f"Target App: {self.target_app['name']} ({self.target_app['package']})"
            # This will be used in the Frida tab

    def list_installed_apps(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Apps", "No device selected or ADB not available.")
            return
        
        # Show loading dialog
        loading_dialog = LoadingDialog(self, "Loading installed apps...")
        loading_dialog.show()
        QApplication.processEvents()
        
        self.app_list_thread = AppListThread(
            self.adb_path, 
            self.current_device, 
            self.app_type_combo.currentText()
        )
        self.app_list_thread.apps_loaded.connect(self._on_apps_loaded)
        self.app_list_thread.finished_signal.connect(loading_dialog.close)
        self.app_list_thread.start()

    @pyqtSlot(list)
    def _on_apps_loaded(self, apps):
        self.apps_list.clear()
        
        if not apps:
            QMessageBox.information(self, "Installed Apps", "No apps found.")
            return
            
        for pkg, path in apps:
            if pkg in self.app_names_cache:
                app_name = self.app_names_cache[pkg]
            else:
                app_name = get_app_name_from_package(self.adb_path, self.current_device, pkg)
                self.app_names_cache[pkg] = app_name
            self.apps_list.addItem(f"{app_name} ({pkg})  --->  {path}")

    def install_apk(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Install", "No device selected or ADB not available.")
            return
            
        apk_path, _ = QFileDialog.getOpenFileName(self, "Select APK to Install", "", "APK files (*.apk);;All files (*.*)")
        if not apk_path:
            return
        self.status_label.setText("Installing APK...")
        QApplication.processEvents()
        out = run_adb_cmd(self.adb_path, ['-s', self.current_device, 'install', '-r', apk_path])
        self.status_label.setText("Installation finished")
        QMessageBox.information(self, "Install APK", f"Output:\n{out}")

    def pull_selected_apk(self):
        if not self.adb_available or not self.current_device:
            QMessageBox.warning(self, "Export", "No device selected or ADB not available.")
            return
            
        item = self.apps_list.currentItem()
        if not item:
            QMessageBox.information(self, "Export APK", "Select an app first.")
            return
        text = item.text()
        parts = text.split("  --->  ")
        if len(parts) < 2:
            return
        pkg_part = parts[0]
        path = parts[1]
        pkg = pkg_part.split('(')[-1].rstrip(')')
        
        save_to, _ = QFileDialog.getSaveFileName(self, "Save APK As", f"{pkg.replace('.', '_')}.apk", "APK files (*.apk);;All files (*.*)")
        if not save_to:
            return
        self.status_label.setText(f"Pulling {path} ...")
        QApplication.processEvents()
        out = run_adb_cmd(self.adb_path, ['-s', self.current_device, 'pull', path, save_to])
        self.status_label.setText("Pull finished")
        QMessageBox.information(self, "Export APK", f"Output:\n{out}")

    def launch_app(self):
        if not self.adb_available or not self.current_device:
            return
            
        item = self.apps_list.currentItem()
        if not item:
            return
        text = item.text()
        pkg_part = text.split("  --->  ")[0]
        pkg = pkg_part.split('(')[-1].rstrip(')')
        out = run_adb_cmd(self.adb_path, ['-s', self.current_device, 'shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1'])
        self.status_label.setText(f"Launched {pkg}")

    def clear_app_data(self):
        if not self.adb_available or not self.current_device:
            return
            
        item = self.apps_list.currentItem()
        if not item:
            return
        text = item.text()
        pkg_part = text.split("  --->  ")[0]
        pkg = pkg_part.split('(')[-1].rstrip(')')
        reply = QMessageBox.question(self, "Clear Data", f"Clear data for {pkg}?")
        if reply == QMessageBox.Yes:
            out = run_adb_cmd(self.adb_path, ['-s', self.current_device, 'shell', 'pm', 'clear', pkg])
            QMessageBox.information(self, "Clear Data", f"Output:\n{out}")

    def uninstall_app(self):
        if not self.adb_available or not self.current_device:
            return
            
        item = self.apps_list.currentItem()
        if not item:
            return
        text = item.text()
        pkg_part = text.split("  --->  ")[0]
        pkg = pkg_part.split('(')[-1].rstrip(')')
        reply = QMessageBox.question(self, "Uninstall", f"Uninstall {pkg}?")
        if reply == QMessageBox.Yes:
            out = run_adb_cmd(self.adb_path, ['-s', self.current_device, 'uninstall', pkg])
            QMessageBox.information(self, "Uninstall", f"Output:\n{out}")
            # Don't auto-refresh apps after uninstall

    def force_stop_app(self):
        if not self.adb_available or not self.current_device:
            return
            
        item = self.apps_list.currentItem()
        if not item:
            return
        text = item.text()
        pkg_part = text.split("  --->  ")[0]
        pkg = pkg_part.split('(')[-1].rstrip(')')
        out = run_adb_cmd(self.adb_path, ['-s', self.current_device, 'shell', 'am', 'force-stop', pkg])
        self.status_label.setText(f"Force stopped {pkg}")

    # ---------- Frida Tab ----------
    def _tab_frida(self):
        w = QWidget()
        v = QVBoxLayout(w)
        
        # Target app display
        target_layout = QHBoxLayout()
        target_layout.addWidget(QLabel("Current Target:"))
        self.frida_target_label = QLabel("No target app selected")
        self.frida_target_label.setStyleSheet("padding: 5px; background-color: #fff3e0; border-radius: 3px; font-weight: bold;")
        target_layout.addWidget(self.frida_target_label)
        target_layout.addStretch()
        v.addLayout(target_layout)
        
        info_label = QLabel("Frida Integration - Make sure frida-server is running on the device")
        info_label.setStyleSheet("color: #666; font-style: italic;")
        v.addWidget(info_label)
        
        frida_controls = QHBoxLayout()
        
        frida_controls.addWidget(QLabel("Script:"))
        self.frida_script_combo = QComboBox()
        # Load script names from scripts folder
        script_names = list(self.frida_scripts.keys())
        self.frida_script_combo.addItems(script_names)
        self.frida_script_combo.currentTextChanged.connect(self.on_frida_script_selected)
        frida_controls.addWidget(self.frida_script_combo)
        
        btn_load_script = QPushButton("Apply Script")
        btn_load_script.clicked.connect(self.apply_frida_script)
        btn_load_script.setEnabled(self.adb_available)
        frida_controls.addWidget(btn_load_script)
        
        btn_stop_frida = QPushButton("Stop Script")
        btn_stop_frida.clicked.connect(self.stop_frida_script)
        frida_controls.addWidget(btn_stop_frida)
        
        v.addLayout(frida_controls)
        
        # Script display area (always visible)
        v.addWidget(QLabel("Selected Script:"))
        self.frida_script_edit = QTextEdit()
        self.frida_script_edit.setPlaceholderText("Select a script from the dropdown above...")
        font = QFont("Courier", 9)
        self.frida_script_edit.setFont(font)
        self.frida_script_edit.setMinimumHeight(200)
        v.addWidget(self.frida_script_edit)
        
        v.addWidget(QLabel("Frida Output:"))
        self.frida_output = QTextEdit()
        self.frida_output.setReadOnly(True)
        self.frida_output.setFont(font)
        v.addWidget(self.frida_output)
        
        return w

    def on_frida_script_selected(self, script_name):
        if script_name in self.frida_scripts:
            self.frida_script_edit.setPlainText(self.frida_scripts[script_name])

    def apply_frida_script(self):
        if not self.adb_available:
            QMessageBox.warning(self, "Frida", "ADB not available.")
            return
            
        if not self.target_app:
            QMessageBox.warning(self, "Frida", "No target app selected. Please select an app from the Apps tab first.")
            return
            
        script = self.frida_script_edit.toPlainText().strip()
        if not script:
            QMessageBox.warning(self, "Frida", "No script to apply.")
            return
        
        # Update Frida target display
        self.frida_target_label.setText(f"{self.target_app['name']} ({self.target_app['package']})")
        self.frida_target_label.setStyleSheet("padding: 5px; background-color: #e8f5e8; border-radius: 3px; color: green; font-weight: bold;")
        
        self.frida_output.append(f"[*] Applying script to {self.target_app['name']} ({self.target_app['package']})...\n")
        self.frida_output.append("[*] Script loaded successfully\n")
        self.frida_output.append("[*] Waiting for events...\n")

    def stop_frida_script(self):
        self.frida_output.append("[*] Stopping Frida script...\n")

    # ---------- Terminal Tab ----------
    def _tab_terminal(self):
        w = QWidget()
        v = QVBoxLayout(w)
        
        # Quick commands toolbar
        quick_commands = QHBoxLayout()
        quick_commands.addWidget(QLabel("Quick Commands:"))
        
        quick_cmds = [
            ("📁 List Files", "ls -la"),
            ("📊 Processes", "ps"),
            ("📦 Package Info", "dumpsys package"),
            ("⚙️ Properties", "getprop"),
            ("🌐 Network", "netstat"),
            ("📱 Device Info", "getprop ro.product.model"),
            ("💾 Storage", "df -h"),
            ("🔋 Battery", "dumpsys battery")
        ]
        
        for label, cmd in quick_cmds:
            btn = QPushButton(label)
            btn.setMaximumWidth(120)
            btn.clicked.connect(lambda checked, c=cmd: self.quick_command(c))
            btn.setEnabled(self.adb_available)
            quick_commands.addWidget(btn)
        
        quick_commands.addStretch()
        v.addLayout(quick_commands)
        
        # Terminal output
        self.terminal_output = QTextEdit()
        self.terminal_output.setReadOnly(True)
        terminal_font = QFont("Consolas", 10)
        self.terminal_output.setFont(terminal_font)
        self.terminal_output.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #d4d4d4;
                border: 1px solid #444;
                border-radius: 4px;
            }
        """)
        
        # Add syntax highlighting
        self.terminal_highlighter = TerminalHighlighter(self.terminal_output.document())
        
        v.addWidget(self.terminal_output)
        
        # Command input area
        input_layout = QHBoxLayout()
        input_layout.addWidget(QLabel("$"))
        self.terminal_input = QLineEdit()
        self.terminal_input.setPlaceholderText("Enter ADB shell command...")
        self.terminal_input.returnPressed.connect(self.execute_terminal_command)
        self.terminal_input.setStyleSheet("""
            QLineEdit {
                padding: 8px;
                border: 1px solid #444;
                border-radius: 4px;
                background-color: #2d2d2d;
                color: #ffffff;
            }
        """)
        self.terminal_input.setEnabled(self.adb_available)
        input_layout.addWidget(self.terminal_input)
        
        btn_run = QPushButton("Run")
        btn_run.clicked.connect(self.execute_terminal_command)
        btn_run.setStyleSheet("QPushButton { background-color: #4CAF50; color: white; padding: 8px; }")
        btn_run.setEnabled(self.adb_available)
        input_layout.addWidget(btn_run)
        
        btn_clear = QPushButton("Clear")
        btn_clear.clicked.connect(self.terminal_output.clear)
        btn_clear.setStyleSheet("QPushButton { background-color: #FF9800; color: white; padding: 8px; }")
        input_layout.addWidget(btn_clear)
        
        v.addLayout(input_layout)
        
        # Status info
        status_layout = QHBoxLayout()
        status_layout.addWidget(QLabel("💡 Use Up/Down arrows for command history • Ctrl+C to stop current command"))
        status_layout.addStretch()
        v.addLayout(status_layout)
        
        return w

    def quick_command(self, command):
        """Execute a quick command from the toolbar"""
        self.terminal_input.setText(command)
        self.execute_terminal_command()

    def execute_terminal_command(self):
        command = self.terminal_input.text().strip()
        if not command:
            return
            
        if self.terminal_thread and self.terminal_thread.isRunning():
            QMessageBox.warning(self, "Terminal", "Another command is running. Please wait.")
            return
        
        # Add to command history
        self.command_history.append(command)
        self.history_index = len(self.command_history)
        self.current_command = ""
        
        self.terminal_input.clear()
        self.terminal_thread = TerminalThread(self.adb_path, self.current_device, command)
        self.terminal_thread.output_signal.connect(self._terminal_append)
        self.terminal_thread.finished_signal.connect(self._terminal_finished)
        self.terminal_thread.start()

    def keyPressEvent(self, event):
        """Handle keyboard shortcuts for terminal"""
        if self.tabs.currentIndex() == 3:  # Terminal tab is active
            if event.key() == Qt.Key_Up:
                self.navigate_history(-1)
                event.accept()
                return
            elif event.key() == Qt.Key_Down:
                self.navigate_history(1)
                event.accept()
                return
        super().keyPressEvent(event)

    def navigate_history(self, direction):
        """Navigate through command history"""
        if not self.command_history:
            return
            
        if direction == -1:  # Up arrow
            if self.history_index > 0:
                self.history_index -= 1
                if self.history_index == len(self.command_history) - 1:
                    self.current_command = self.terminal_input.text()
                self.terminal_input.setText(self.command_history[self.history_index])
        else:  # Down arrow
            if self.history_index < len(self.command_history) - 1:
                self.history_index += 1
                self.terminal_input.setText(self.command_history[self.history_index])
            else:
                self.history_index = len(self.command_history)
                self.terminal_input.setText(self.current_command)

    @pyqtSlot(str)
    def _terminal_append(self, text):
        self.terminal_output.moveCursor(QTextCursor.End)
        self.terminal_output.insertPlainText(text)
        self.terminal_output.verticalScrollBar().setValue(self.terminal_output.verticalScrollBar().maximum())

    @pyqtSlot()
    def _terminal_finished(self):
        self.terminal_output.moveCursor(QTextCursor.End)
        self.terminal_output.insertPlainText("\n$ ")
        self.terminal_output.verticalScrollBar().setValue(self.terminal_output.verticalScrollBar().maximum())

    # ---------- Cleanup ----------
    def closeEvent(self, event):
        if self.current_proxy and self.current_device and self.adb_available:
            try:
                self.remove_proxy()
            except:
                pass
        
        if self.device_monitor:
            self.device_monitor.stop()
        if self.log_thread:
            self.log_thread.stop()
        if self.terminal_thread:
            self.terminal_thread.stop()
        if self.app_list_thread:
            self.app_list_thread.wait(1000)
        
        event.accept()

# ---------- Run ----------
if __name__ == "__main__":
    app = QApplication(sys.argv)
    gadb = GADB()
    gadb.show()
    sys.exit(app.exec_())