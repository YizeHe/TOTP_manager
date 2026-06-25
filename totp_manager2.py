import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import json
import os
import time
import hmac
import base64
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import struct

# ===================== 全局常量（升级0.2，兼容0.1） =====================
APP_DATA_DIR = os.path.join(os.environ["APPDATA"], "keylibs_data")
JSON_STORE_PATH = os.path.join(APP_DATA_DIR, "keylibs.json")
LIB_FILE_SUFFIX = ".keylibs"
AES_BLOCK_SIZE = 128
VERSION_TAG = "[keylibs.version 0.2]"
OLD_VERSION_TAG = "[keylibs.version 0.1]"

# 初始化AppData目录
os.makedirs(APP_DATA_DIR, exist_ok=True)

# ===================== AES 加解密工具 =====================
def get_aes_key_from_pass(password: str) -> bytes:
    """密码转SHA256作为AES-256密钥"""
    return hashlib.sha256(password.encode("utf-8")).digest()

def aes_encrypt(plain_data: bytes, key: bytes) -> bytes:
    backend = default_backend()
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(AES_BLOCK_SIZE).padder()
    padded = padder.update(plain_data) + padder.finalize()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return iv + ciphertext

def aes_decrypt(enc_data: bytes, key: bytes) -> bytes:
    backend = default_backend()
    iv = enc_data[:16]
    ciphertext = enc_data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(AES_BLOCK_SIZE).unpadder()
    plain_padded = decryptor.update(ciphertext) + decryptor.finalize()
    return unpadder.update(plain_padded) + unpadder.finalize()

# ===================== TOTP 算法 =====================
def get_6digit_code(secret: str) -> str:
    try:
        key = base64.b32decode(secret, casefold=True)
    except Exception:
        return "无效密钥"
    counter = int(time.time()) // 30
    message = counter.to_bytes(8, byteorder="big")
    hmac_result = hmac.new(key, message, hashlib.sha1).digest()
    offset = hmac_result[-1] & 15
    code_int = (int.from_bytes(hmac_result[offset:offset+4], byteorder="big") & 0x7FFFFFFF) % 1000000
    return f"{code_int:06d}"

def get_totp_remain() -> int:
    """获取当前30秒周期剩余秒数"""
    return 30 - (int(time.time()) % 30)

# ===================== 持久化JSON存储读写 =====================
def load_saved_lib_paths() -> list:
    if not os.path.exists(JSON_STORE_PATH):
        return []
    try:
        with open(JSON_STORE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def save_lib_paths(path_list: list):
    with open(JSON_STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(path_list, f, ensure_ascii=False, indent=2)

# ===================== .keylibs 文件解析/生成（向下兼容0.1） =====================
def parse_lib_text(text: str) -> dict:
    lines = text.strip().splitlines()
    data = {}
    if not lines:
        raise ValueError("文件内容为空")
    head = lines[0].strip()
    # 兼容 v0.1 和 v0.2
    if head not in (VERSION_TAG, OLD_VERSION_TAG):
        raise ValueError("文件版本标识不匹配，不是合法keylibs文件")
    for line in lines[1:]:
        line = line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip()
    return data

def build_lib_text(kv_dict: dict) -> str:
    # 新建/保存统一输出新版本0.2头部
    lines = [VERSION_TAG]
    for k, v in kv_dict.items():
        lines.append(f"{k}={v}")
    return "\n".join(lines)

def load_keylib_file(file_path: str, password: str) -> dict:
    with open(file_path, "rb") as f:
        enc_bin = f.read()
    aes_key = get_aes_key_from_pass(password)
    plain_bin = aes_decrypt(enc_bin, aes_key)
    text = plain_bin.decode("utf-8")
    return parse_lib_text(text)

def create_new_keylib(file_path: str, lib_kv: dict, password: str):
    text = build_lib_text(lib_kv)
    plain_bin = text.encode("utf-8")
    aes_key = get_aes_key_from_pass(password)
    enc_bin = aes_encrypt(plain_bin, aes_key)
    with open(file_path, "wb") as f:
        f.write(enc_bin)

# ===================== GUI 主窗口类 =====================
class KeyLibGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("TOTP Keylib 管理器 v0.2")
        self.root.geometry("920x680")

        # 数据存储
        self.lib_path_list = load_saved_lib_paths()  # 持久化路径列表
        self.lib_cache = {}  # {文件路径: {name:secret}} 解密后的密钥库缓存
        self.lib_pwd_cache = {}  # 缓存每个库的密码，编辑不用重复输入
        self.selected_lib_path = None
        self.totp_refresh_thread = None
        self.gui_running = True

        self.build_widgets()
        self.auto_scan_current_dir()
        self.load_all_saved_libs()
        self.start_totp_refresh_loop()

    def build_widgets(self):
        # 顶部操作栏
        top_frame = ttk.Frame(self.root)
        top_frame.pack(fill="x", padx=8, pady=4)
        ttk.Button(top_frame, text="添加库文件", command=self.select_lib_file).pack(side="left", padx=2)
        ttk.Button(top_frame, text="新建加密Keylib", command=self.create_new_lib_dialog).pack(side="left", padx=2)
        # 新增：修改选中库按钮
        self.edit_btn = ttk.Button(top_frame, text="修改选中库", command=self.edit_selected_lib, state="disabled")
        self.edit_btn.pack(side="left", padx=2)
        self.uninstall_btn = ttk.Button(top_frame, text="卸载选中库", command=self.uninstall_selected_lib, state="disabled")
        self.uninstall_btn.pack(side="left", padx=2)

        # 左右分割面板
        pane = ttk.PanedWindow(self.root, orient="horizontal")
        pane.pack(fill="both", expand=True, padx=8, pady=4)

        # 左侧：库文件列表
        left_frame = ttk.Frame(pane, width=280)
        pane.add(left_frame, weight=1)
        ttk.Label(left_frame, text="已加载密钥库列表").pack(anchor="w")
        self.lib_listbox = tk.Listbox(left_frame)
        self.lib_listbox.pack(fill="both", expand=True)
        self.lib_listbox.bind("<<ListboxSelect>>", self.on_lib_select)

        # 右侧：TOTP展示区域
        right_frame = ttk.Frame(pane)
        pane.add(right_frame, weight=3)
        ttk.Label(right_frame, text="TOTP 密钥列表 & 验证码").pack(anchor="w")
        self.totp_text = scrolledtext.ScrolledText(right_frame)
        self.totp_text.pack(fill="both", expand=True)

        # 底部状态栏
        bottom_frame = ttk.Frame(self.root)
        bottom_frame.pack(fill="x", padx=8, pady=4)
        self.status_label = ttk.Label(bottom_frame, text="就绪")
        self.status_label.pack(side="left")
        self.countdown_label = ttk.Label(bottom_frame, text="剩余: --s")
        self.countdown_label.pack(side="right")

    def auto_scan_current_dir(self):
        """自动扫描当前工作目录 *.keylibs"""
        cwd = os.getcwd()
        all_files = os.listdir(cwd)
        scan_paths = []
        for f in all_files:
            if f.endswith(LIB_FILE_SUFFIX):
                full_path = os.path.abspath(os.path.join(cwd, f))
                scan_paths.append(full_path)
        if len(scan_paths) == 0:
            return
        # 合并去重
        for p in scan_paths:
            if p not in self.lib_path_list:
                self.lib_path_list.append(p)
        save_lib_paths(self.lib_path_list)
        self.refresh_lib_list_ui()

    def load_all_saved_libs(self):
        """加载所有保存路径的库文件（弹窗输入密码解密）"""
        for path in self.lib_path_list:
            if not os.path.exists(path):
                continue
            if path in self.lib_cache:
                continue
            self.ask_decrypt_lib(path)
        self.refresh_lib_list_ui()

    def refresh_lib_list_ui(self):
        self.lib_listbox.delete(0, tk.END)
        for p in self.lib_path_list:
            display_name = os.path.basename(p)
            self.lib_listbox.insert(tk.END, display_name)

    def select_lib_file(self):
        """手动选择 .keylibs 文件添加"""
        path = filedialog.askopenfilename(
            title="选择 .keylibs 密钥库文件",
            filetypes=[("KeyLib 文件", "*.keylibs"), ("所有文件", "*.*")]
        )
        if not path:
            return
        if path in self.lib_path_list:
            messagebox.showinfo("提示", "该库已存在列表中")
            return
        self.lib_path_list.append(path)
        save_lib_paths(self.lib_path_list)
        self.ask_decrypt_lib(path)
        self.refresh_lib_list_ui()

    def ask_decrypt_lib(self, file_path):
        """弹窗输入密码解密库"""
        popup = tk.Toplevel(self.root)
        popup.title(f"解密 {os.path.basename(file_path)}")
        popup.geometry("320x120")
        popup.transient(self.root)
        popup.grab_set()

        ttk.Label(popup, text="输入库加密密码：").pack(pady=4)
        pwd_var = tk.StringVar()
        pwd_entry = ttk.Entry(popup, textvariable=pwd_var, show="*")
        pwd_entry.pack(fill="x", padx=10)

        def confirm():
            pwd = pwd_var.get()
            popup.destroy()
            try:
                kv_data = load_keylib_file(file_path, pwd)
                self.lib_cache[file_path] = kv_data
                self.lib_pwd_cache[file_path] = pwd
                self.set_status(f"成功加载: {os.path.basename(file_path)}")
            except Exception as e:
                messagebox.showerror("解密失败", f"密码错误或文件损坏\n{e}")
                # 解密失败移除记录
                if file_path in self.lib_path_list:
                    self.lib_path_list.remove(file_path)
                    save_lib_paths(self.lib_path_list)
                    self.refresh_lib_list_ui()

        ttk.Button(popup, text="确认解密", command=confirm).pack(pady=6)
        pwd_entry.focus()

    def on_lib_select(self, event):
        sel_idx = self.lib_listbox.curselection()
        if not sel_idx:
            self.selected_lib_path = None
            self.uninstall_btn.config(state="disabled")
            self.edit_btn.config(state="disabled")
            self.render_totp_list()
            return
        idx = sel_idx[0]
        lib_name = self.lib_listbox.get(idx)
        # 匹配完整路径
        full_path = None
        for p in self.lib_path_list:
            if os.path.basename(p) == lib_name:
                full_path = p
                break
        self.selected_lib_path = full_path
        self.uninstall_btn.config(state="normal")
        self.edit_btn.config(state="normal")
        self.render_totp_list()

    def uninstall_selected_lib(self):
        """卸载：仅移除JSON记录，不删除本地文件"""
        if not self.selected_lib_path:
            return
        if messagebox.askyesno("确认卸载", f"确定移除 {os.path.basename(self.selected_lib_path)}？\n本地文件不会删除"):
            if self.selected_lib_path in self.lib_path_list:
                self.lib_path_list.remove(self.selected_lib_path)
                save_lib_paths(self.lib_path_list)
            if self.selected_lib_path in self.lib_cache:
                del self.lib_cache[self.selected_lib_path]
            if self.selected_lib_path in self.lib_pwd_cache:
                del self.lib_pwd_cache[self.selected_lib_path]
            self.selected_lib_path = None
            self.uninstall_btn.config(state="disabled")
            self.edit_btn.config(state="disabled")
            self.refresh_lib_list_ui()
            self.render_totp_list()
            self.set_status("已卸载选中密钥库")

    # ===================== 新增：编辑选中库功能 =====================
    def edit_selected_lib(self):
        lib_path = self.selected_lib_path
        if not lib_path or lib_path not in self.lib_cache:
            return
        old_kv = self.lib_cache[lib_path]
        pwd = self.lib_pwd_cache[lib_path]

        win = tk.Toplevel(self.root)
        win.title(f"编辑密钥库 - {os.path.basename(lib_path)}")
        win.geometry("460x400")
        win.transient(self.root)
        win.grab_set()

        ttk.Label(win, text="编辑键值对（一行一个：名称=Base32密钥）").pack(anchor="w", padx=8, pady=4)
        edit_text = scrolledtext.ScrolledText(win, height=12)
        edit_text.pack(fill="both", expand=True, padx=8)
        # 填充原有内容
        old_lines = []
        for k, v in old_kv.items():
            old_lines.append(f"{k}={v}")
        edit_text.insert("1.0", "\n".join(old_lines))

        def save_change():
            content = edit_text.get("1.0", tk.END).strip()
            if not content:
                messagebox.showwarning("空内容", "不能清空所有密钥")
                return
            try:
                new_kv = {}
                for line in content.splitlines():
                    ln = line.strip()
                    if ln and "=" in ln:
                        k, v = ln.split("=", 1)
                        new_kv[k.strip()] = v.strip()
                # 重新加密覆盖原文件，自动升级为v0.2格式
                create_new_keylib(lib_path, new_kv, pwd)
                # 更新缓存
                self.lib_cache[lib_path] = new_kv
                messagebox.showinfo("保存成功", "文件已更新，自动升级为v0.2格式")
                win.destroy()
                self.render_totp_list()
            except Exception as e:
                messagebox.showerror("保存失败", str(e))

        ttk.Button(win, text="保存修改并覆盖文件", command=save_change).pack(pady=6)

    def render_totp_list(self):
        self.totp_text.delete("1.0", tk.END)
        if not self.selected_lib_path or self.selected_lib_path not in self.lib_cache:
            self.totp_text.insert(tk.END, "左侧选择密钥库查看TOTP验证码")
            return
        kv_data = self.lib_cache[self.selected_lib_path]
        self.totp_text.insert(tk.END, f"===== {os.path.basename(self.selected_lib_path)} =====\n\n")
        for name, secret in kv_data.items():
            code = get_6digit_code(secret)
            rem = get_totp_remain()
            line = f"【{name}】\n密钥: {secret}\nTOTP: {code} | 剩余{rem}秒\n"
            line += "----------------------------------------\n"
            self.totp_text.insert(tk.END, line)

    def copy_all_totp(self):
        txt = self.totp_text.get("1.0", tk.END)
        self.root.clipboard_clear()
        self.root.clipboard_append(txt)
        self.set_status("已复制全部TOTP信息到剪贴板")

    def start_totp_refresh_loop(self):
        """独立线程刷新倒计时与TOTP"""
        def loop():
            while self.gui_running:
                try:
                    rem = get_totp_remain()
                    self.root.after(0, lambda: self.countdown_label.config(text=f"剩余: {rem}s"))
                    self.root.after(0, self.render_totp_list)
                except Exception:
                    pass
                time.sleep(1)
        self.totp_refresh_thread = threading.Thread(target=loop, daemon=True)
        self.totp_refresh_thread.start()

    def set_status(self, msg):
        self.root.after(0, lambda: self.status_label.config(text=msg))

    def create_new_lib_dialog(self):
        """新建加密 .keylibs 文件弹窗"""
        win = tk.Toplevel(self.root)
        win.title("新建 Keylib 加密文件 v0.2")
        win.geometry("450x380")
        win.transient(self.root)
        win.grab_set()

        # 保存路径
        ttk.Label(win, text="保存文件路径:").pack(anchor="w", padx=8)
        path_frame = ttk.Frame(win)
        path_frame.pack(fill="x", padx=8)
        path_var = tk.StringVar()
        ttk.Entry(path_frame, textvariable=path_var).pack(side="left", fill="x", expand=True)
        def pick_save_path():
            p = filedialog.asksaveasfilename(
                defaultextension=LIB_FILE_SUFFIX,
                filetypes=[("KeyLib 文件", "*.keylibs")]
            )
            if p:
                path_var.set(p)
        ttk.Button(path_frame, text="选择", command=pick_save_path).pack(side="right")

        # 加密密码
        ttk.Label(win, text="设置加密密码:").pack(anchor="w", padx=8, pady=4)
        pwd_var = tk.StringVar()
        ttk.Entry(win, textvariable=pwd_var, show="*").pack(fill="x", padx=8)

        # 密钥输入区
        ttk.Label(win, text="密钥列表（格式：名称=base32密钥，一行一条）:").pack(anchor="w", padx=8, pady=4)
        text_area = scrolledtext.ScrolledText(win, height=10)
        text_area.pack(fill="both", expand=True, padx=8)
        text_area.insert("1.0", "google=你的base32密钥\ngithub=你的base32密钥")

        def create_file():
            save_path = path_var.get().strip()
            pwd = pwd_var.get().strip()
            content = text_area.get("1.0", tk.END).strip()
            if not save_path or not pwd or not content:
                messagebox.showwarning("缺少参数", "路径、密码、密钥内容不能为空")
                return
            try:
                lines = content.splitlines()
                kv = {}
                for line in lines:
                    line = line.strip()
                    if line and "=" in line:
                        k, v = line.split("=",1)
                        kv[k.strip()] = v.strip()
                create_new_keylib(save_path, kv, pwd)
                messagebox.showinfo("完成", f"已创建 v0.2 加密文件：{save_path}")
                # 自动加入列表
                if save_path not in self.lib_path_list:
                    self.lib_path_list.append(save_path)
                    save_lib_paths(self.lib_path_list)
                    self.ask_decrypt_lib(save_path)
                    self.refresh_lib_list_ui()
                win.destroy()
            except Exception as e:
                messagebox.showerror("创建失败", str(e))

        ttk.Button(win, text="生成加密Keylib(v0.2)", command=create_file).pack(pady=6)

# ===================== 独立GUI线程启动入口 =====================
def gui_thread_entry():
    root = tk.Tk()
    app = KeyLibGUI(root)
    def on_close():
        app.gui_running = False
        root.destroy()
    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()

if __name__ == "__main__":
    # GUI跑独立线程，避免阻塞主逻辑
    gui_t = threading.Thread(target=gui_thread_entry, daemon=True)
    gui_t.start()
    # 保持主线程存活
    while True:
        time.sleep(1)