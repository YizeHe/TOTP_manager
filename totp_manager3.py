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

# ===================== 全局常量 v0.3 =====================
APP_DATA_DIR = os.path.join(os.environ["APPDATA"], "keylibs_data")
JSON_STORE_PATH = os.path.join(APP_DATA_DIR, "keylibs.json")
LIB_FILE_SUFFIX = ".keylibs"
INI_SUFFIX = ".ini"
AES_BLOCK_SIZE = 128
VERSION_TAG = "[keylibs.version 0.3]"
OLD_V2_TAG = "[keylibs.version 0.2]"
OLD_V1_TAG = "[keylibs.version 0.1]"
ALL_VERSIONS = (VERSION_TAG, OLD_V2_TAG, OLD_V1_TAG)

os.makedirs(APP_DATA_DIR, exist_ok=True)

# ===================== AES 加解密 =====================
def get_aes_key_from_pass(password: str) -> bytes:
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
    return 30 - (int(time.time()) % 30)

# ===================== JSON 持久化读写 =====================
def load_saved_lib_paths() -> list:
    if not os.path.exists(JSON_STORE_PATH):
        return []
    try:
        with open(JSON_STORE_PATH, "r", encoding="utf-8") as f:
            raw = json.load(f)
        # 统一转绝对路径并去重
        unique = list({os.path.abspath(p): None for p in raw}.keys())
        return unique
    except Exception:
        return []

def save_lib_paths(path_list: list):
    abs_list = list({os.path.abspath(p): None for p in path_list}.keys())
    with open(JSON_STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(abs_list, f, ensure_ascii=False, indent=2)

# ===================== Keylib 文件解析生成（全版本兼容） =====================
def parse_lib_text(text: str) -> dict:
    lines = text.strip().splitlines()
    data = {}
    if not lines:
        raise ValueError("文件内容为空")
    head = lines[0].strip()
    if head not in ALL_VERSIONS:
        raise ValueError("非法keylibs文件，版本标识不匹配")
    for line in lines[1:]:
        line = line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip()
    return data

def build_lib_text(kv_dict: dict) -> str:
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

# ===================== INI 明文导入导出工具 =====================
def export_kv_to_ini(save_path: str, kv: dict):
    lines = ["[TOTP_KEYS]"]
    for k, v in kv.items():
        lines.append(f"{k}={v}")
    content = "\n".join(lines)
    with open(save_path, "w", encoding="utf-8") as f:
        f.write(content)

def load_ini_to_kv(file_path: str) -> dict:
    kv = {}
    with open(file_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    in_section = False
    for line in lines:
        ln = line.strip()
        if ln.startswith("[") and ln.endswith("]"):
            in_section = True
            continue
        if not in_section or not ln or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        kv[k.strip()] = v.strip()
    if not kv:
        raise ValueError("INI文件未读取到任何密钥")
    return kv

# ===================== GUI主类 v0.3 =====================
class KeyLibGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("TOTP Keylib Manager v0.3")
        self.root.geometry("950x700")

        # 数据
        self.lib_path_list = load_saved_lib_paths()
        self.lib_cache = {}       # path: {key:secret}
        self.lib_pwd_cache = {}   # path: password
        self.selected_lib_path = None
        self.totp_refresh_thread = None
        self.gui_running = True

        self.build_widgets()
        self.merge_scan_and_json_paths() # 合并目录扫描+JSON，自动去重
        self.load_all_valid_libs()
        self.refresh_lib_list_ui()
        self.start_totp_refresh_loop()

    def build_widgets(self):
        top_frame = ttk.Frame(self.root)
        top_frame.pack(fill="x", padx=8, pady=4)

        ttk.Button(top_frame, text="添加加密库文件", command=self.select_lib_file).pack(side="left", padx=2)
        ttk.Button(top_frame, text="新建加密Keylib", command=self.create_new_lib_dialog).pack(side="left", padx=2)
        self.edit_btn = ttk.Button(top_frame, text="修改选中库", command=self.edit_selected_lib, state="disabled")
        self.edit_btn.pack(side="left", padx=2)
        self.uninstall_btn = ttk.Button(top_frame, text="卸载选中库", command=self.uninstall_selected_lib, state="disabled")
        self.uninstall_btn.pack(side="left", padx=2)
        self.export_ini_btn = ttk.Button(top_frame, text="导出明文INI", command=self.export_selected_to_ini, state="disabled")
        self.export_ini_btn.pack(side="left", padx=2)
        ttk.Button(top_frame, text="导入明文INI", command=self.import_plain_ini).pack(side="left", padx=2)

        pane = ttk.PanedWindow(self.root, orient="horizontal")
        pane.pack(fill="both", expand=True, padx=8, pady=4)

        left_frame = ttk.Frame(pane, width=280)
        pane.add(left_frame, weight=1)
        ttk.Label(left_frame, text="已加载密钥库列表").pack(anchor="w")
        self.lib_listbox = tk.Listbox(left_frame)
        self.lib_listbox.pack(fill="both", expand=True)
        self.lib_listbox.bind("<<ListboxSelect>>", self.on_lib_select)

        right_frame = ttk.Frame(pane)
        pane.add(right_frame, weight=3)
        ttk.Label(right_frame, text="TOTP 密钥列表 & 6位验证码").pack(anchor="w")
        self.totp_text = scrolledtext.ScrolledText(right_frame)
        self.totp_text.pack(fill="both", expand=True)

        bottom_frame = ttk.Frame(self.root)
        bottom_frame.pack(fill="x", padx=8, pady=4)
        self.status_label = ttk.Label(bottom_frame, text="就绪")
        self.status_label.pack(side="left")
        self.countdown_label = ttk.Label(bottom_frame, text="剩余: --s")
        self.countdown_label.pack(side="right")

    def merge_scan_and_json_paths(self):
        """扫描当前目录*.keylibs，和JSON路径合并并全局去重，解决重复加载"""
        cwd = os.path.abspath(os.getcwd())
        scan_paths = []
        for f in os.listdir(cwd):
            if f.endswith(LIB_FILE_SUFFIX):
                full_p = os.path.abspath(os.path.join(cwd, f))
                scan_paths.append(full_p)
        # 合并两个列表，自动去重
        all_total = self.lib_path_list + scan_paths
        unique_paths = list({p: None for p in all_total}.keys())
        self.lib_path_list = unique_paths
        save_lib_paths(self.lib_path_list)

    def load_all_valid_libs(self):
        """加载所有存在的库文件，不存在自动剔除"""
        valid_list = []
        for p in self.lib_path_list:
            if os.path.exists(p):
                valid_list.append(p)
                if p not in self.lib_cache:
                    self.ask_decrypt_lib(p)
        self.lib_path_list = valid_list
        save_lib_paths(self.lib_path_list)

    def refresh_lib_list_ui(self):
        self.lib_listbox.delete(0, tk.END)
        for p in self.lib_path_list:
            self.lib_listbox.insert(tk.END, os.path.basename(p))

    def select_lib_file(self):
        path = filedialog.askopenfilename(
            title="选择 .keylibs 加密密钥库",
            filetypes=[("加密密钥库", "*.keylibs"), ("所有文件", "*.*")]
        )
        if not path:
            return
        abs_p = os.path.abspath(path)
        if abs_p in self.lib_path_list:
            messagebox.showinfo("提示", "该库已在列表中，无需重复添加")
            return
        self.lib_path_list.append(abs_p)
        save_lib_paths(self.lib_path_list)
        self.ask_decrypt_lib(abs_p)
        self.refresh_lib_list_ui()

    def ask_decrypt_lib(self, file_path):
        popup = tk.Toplevel(self.root)
        popup.title(f"解密 {os.path.basename(file_path)}")
        popup.geometry("320x120")
        popup.transient(self.root)
        popup.grab_set()

        ttk.Label(popup, text="输入加密密码：").pack(pady=4)
        pwd_var = tk.StringVar()
        entry = ttk.Entry(popup, textvariable=pwd_var, show="*")
        entry.pack(fill="x", padx=10)

        def confirm():
            pwd = pwd_var.get()
            popup.destroy()
            try:
                kv = load_keylib_file(file_path, pwd)
                self.lib_cache[file_path] = kv
                self.lib_pwd_cache[file_path] = pwd
                self.set_status(f"加载成功：{os.path.basename(file_path)}")
            except Exception as e:
                messagebox.showerror("解密失败", f"密码错误或文件损坏：{str(e)}")
                if file_path in self.lib_path_list:
                    self.lib_path_list.remove(file_path)
                    save_lib_paths(self.lib_path_list)
                    self.refresh_lib_list_ui()
        ttk.Button(popup, text="确认解密", command=confirm).pack(pady=6)
        entry.focus()

    def on_lib_select(self, event):
        sel = self.lib_listbox.curselection()
        if not sel:
            self.selected_lib_path = None
            self.edit_btn.config(state="disabled")
            self.uninstall_btn.config(state="disabled")
            self.export_ini_btn.config(state="disabled")
            self.render_totp_list()
            return
        idx = sel[0]
        fname = self.lib_listbox.get(idx)
        full_p = None
        for p in self.lib_path_list:
            if os.path.basename(p) == fname:
                full_p = p
                break
        self.selected_lib_path = full_p
        self.edit_btn.config(state="normal")
        self.uninstall_btn.config(state="normal")
        self.export_ini_btn.config(state="normal")
        self.render_totp_list()

    def uninstall_selected_lib(self):
        p = self.selected_lib_path
        if not p:
            return
        if messagebox.askyesno("确认卸载", f"仅从列表移除，不会删除本地文件：\n{os.path.basename(p)}"):
            if p in self.lib_path_list:
                self.lib_path_list.remove(p)
                save_lib_paths(self.lib_path_list)
            if p in self.lib_cache:
                del self.lib_cache[p]
            if p in self.lib_pwd_cache:
                del self.lib_pwd_cache[p]
            self.selected_lib_path = None
            self.edit_btn.config(state="disabled")
            self.uninstall_btn.config(state="disabled")
            self.export_ini_btn.config(state="disabled")
            self.refresh_lib_list_ui()
            self.render_totp_list()
            self.set_status("已卸载选中密钥库")

    def edit_selected_lib(self):
        lib_p = self.selected_lib_path
        if lib_p not in self.lib_cache:
            return
        old_kv = self.lib_cache[lib_p]
        pwd = self.lib_pwd_cache[lib_p]

        win = tk.Toplevel(self.root)
        win.title(f"编辑密钥库 - {os.path.basename(lib_p)}")
        win.geometry("460x400")
        win.transient(self.root)
        win.grab_set()

        ttk.Label(win, text="编辑键值（一行一个：名称=Base32密钥）").pack(anchor="w", padx=8, pady=4)
        st = scrolledtext.ScrolledText(win, height=12)
        st.pack(fill="both", expand=True, padx=8)
        st.insert("1.0", "\n".join([f"{k}={v}" for k, v in old_kv.items()]))

        def save():
            txt = st.get("1.0", tk.END).strip()
            if not txt:
                messagebox.showwarning("错误", "密钥不能为空")
                return
            new_kv = {}
            for line in txt.splitlines():
                ln = line.strip()
                if ln and "=" in ln:
                    k, v = ln.split("=",1)
                    new_kv[k.strip()] = v.strip()
            create_new_keylib(lib_p, new_kv, pwd)
            self.lib_cache[lib_p] = new_kv
            messagebox.showinfo("保存完成", "已更新并自动升级为v0.3格式")
            win.destroy()
            self.render_totp_list()
        ttk.Button(win, text="保存覆盖文件", command=save).pack(pady=6)

    def export_selected_to_ini(self):
        lib_p = self.selected_lib_path
        if lib_p not in self.lib_cache:
            return
        kv = self.lib_cache[lib_p]
        save_path = filedialog.asksaveasfilename(
            defaultextension=INI_SUFFIX,
            filetypes=[("明文INI文件", "*.ini")],
            title="导出解密后的明文INI"
        )
        if not save_path:
            return
        try:
            export_kv_to_ini(save_path, kv)
            messagebox.showinfo("导出成功", f"明文密钥已导出至：{save_path}")
        except Exception as e:
            messagebox.showerror("导出失败", str(e))

    def import_plain_ini(self):
        ini_path = filedialog.askopenfilename(
            title="选择未加密INI密钥文件",
            filetypes=[("INI明文文件", "*.ini"), ("所有文件", "*.*")]
        )
        if not ini_path or not os.path.exists(ini_path):
            return
        try:
            kv_data = load_ini_to_kv(ini_path)
        except Exception as e:
            messagebox.showerror("读取INI失败", str(e))
            return

        # 询问是否加密
        encrypt_confirm = messagebox.askyesno("导入选项", "是否将INI加密为.keylibs加密库？")
        if not encrypt_confirm:
            return

        # 输入密码弹窗
        popup = tk.Toplevel(self.root)
        popup.title("设置加密密码")
        popup.geometry("330x140")
        popup.transient(self.root)
        popup.grab_set()
        ttk.Label(popup, text="输入新库加密密码：").pack(pady=4)
        pwd_var = tk.StringVar()
        entry = ttk.Entry(popup, textvariable=pwd_var, show="*")
        entry.pack(fill="x", padx=10)
        save_path_var = tk.StringVar(value=os.path.splitext(ini_path)[0] + LIB_FILE_SUFFIX)
        ttk.Label(popup, text="加密文件保存路径：").pack(anchor="w", padx=8)
        ttk.Entry(popup, textvariable=save_path_var).pack(fill="x", padx=8)

        def do_encrypt():
            pwd = pwd_var.get().strip()
            out_p = save_path_var.get().strip()
            popup.destroy()
            if not pwd or not out_p:
                messagebox.showwarning("错误", "密码与保存路径不能为空")
                return
            try:
                create_new_keylib(out_p, kv_data, pwd)
            except Exception as e:
                messagebox.showerror("加密失败", str(e))
                return
            # 添加到列表
            abs_out = os.path.abspath(out_p)
            if abs_out not in self.lib_path_list:
                self.lib_path_list.append(abs_out)
                save_lib_paths(self.lib_path_list)
            self.lib_cache[abs_out] = kv_data
            self.lib_pwd_cache[abs_out] = pwd
            self.refresh_lib_list_ui()
            messagebox.showinfo("加密完成", f"已生成加密库：{os.path.basename(out_p)}")
            # 是否删除原INI（永久删除，不走回收站）
            del_ori = messagebox.askyesno("删除原明文文件", "是否永久删除原始INI明文文件？\n删除后无法恢复！")
            if del_ori and os.path.exists(ini_path):
                os.remove(ini_path)
                messagebox.showinfo("已删除", "原始明文INI已永久清除")
        ttk.Button(popup, text="确认加密生成库", command=do_encrypt).pack(pady=6)
        entry.focus()

    def render_totp_list(self):
        self.totp_text.delete("1.0", tk.END)
        p = self.selected_lib_path
        if not p or p not in self.lib_cache:
            self.totp_text.insert(tk.END, "左侧选中密钥库查看TOTP验证码")
            return
        kv = self.lib_cache[p]
        self.totp_text.insert(tk.END, f"===== {os.path.basename(p)} =====\n\n")
        for name, secret in kv.items():
            code = get_6digit_code(secret)
            rem = get_totp_remain()
            line = f"【{name}】\n密钥: {secret}\nTOTP: {code} | 剩余{rem}秒\n"
            line += "-"*50 + "\n"
            self.totp_text.insert(tk.END, line)

    def start_totp_refresh_loop(self):
        def loop():
            while self.gui_running:
                try:
                    rem = get_totp_remain()
                    self.root.after(0, lambda: self.countdown_label.config(text=f"剩余: {rem}s"))
                    self.root.after(0, self.render_totp_list)
                except Exception:
                    pass
                time.sleep(1)
        t = threading.Thread(target=loop, daemon=True)
        t.start()

    def set_status(self, msg):
        self.root.after(0, lambda: self.status_label.config(text=msg))

    def create_new_lib_dialog(self):
        win = tk.Toplevel(self.root)
        win.title("新建 v0.3 加密Keylib")
        win.geometry("450x380")
        win.transient(self.root)
        win.grab_set()

        ttk.Label(win, text="保存路径：").pack(anchor="w", padx=8)
        path_frame = ttk.Frame(win)
        path_frame.pack(fill="x", padx=8)
        path_var = tk.StringVar()
        ttk.Entry(path_frame, textvariable=path_var).pack(side="left", fill="x", expand=True)
        def pick():
            p = filedialog.asksaveasfilename(defaultextension=LIB_FILE_SUFFIX, filetypes=[("加密库", "*.keylibs")])
            if p:
                path_var.set(p)
        ttk.Button(path_frame, text="选择", command=pick).pack(side="right")

        ttk.Label(win, text="加密密码：").pack(anchor="w", padx=8, pady=4)
        pwd_var = tk.StringVar()
        ttk.Entry(win, textvariable=pwd_var, show="*").pack(fill="x", padx=8)

        ttk.Label(win, text="密钥列表（名称=Base32密钥）").pack(anchor="w", padx=8, pady=4)
        st = scrolledtext.ScrolledText(win, height=10)
        st.pack(fill="both", expand=True, padx=8)
        st.insert("1.0", "google=xxx\ngithub=xxx")

        def create():
            save_p = path_var.get().strip()
            pwd = pwd_var.get().strip()
            txt = st.get("1.0", tk.END).strip()
            if not save_p or not pwd or not txt:
                messagebox.showwarning("参数不全", "路径、密码、密钥内容不能为空")
                return
            kv = {}
            for line in txt.splitlines():
                ln = line.strip()
                if ln and "=" in ln:
                    k, v = ln.split("=",1)
                    kv[k.strip()] = v.strip()
            create_new_keylib(save_p, kv, pwd)
            abs_p = os.path.abspath(save_p)
            if abs_p not in self.lib_path_list:
                self.lib_path_list.append(abs_p)
                save_lib_paths(self.lib_path_list)
            self.lib_cache[abs_p] = kv
            self.lib_pwd_cache[abs_p] = pwd
            self.refresh_lib_list_ui()
            messagebox.showinfo("完成", "v0.3加密库创建成功")
            win.destroy()
        ttk.Button(win, text="生成加密库", command=create).pack(pady=6)

# GUI独立线程启动
def gui_main_thread():
    root = tk.Tk()
    app = KeyLibGUI(root)
    def close_event():
        app.gui_running = False
        root.destroy()
    root.protocol("WM_DELETE_WINDOW", close_event)
    root.mainloop()

if __name__ == "__main__":
    gui_thread = threading.Thread(target=gui_main_thread, daemon=True)
    gui_thread.start()
    while True:
        time.sleep(1)