from tkinter import *
from tkinter import messagebox
from cryptography.fernet import Fernet
import random
import string

from core.db import (
    create_user,
    verify_user,
    save_password,
    get_all_passwords,
    update_password,
    delete_password,
    passwords,
    users
)
from core.encryption import derive_key, encrypt_password, decrypt_password

# ---------------- Root Window ----------------
root = Tk()
root.title("SafeVault")
root.geometry("500x450")
root.configure(bg="#f4f6f8")
root.resizable(False, False)

FONT_TITLE = ("Segoe UI", 18, "bold")
FONT_TEXT = ("Segoe UI", 11)
FONT_BTN = ("Segoe UI", 11, "bold")

# ---------------- Password Generator ----------------
def generate_password(length=14):
    chars = (
        string.ascii_lowercase +
        string.ascii_uppercase +
        string.digits +
        "!@#$%^&*()_+-="
    )
    return ''.join(random.choice(chars) for _ in range(length))


def password_strength(pwd):
    score = 0
    if len(pwd) >= 12:
        score += 1
    if any(c.islower() for c in pwd):
        score += 1
    if any(c.isupper() for c in pwd):
        score += 1
    if any(c.isdigit() for c in pwd):
        score += 1
    if any(c in "!@#$%^&*()_+-=" for c in pwd):
        score += 1

    if score <= 2:
        return "Weak", "red"
    elif score <= 4:
        return "Medium", "orange"
    else:
        return "Strong", "green"


# ---------------- Card Frame (Login) ----------------
card = Frame(root, bg="white", padx=30, pady=30)
card.place(relx=0.5, rely=0.5, anchor="center")

Label(card, text="🔐 SafeVault", font=FONT_TITLE, bg="white").pack(pady=(0, 20))

Label(card, text="Master Password", font=FONT_TEXT, bg="white").pack(anchor="w")
password_entry = Entry(card, show="*", font=FONT_TEXT, width=30)
password_entry.pack(pady=8)


def login():
    master = password_entry.get()
    if verify_user(master):
        open_dashboard(master)
    else:
        messagebox.showerror("Error", "Wrong password")


def setup():
    master = password_entry.get()
    if create_user(master):
        messagebox.showinfo("Success", "Vault created successfully")
    else:
        messagebox.showwarning("Exists", "Vault already exists")


Button(
    card, text="Login",
    font=FONT_BTN,
    bg="#2563eb", fg="white",
    width=25,
    command=login
).pack(pady=(10, 5))

Button(
    card, text="Create Vault",
    font=FONT_BTN,
    bg="#e5e7eb",
    width=25,
    command=setup
).pack()

# ---------------- Dashboard ----------------
def open_dashboard(master):
    dash = Toplevel(root)
    dash.title("SafeVault Dashboard")
    dash.geometry("850x520")
    dash.configure(bg="#f9fafb")

    user = users.find_one({})
    salt = user["salt"]
    key = derive_key(master, salt)
    fernet = Fernet(key)

    selected_id = None

    # ---------- Form ----------
    form = Frame(dash, bg="white", padx=20, pady=20)
    form.pack(fill="x", padx=20, pady=10)

    Label(form, text="Account").grid(row=0, column=0)
    acc = Entry(form, width=25)
    acc.grid(row=1, column=0, padx=5)

    Label(form, text="Username").grid(row=0, column=1)
    usern = Entry(form, width=25)
    usern.grid(row=1, column=1, padx=5)

    Label(form, text="URL (optional)").grid(row=0, column=2)
    url = Entry(form, width=25)
    url.grid(row=1, column=2, padx=5)

    Label(form, text="Password").grid(row=0, column=3)
    pwd = Entry(form, width=20, show="*")
    pwd.grid(row=1, column=3, padx=5)

    strength_label = Label(form, text="Strength: -", fg="gray", bg="white")
    strength_label.grid(row=2, column=3)

    def update_strength(event=None):
        text = pwd.get()
        if not text:
            strength_label.config(text="Strength: -", fg="gray")
            return
        level, color = password_strength(text)
        strength_label.config(text=f"Strength: {level}", fg=color)

    pwd.bind("<KeyRelease>", update_strength)

    def generate_and_fill():
        new_pwd = generate_password()
        pwd.delete(0, END)
        pwd.insert(0, new_pwd)
        update_strength()

    Button(form, text="Generate", command=generate_and_fill).grid(row=1, column=4)

    def save():
        encrypted = encrypt_password(pwd.get(), fernet)
        save_password(acc.get(), usern.get(), url.get(), encrypted)
        refresh()

    Button(form, text="Save", bg="#16a34a", fg="white", command=save).grid(row=1, column=5)

    # ---------- List ----------
    listbox = Listbox(dash, height=10, width=120)
    listbox.pack(padx=20, pady=10)

    def refresh():
        listbox.delete(0, END)
        for item in get_all_passwords():
            listbox.insert(
                END,
                f"{item['account']} | {item['username']} | {item.get('url','')}"
            )

    refresh()

    def select_item():
        nonlocal selected_id
        index = listbox.curselection()
        if not index:
            return
        item = get_all_passwords()[index[0]]
        selected_id = item["_id"]

        acc.delete(0, END)
        usern.delete(0, END)
        url.delete(0, END)
        pwd.delete(0, END)

        acc.insert(0, item["account"])
        usern.insert(0, item["username"])
        url.insert(0, item.get("url", ""))

    listbox.bind("<<ListboxSelect>>", lambda e: select_item())

    # ---------- Actions ----------
    actions = Frame(dash, bg="#f9fafb")
    actions.pack(pady=10)

    def show_password():
        if not selected_id:
            return
        item = passwords.find_one({"_id": selected_id})
        decrypted = decrypt_password(item["password"], fernet)
        messagebox.showinfo("Password", decrypted)

    def copy_password():
        if not selected_id:
            return
        item = passwords.find_one({"_id": selected_id})
        decrypted = decrypt_password(item["password"], fernet)
        dash.clipboard_clear()
        dash.clipboard_append(decrypted)
        messagebox.showinfo("Copied", "Password copied to clipboard")

    def update():
        if not selected_id:
            return
        encrypted = encrypt_password(pwd.get(), fernet)
        update_password(selected_id, acc.get(), usern.get(), url.get(), encrypted)
        refresh()

    def delete():
        if not selected_id:
            return
        delete_password(selected_id)
        refresh()

    Button(actions, text="Show", command=show_password).grid(row=0, column=0, padx=5)
    Button(actions, text="Copy", command=copy_password).grid(row=0, column=1, padx=5)
    Button(actions, text="Edit", command=update).grid(row=0, column=2, padx=5)
    Button(actions, text="Delete", command=delete, fg="red").grid(row=0, column=3, padx=5)


# ---------------- Run ----------------
root.mainloop()
    