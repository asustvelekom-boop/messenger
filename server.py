import socket
import threading
import os
import bcrypt
import json
from cryptography.fernet import Fernet

HOST = '0.0.0.0'
PORT = int(os.environ.get('PORT', 9090))

# ---------- Ключ шифрования ----------
def load_or_generate_key():
    if os.path.exists("secret.key"):
        with open("secret.key", "rb") as f:
            key = f.read()
    else:
        key = Fernet.generate_key()
        with open("secret.key", "wb") as f:
            f.write(key)
    return key

encryption_key = load_or_generate_key()
cipher = Fernet(encryption_key)

# ---------- Пользователи ----------
USERS_FILE = "users.json"

def load_users():
    if not os.path.exists(USERS_FILE):
        with open(USERS_FILE, "w") as f:
            json.dump({}, f)
    with open(USERS_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=4)

# ---------- Отправка/приём строк ----------
def send_line(client, msg):
    client.send((msg + '\n').encode('utf-8'))

def recv_line(client):
    data = b""
    while True:
        ch = client.recv(1)
        if not ch:
            return None
        if ch == b'\n':
            break
        data += ch
    return data.decode('utf-8').strip()

# ---------- Рассылка ----------
clients = []
nicknames = []

def broadcast(message, sender=None):
    for c in clients:
        if c != sender:
            try:
                c.send(message)
            except:
                pass

# ---------- Обработка клиента ----------
def handle_client(client):
    while True:
        try:
            encrypted_msg = client.recv(4096)
            if not encrypted_msg:
                break
            try:
                decrypted = cipher.decrypt(encrypted_msg).decode()
                idx = clients.index(client)
                print(f"[ЧАТ] {nicknames[idx]}: {decrypted}")
            except:
                pass
            broadcast(encrypted_msg, sender=client)
        except:
            break
    if client in clients:
        idx = clients.index(client)
        clients.remove(client)
        nick = nicknames.pop(idx)
        client.close()
        broadcast(cipher.encrypt(f"[СЕРВЕР] {nick} покинул чат.".encode()))

# ---------- Авторизация ----------
def authorize_client(client, addr):
    users = load_users()
    try:
        send_line(client, "Введите REGISTER или LOGIN:")
        action = recv_line(client)
        if not action:
            return False
        action = action.strip().upper()

        send_line(client, "Логин:")
        login = recv_line(client)
        if not login:
            return False
        login = login.strip()

        send_line(client, "Пароль:")
        password = recv_line(client)
        if not password:
            return False
        password = password.strip()

        if action == "REGISTER":
            if login in users:
                send_line(client, "Ошибка: такой пользователь уже существует.")
                return False
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
            users[login] = hashed
            save_users(users)
            send_line(client, "Регистрация успешна! Переподключитесь и войдите (LOGIN).")
            return False

        elif action == "LOGIN":
            if login not in users or not bcrypt.checkpw(password.encode(), users[login].encode()):
                send_line(client, "Ошибка: неверный логин или пароль.")
                return False
            if login in nicknames:
                send_line(client, "Этот пользователь уже в чате.")
                return False
            nicknames.append(login)
            clients.append(client)
            print(f"[АВТОРИЗАЦИЯ] {login} вошёл ({addr})")
            send_line(client, encryption_key.decode())
            send_line(client, "AUTH_OK")
            join_msg = f"[СЕРВЕР] {login} присоединился!"
            broadcast(cipher.encrypt(join_msg.encode()))
            return True

        else:
            send_line(client, "Неизвестная команда.")
            return False
    except Exception as e:
        print(f"[АВТОРИЗАЦИЯ] Ошибка: {e}")
        return False

# ---------- Главный цикл ----------
def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"[СЕРВЕР] Запущен на {HOST}:{PORT}")
    while True:
        client, addr = server.accept()
        print(f"[ПОДКЛЮЧЕНИЕ] {addr}")
        if authorize_client(client, addr):
            threading.Thread(target=handle_client, args=(client,), daemon=True).start()
        else:
            client.close()

if __name__ == "__main__":
    main()