from pymongo import MongoClient
import bcrypt

client = MongoClient("mongodb://localhost:27017")
db = client["Safevault1"]

users = db["users"]
passwords = db["passwords"]


def create_user(master_password):
    if users.find_one({}):
        return False

    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(master_password.encode(), salt)

    users.insert_one({
        "master_hash": hashed,
        "salt": salt
    })
    return True


def verify_user(master_password):
    user = users.find_one({})
    if not user:
        return False
    return bcrypt.checkpw(master_password.encode(), user["master_hash"])


def save_password(account, username, url, encrypted_password):
    passwords.insert_one({
        "account": account,
        "username": username,
        "url": url,
        "password": encrypted_password
    })


def get_all_passwords():
    return list(passwords.find({}))


def delete_password(_id):
    passwords.delete_one({"_id": _id})


def update_password(_id, account, username, url, encrypted_password):
    passwords.update_one(
        {"_id": _id},
        {"$set": {
            "account": account,
            "username": username,
            "url": url,
            "password": encrypted_password
        }}
    )
    