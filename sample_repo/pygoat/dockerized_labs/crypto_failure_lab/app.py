from flask import Flask, render_template, request, make_response, redirect, url_for
import hashlib
import datetime
import base64

app = Flask(__name__)
app.secret_key = "crypto_failure_lab_secret_key"

# Lab 1 user data with secure pbkdf2_hmac hashes
LAB1_USERS = {
    "user1": hashlib.pbkdf2_hmac('sha256', b'abc123', b'salt1', 100000).hex(),
    "admin": hashlib.pbkdf2_hmac('sha256', b'admin', b'salt1', 100000).hex(),
    "user2": hashlib.pbkdf2_hmac('sha256', b'qwerty', b'salt1', 100000).hex(),
}

# Lab 2 user data with secure pbkdf2_hmac hashes
LAB2_USERS = {
    "user1": hashlib.pbkdf2_hmac('sha256', b'123', b'salt2', 100000).hex(),
    "admin": hashlib.pbkdf2_hmac('sha256', b'admin', b'salt2', 100000).hex(),
    "user2": hashlib.pbkdf2_hmac('sha256', b'qwerty', b'salt2', 100000).hex(),
}


def custom_hash(password):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), b'salt2', 100000).hex()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), b'salt1', 100000).hex()
        if username in LAB1_USERS and LAB1_USERS[username] == password_hash:
            return render_template("lab1.html", user=username, success=True)
        else:
            return render_template("lab1.html", success=False, failure=True)
    return render_template("lab1.html")


@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        password_hash = custom_hash(password)
        if username in LAB2_USERS and LAB2_USERS[username] == password_hash:
            return render_template("lab2.html", user=username, success=True)
        else:
            return render_template("lab2.html", success=False, failure=True)
    return render_template("lab2.html")


@app.route("/lab3", methods=["GET", "POST"])
def lab3():
    if request.method == "GET":
        try:
            cookie = request.cookies.get("cookie")
            if cookie:
                decoded_cookie = base64.b64decode(cookie).decode()
                username, expire = decoded_cookie.split("|")
                expire = datetime.datetime.fromisoformat(expire)
                now = datetime.datetime.now()
                if now > expire:
                    return render_template("lab3.html", success=False, failure=False)
                elif username == "admin":
                    return render_template(
                        "lab3.html", success=True, failure=False, admin=True
                    )
                else:
                    return render_template(
                        "lab3.html", success=True, failure=False, admin=False
                    )
        except Exception as e:
            print(e)
            pass
        return render_template("lab3.html")

    elif request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        # In a real app, you'd validate credentials here
        if username == "User" and password == "P@$$w0rd":
            expire = datetime.datetime.now() + datetime.timedelta(minutes=60)
            cookie_data = f"{username}|{expire}"
            encoded_cookie = base64.b64encode(cookie_data.encode()).decode()
            response = make_response(
                render_template(
                    "lab3.html",
                    success=True,
                    failure=False,
                    admin=False,
                    logged_in=True,
                )
            )
            response.set_cookie("cookie", encoded_cookie)
            return response
        else:
            response = make_response(
                render_template("lab3.html", success=False, failure=True)
            )
            response.delete_cookie("cookie")
            return response

@app.route("/health")
def health_check():
    return "OK", 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
