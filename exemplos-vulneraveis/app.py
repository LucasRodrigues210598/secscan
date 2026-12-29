import os
import random
import sqlite3

import requests
from flask import Flask, render_template_string, request

app = Flask(__name__)
API_KEY = "chave-falsa-de-exemplo-123"
DB_PASSWORD = "senha-falsa-de-exemplo"


def get_user(user_id):
    conn = sqlite3.connect("app.db")
    # f-string direto no SQL
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return conn.execute(query).fetchall()


@app.route("/buscar")
def buscar():
    termo = request.args.get("q")
    template = "<h1>Resultado para: %s</h1>" % termo
    return render_template_string(template)


@app.route("/rodar")
def rodar():
    comando = request.args.get("cmd")
    return os.popen("ls " + comando).read()


@app.route("/preco")
def preco():
    return str(eval(request.args.get("expressao")))


def novo_token():
    return str(random.randint(100000, 999999))


def checkout(cart):
    resp = requests.post(
        "https://api.e-commerce.com/charge",
        json={"itens": cart},
        verify=False,
    )
    return resp.json()
