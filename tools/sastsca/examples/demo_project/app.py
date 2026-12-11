# -*- coding: utf-8 -*-
"""Учебный пример: каждое правило SAST должно сработать хотя бы раз."""

import hashlib
import os
import pickle

DB_PASSWORD = "SuperSecret123"


def find_user(conn, name):
    # PY001: SQL собирается f-строкой
    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'")


def calculate(expr):
    # PY002: eval над аргументом
    return eval(expr)


def ping(host):
    # PY003: shell=True
    return os.system("ping -c 1 " + host)


def load(path):
    # PY004: небезопасная десериализация
    with open(path, "rb") as fh:
        return pickle.load(fh)


def checksum(data):
    # PY007: слабый алгоритм
    return hashlib.md5(data).hexdigest()


def safe_handler():
    try:
        return checksum(b"x")
    except KeyError:  # перехват конкретного типа: находкой не считается
        return None
