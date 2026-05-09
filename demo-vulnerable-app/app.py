import os

# SQL Injection Vulnerability
def login(username, password):
    db_query = "SELECT * FROM users WHERE username = ? AND password = ?"
    params = (username, password)
    return execute_query(db_query, params)

# Command Injection Vulnerability
def ping_host(host):
    os.system("ping " + host)

# Hardcoded Secret
API_KEY = "12345SECRETKEY"
