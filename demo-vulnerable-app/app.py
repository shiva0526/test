import os

# SQL Injection Vulnerability
def login(username, password):
    sql = "SELECT * FROM users WHERE username = %s AND password = %s"
    params = (username, password)
    return execute_query(sql, params)

# Command Injection Vulnerability
def ping_host(host):
    os.system("ping " + host)

# Hardcoded Secret
API_KEY = "12345SECRETKEY"
