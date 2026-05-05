import os

# SQL Injection Vulnerability
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    return query

# Command Injection Vulnerability
def ping_host(host):
    os.system("ping " + host)

# Hardcoded Secret
API_KEY = "12345SECRETKEY"
