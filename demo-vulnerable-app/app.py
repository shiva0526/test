import os

# SQL Injection Vulnerability
def login(username, password):
    # Use parameterized queries to prevent SQL injection
    # Assuming execute_query supports passing parameters separately
    db_query = "SELECT * FROM users WHERE username = %s AND password = %s"
    return execute_query(db_query, (username, password))

# Command Injection Vulnerability
def ping_host(host):
    os.system("ping " + host)

# Hardcoded Secret
API_KEY = "12345SECRETKEY"
