import mysql.connector

def get_db_connection():
    return mysql.connector.connect(
        host="127.0.0.1",
        user="root",
        password="Aktwins@2026#HR",
        database="employee_management",
        port=3307
    )