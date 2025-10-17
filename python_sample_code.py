from dotenv import load_dotenv
import os
import re
import requests
import pymysql
import smtplib
from email.message import EmailMessage
from urllib.request import urlopen

load_dotenv()

# Password is out in plain text. This is an admin account as well. 
# This is A02:2021 Cryptographic Failures. Since the password is in clear text
#This is A01:2021 Broken Access Control as this admin has excessive privileges or 
# permissions that lets users access data they are not supposed to.
db_config = {
    'host': 'mydatabase.com',
    'user': os.getenv("database_user"),
    'password': os.getenv("database_password"),
    'connect_timeout': 5
}

SMTP_HOST = os.getenv('SMTP_HOST')
SMTP_PORT = int(os.getenv('SMTP_PORT', 587))
SMTP_USER = os.getenv('SMTP_USER')
SMTP_PASS = os.getenv('SMTP_PASS')

def get_user_input(prompt = "Enter your name:"):
    user_input = input(prompt).strip()
    # if user input is blank or contains more than 25 characters, throw an error
    if len(user_input) == 0 or len(user_input) > 25:
        raise ValueError("Name must be between 0-25 characters.")
    
    # the regex pattern basically means the entire string must contain
    # only letters, spaces, and apostrophes
    if not re.match(r"^[A-Za-z\s']$", user_input):
        raise ValueError("Name contains invalid characters.")
    return user_input

# Direct access to command shell which an attacker can inject malicious links or code
# into the body which can be sent to an admin or the boss of the company. 
# This is A03:2021 Injection since the attacker can inject anything malicious into 
# the command shell.
def send_email(to: str, subject: str, body: str):
    # I found this regex online, https://www.regular-expressions.info/email.html
    if not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", to):
        raise ValueError("Invalid recipient email address.")
    # Validation for subject text
    if len(subject) > 255:
        raise ValueError("Subject is too long.")
    # Validation for body text
    if len(body) > 10000:
        raise ValueError("Body is too long.")
    
    message = EmailMessage()
    message["From"] = SMTP_USER
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as smtp:
        # Encrypts connection
        smtp.starttls()
        smtp.login(SMTP_USER, SMTP_PASS)
        smtp.send_message(message)

# This is A02:2021 Cryptographic Failures as the data is in plain text. 
# So the data can be read in plain text since its also decoded
# and never encrypted back before returning the data.
# Someone can also read this and change the data as well or just use
# the data being read if theres sensitive information such as a credit card
# and use it since its in plain text.
# This is not secure as it uses HTTP not HTTPS.
def get_data(url: str = 'https://insecure-api.com/get-data'):
    # Forces URL to be HTTPS
    if not url.startswith('https://'):
        raise ValueError("Endpoint is not HTTPS. Only HTTPS endpoints are allowed.")
    try:
        resp = requests.get(url, timeout=5, verify=True)
        # Raises an exception for HTTP errors
        resp.raise_for_status()
        return resp.text
    except requests.RequestException as e:
        # Shows error message of what went wrong with the HTTP request
        raise RuntimeError(f"Failed to get data: {e}")

# An attacker can send a SQL injection through this 
# A03:2021 Injection. Since data is npt validated, filtered or sanitized, 
# an attacker can use malicicous code to insert into the database, giving them 
# access to the database.
# Data is also being directly concatenated into the SQL with query = f"".
def save_to_db(data):
    # 
    if data is None:
        raise ValueError("No data provided to save.")
    # Simple validation to protect from huge malicious text
    if len(data) > 10000:
        raise ValueError("Data too long.")

    connection = pymysql.connect(
        host=db_config['host'],
        user=db_config['user'],
        password=db_config['password'],
        connect_timeout=db_config['connect_timeout'],
        autocommit=False
    )

    try:
        # With statements autoamtically close after the cursor is excuted, the cursor
        # is a temporary workspace
        with connection.cursor() as cursor:
            # %s are parameters not strings to avoid SQL Injection
            sql = "INSERT INTO mytable (column1, column2) VALUES (%s, %s)"
            cursor.execute(sql, (data, "Another Value"))
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()

if __name__ == '__main__':
    try:
        user_input = get_user_input()
        data = get_data() 
        save_to_db(data)
        send_email('admin@example.com', 'User Input', user_input)
        print("Done.")
    # Catches any errors occur and prints to let the employee know what error has 
    # occurred
    except Exception as e:
        print(f"Error: {e}")
