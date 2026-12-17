
from flask import (
    Blueprint,
    request,
    jsonify,
    current_app,
    g
)

from functools import wraps
from datetime import datetime, timedelta, timezone
import re

from db import get_db_connection
from services.email_service import send_welcome_email

import bcrypt
import jwt
from datetime import datetime, timedelta, timezone

hr_bp = Blueprint("hr", __name__)


# =========================
# JWT TOKEN GENERATION
# =========================

def generate_hr_token(user):

    payload = {
        "hr_id": user["id"],
        "username": user["username"],
        "hr_category": user["hr_category"],
        "role": "hr",
        "exp": datetime.now(timezone.utc) + timedelta(
            hours=current_app.config["JWT_EXPIRATION_HOURS"]
        )
    }

    token = jwt.encode(
        payload,
        current_app.config["SECRET_KEY"],
        algorithm=current_app.config["JWT_ALGORITHM"]
    )

    return token


# =========================
# JWT AUTHENTICATION
# =========================

def token_required(f):

    @wraps(f)
    def decorated(*args, **kwargs):

        auth_header = request.headers.get("Authorization")

        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({
                "success": False,
                "message": "Authentication token is required"
            }), 401

        token = auth_header.split(" ", 1)[1]

        try:

            decoded = jwt.decode(
                token,
                current_app.config["SECRET_KEY"],
                algorithms=[current_app.config["JWT_ALGORITHM"]]
            )

            if decoded.get("role") != "hr":
                return jsonify({
                    "success": False,
                    "message": "Access denied"
                }), 403

            g.hr_user = decoded

        except jwt.ExpiredSignatureError:

            return jsonify({
                "success": False,
                "message": "Session expired. Please login again."
            }), 401

        except jwt.InvalidTokenError:

            return jsonify({
                "success": False,
                "message": "Invalid authentication token"
            }), 401

        return f(*args, **kwargs)

    return decorated


# =========================
# HR REGISTRATION
# =========================

@hr_bp.route("/register", methods=["POST"])
def register_hr():

    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    confirm_password = data.get("confirmPassword", "")
    hr_category = data.get("hrCategory", "").strip().upper()

    if not all([
        username,
        email,
        password,
        confirm_password,
        hr_category
    ]):
        return jsonify({
            "message": "All fields are required"
        }), 400

    if hr_category not in ["HR1", "HR2"]:
        return jsonify({
            "message": "Please select a valid HR category"
        }), 400

    if password != confirm_password:
        return jsonify({
            "message": "Passwords do not match"
        }), 400

    if len(password) < 8:
        return jsonify({
            "message": "Password must contain at least 8 characters"
        }), 400

    conn = None
    cursor = None

    try:

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT id FROM hr_admins
            WHERE username=%s OR email=%s
            """,
            (username, email)
        )

        if cursor.fetchone():
            return jsonify({
                "message": "Username or email already exists"
            }), 409

        hashed_password = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        ).decode("utf-8")

        cursor.execute(
            """
            INSERT INTO hr_admins
            (username, email, password_hash, hr_category)
            VALUES (%s, %s, %s, %s)
            """,
            (
                username,
                email,
                hashed_password,
                hr_category
            )
        )

        conn.commit()

        email_sent = send_welcome_email(
            receiver_email=email,
            hr_name=username
        )

        return jsonify({
            "success": True,
            "message": "HR Registration Successful!",
            "username": username,
            "hr_category": hr_category,
            "email_sent": email_sent,
            "email_message": (
                "Welcome email sent successfully"
                if email_sent
                else "Account created, but welcome email could not be sent"
            )
        }), 201

    except Exception as e:

        print("Registration Error:", repr(e))

        if conn:
            conn.rollback()

        return jsonify({
            "success": False,
            "message": "Registration failed"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================
# HR LOGIN WITH JWT
# =========================

@hr_bp.route("/login", methods=["POST"])
def hr_login():

    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({
            "message": "Email and password are required"
        }), 400

    conn = None
    cursor = None

    try:

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                id,
                username,
                email,
                password_hash,
                hr_category
            FROM hr_admins
            WHERE email = %s
            """,
            (email,)
        )

        user = cursor.fetchone()

        if user is None:
            return jsonify({
                "message": "Invalid email or password"
            }), 401

        stored_password = user["password_hash"]

        if not bcrypt.checkpw(
            password.encode("utf-8"),
            stored_password.encode("utf-8")
        ):
            return jsonify({
                "message": "Invalid email or password"
            }), 401

        token = generate_hr_token(user)

        return jsonify({
            "success": True,
            "message": "Login successful!",
            "token": token,
            "hr_id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "hr_category": user["hr_category"]
        }), 200

    except Exception as e:

        print("Login Error:", repr(e))

        return jsonify({
            "message": "Login failed"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================
# PROTECTED HR PROFILE API
# =========================

@hr_bp.route("/profile", methods=["GET"])
@token_required
def hr_profile():

    return jsonify({
        "success": True,
        "message": "Authenticated HR",
        "hr_id": g.hr_user["hr_id"],
        "username": g.hr_user["username"],
        "hr_category": g.hr_user["hr_category"],
        "role": g.hr_user["role"]
    }), 200


# =========================
# ADD EMPLOYEE API
# =========================

@hr_bp.route("/employees", methods=["POST"])
@token_required
def add_employee():

    data = request.get_json(silent=True) or {}

    employee_code = data.get("employee_code", "").strip()
    employee_name = data.get("employee_name", "").strip()
    email = data.get("email", "").strip()
    phone = data.get("phone", "").strip()
    gender = data.get("gender", "").strip()
    department = data.get("department", "").strip()
    designation = data.get("designation", "").strip()
    joining_date = data.get("joining_date") or None

    if not employee_code or not employee_name:
        return jsonify({
            "success": False,
            "message": "Employee ID and Name are required"
        }), 400

    conn = None
    cursor = None

    try:

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO employees (
                employee_code,
                employee_name,
                email,
                phone,
                gender,
                department,
                designation,
                joining_date
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                employee_code,
                employee_name,
                email or None,
                phone or None,
                gender or None,
                department or None,
                designation or None,
                joining_date
            )
        )

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Employee added successfully",
            "employee_id": cursor.lastrowid
        }), 201

    except Exception as e:

        if conn:
            conn.rollback()

        print("Add Employee Error:", repr(e))

        if getattr(e, "errno", None) == 1062:
            return jsonify({
                "success": False,
                "message": "Employee ID already exists"
            }), 409

        return jsonify({
            "success": False,
            "message": "Unable to add employee"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================
# GET EMPLOYEE LIST API
# =========================

@hr_bp.route("/employees", methods=["GET"])
@token_required
def get_employees():

    conn = None
    cursor = None

    try:

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT
                id,
                employee_code,
                employee_name,
                email,
                phone,
                gender,
                department,
                designation,
                DATE_FORMAT(joining_date, '%Y-%m-%d') AS joining_date
            FROM employees
            ORDER BY id DESC
            """
        )

        employees = cursor.fetchall()

        return jsonify({
            "success": True,
            "employees": employees
        }), 200

    except Exception as e:

        print("Get Employees Error:", repr(e))

        return jsonify({
            "success": False,
            "message": "Unable to fetch employees"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================
# UPDATE EMPLOYEE API
# =========================

@hr_bp.route("/employees/<int:employee_id>", methods=["PUT"])
@token_required
def update_employee(employee_id):

    data = request.get_json(silent=True) or {}

    employee_code = data.get("employee_code", "").strip()
    employee_name = data.get("employee_name", "").strip()

    if not employee_code or not employee_name:
        return jsonify({
            "success": False,
            "message": "Employee ID and Name are required"
        }), 400

    conn = None
    cursor = None

    try:

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            UPDATE employees
            SET
                employee_code = %s,
                employee_name = %s,
                email = %s,
                phone = %s,
                gender = %s,
                department = %s,
                designation = %s,
                joining_date = %s
            WHERE id = %s
            """,
            (
                employee_code,
                employee_name,
                data.get("email") or None,
                data.get("phone") or None,
                data.get("gender") or None,
                data.get("department") or None,
                data.get("designation") or None,
                data.get("joining_date") or None,
                employee_id
            )
        )

        if cursor.rowcount == 0:

            cursor.execute(
                "SELECT id FROM employees WHERE id = %s",
                (employee_id,)
            )

            if not cursor.fetchone():
                return jsonify({
                    "success": False,
                    "message": "Employee not found"
                }), 404

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Employee updated successfully"
        }), 200

    except Exception as e:

        if conn:
            conn.rollback()

        print("Update Employee Error:", repr(e))

        if getattr(e, "errno", None) == 1062:
            return jsonify({
                "success": False,
                "message": "Employee ID already exists"
            }), 409

        return jsonify({
            "success": False,
            "message": "Unable to update employee"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =========================
# DELETE EMPLOYEE API
# =========================

@hr_bp.route("/employees/<int:employee_id>", methods=["DELETE"])
@token_required
def delete_employee(employee_id):

    conn = None
    cursor = None

    try:

        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            DELETE FROM employees
            WHERE id = %s
            """,
            (employee_id,)
        )

        if cursor.rowcount == 0:
            return jsonify({
                "success": False,
                "message": "Employee not found"
            }), 404

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Employee deleted successfully"
        }), 200

    except Exception as e:

        if conn:
            conn.rollback()

        print("Delete Employee Error:", repr(e))

        return jsonify({
            "success": False,
            "message": "Unable to delete employee"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =====================================
# SALARY MANAGEMENT APIs
# =====================================

def get_current_salary_month():
    """Return current month using India Standard Time (UTC+05:30)."""
    india_time = datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)
    return india_time.strftime("%Y-%m")


def parse_salary_amount(value):
    """Return a positive numeric salary, or None for invalid input."""
    try:
        amount = float(value)
        if amount <= 0:
            return None
        return round(amount, 2)
    except (TypeError, ValueError):
        return None


# GET ALL SALARY RECORDS
@hr_bp.route("/salary", methods=["GET"])
@token_required
def get_salaries():
    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                s.id,
                s.employee_id,
                COALESCE(e.employee_name, s.employee_name) AS employee_name,
                s.salary,
                s.salary_month
            FROM employee_salaries s
            LEFT JOIN employees e ON e.id = s.employee_id
            ORDER BY s.salary_month DESC, s.id DESC
        """)

        salaries = cursor.fetchall()
        for item in salaries:
            item["salary"] = float(item["salary"] or 0)
            if item["salary_month"] is not None:
                item["salary_month"] = str(item["salary_month"])

        return jsonify({"success": True, "salaries": salaries}), 200

    except Exception as e:
        print("Get Salaries Error:", repr(e))
        return jsonify({
            "success": False,
            "message": "Unable to fetch salary records"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# ADD CURRENT MONTH SALARY
@hr_bp.route("/salary", methods=["POST"])
@token_required
def add_salary():
    data = request.get_json(silent=True) or {}
    employee_id = data.get("employee_id")
    salary = parse_salary_amount(data.get("salary"))

    try:
        employee_id = int(employee_id)
        if employee_id <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({
            "success": False,
            "message": "Please select a valid employee"
        }), 400

    if salary is None:
        return jsonify({
            "success": False,
            "message": "Enter a valid salary greater than zero"
        }), 400

    # Backend controls the month; clients cannot create past/future records.
    salary_month = get_current_salary_month()
    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute(
            "SELECT id, employee_name FROM employees WHERE id = %s",
            (employee_id,)
        )
        employee = cursor.fetchone()

        if not employee:
            return jsonify({
                "success": False,
                "message": "Employee not found"
            }), 404

        cursor.execute("""
            SELECT id FROM employee_salaries
            WHERE employee_id = %s AND salary_month = %s
        """, (employee_id, salary_month))

        if cursor.fetchone():
            return jsonify({
                "success": False,
                "message": "Salary already exists for this employee in the current month"
            }), 409

        cursor.execute("""
            INSERT INTO employee_salaries
                (employee_id, employee_name, salary, salary_month)
            VALUES (%s, %s, %s, %s)
        """, (
            employee_id,
            employee["employee_name"],
            salary,
            salary_month
        ))

        salary_id = cursor.lastrowid
        conn.commit()

        return jsonify({
            "success": True,
            "message": "Salary added successfully",
            "salary_id": salary_id,
            "salary_month": salary_month
        }), 201

    except Exception as e:
        if conn:
            conn.rollback()
        print("Add Salary Error:", repr(e))

        if getattr(e, "errno", None) == 1062:
            return jsonify({
                "success": False,
                "message": "Salary already exists for this employee and month"
            }), 409

        return jsonify({
            "success": False,
            "message": "Unable to add salary"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# UPDATE CURRENT MONTH SALARY ONLY
@hr_bp.route("/salary/<int:salary_id>", methods=["PUT"])
@token_required
def update_salary(salary_id):
    data = request.get_json(silent=True) or {}
    salary = parse_salary_amount(data.get("salary"))

    if salary is None:
        return jsonify({
            "success": False,
            "message": "Enter a valid salary greater than zero"
        }), 400

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT id
            FROM employee_salaries
            WHERE id = %s
        """, (salary_id,))
        record = cursor.fetchone()

        if not record:
            return jsonify({
                "success": False,
                "message": "Salary record not found"
            }), 404

        cursor.execute("""
            UPDATE employee_salaries
            SET salary = %s
            WHERE id = %s
        """, (salary, salary_id))

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Salary updated successfully"
        }), 200

    except Exception as e:
        if conn:
            conn.rollback()
        print("Update Salary Error:", repr(e))
        return jsonify({
            "success": False,
            "message": "Unable to update salary"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# DELETE CURRENT MONTH SALARY ONLY
@hr_bp.route("/salary/<int:salary_id>", methods=["DELETE"])
@token_required
def delete_salary(salary_id):
    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT id
            FROM employee_salaries
            WHERE id = %s
        """, (salary_id,))
        record = cursor.fetchone()

        if not record:
            return jsonify({
                "success": False,
                "message": "Salary record not found"
            }), 404

        cursor.execute(
            "DELETE FROM employee_salaries WHERE id = %s",
            (salary_id,)
        )
        conn.commit()

        return jsonify({
            "success": True,
            "message": "Salary deleted successfully"
        }), 200

    except Exception as e:
        if conn:
            conn.rollback()
        print("Delete Salary Error:", repr(e))
        return jsonify({
            "success": False,
            "message": "Unable to delete salary"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# GET MONTHS THAT HAVE SALARY RECORDS
@hr_bp.route("/salary/months", methods=["GET"])
@token_required
def get_salary_months():
    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT DISTINCT salary_month
            FROM employee_salaries
            WHERE salary_month IS NOT NULL
              AND salary_month REGEXP '^[0-9]{4}-(0[1-9]|1[0-2])$'
            ORDER BY salary_month DESC
        """)

        months = [str(row["salary_month"]) for row in cursor.fetchall()]
        return jsonify({"success": True, "months": months}), 200

    except Exception as e:
        print("Salary Months Error:", repr(e))
        return jsonify({
            "success": False,
            "message": "Unable to fetch salary months"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# GET MONTH-WISE TOTALS FOR CHART
@hr_bp.route("/salary/monthly-summary", methods=["GET"])
@token_required
def get_monthly_salary_summary():
    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT
                salary_month,
                COUNT(DISTINCT employee_id) AS total_employees,
                COALESCE(SUM(salary), 0) AS total_salary
            FROM employee_salaries
            WHERE salary_month IS NOT NULL
            GROUP BY salary_month
            ORDER BY salary_month ASC
        """)

        rows = cursor.fetchall()
        for row in rows:
            row["salary_month"] = str(row["salary_month"])
            row["total_employees"] = int(row["total_employees"] or 0)
            row["total_salary"] = float(row["total_salary"] or 0)

        return jsonify({
            "success": True,
            "monthly_summary": rows
        }), 200

    except Exception as e:
        print("Monthly Salary Summary Error:", repr(e))
        return jsonify({
            "success": False,
            "message": "Unable to fetch monthly salary summary"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# GET REPORT FOR A SELECTED MONTH
@hr_bp.route("/salary/reports", methods=["GET"])
@token_required
def get_salary_report():
    month = request.args.get("month", "").strip()

    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
        return jsonify({
            "success": False,
            "message": "Select a valid month in YYYY-MM format"
        }), 400

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                COUNT(DISTINCT employee_id) AS total_employees,
                COALESCE(SUM(salary), 0) AS total_salary,
                COALESCE(MAX(salary), 0) AS highest_salary,
                COALESCE(MIN(salary), 0) AS lowest_salary,
                COALESCE(AVG(salary), 0) AS average_salary
            FROM employee_salaries
            WHERE salary_month = %s
        """, (month,))
        summary = cursor.fetchone()

        cursor.execute("""
            SELECT
                s.id,
                s.employee_id,
                COALESCE(e.employee_name, s.employee_name) AS employee_name,
                s.salary,
                s.salary_month
            FROM employee_salaries s
            LEFT JOIN employees e ON e.id = s.employee_id
            WHERE s.salary_month = %s
            ORDER BY employee_name ASC, s.id ASC
        """, (month,))

        records = cursor.fetchall()
        for item in records:
            item["salary"] = float(item["salary"] or 0)
            item["salary_month"] = str(item["salary_month"])

        return jsonify({
            "success": True,
            "month": month,
            "total_employees": int(summary["total_employees"] or 0),
            "total_salary": float(summary["total_salary"] or 0),
            "highest_salary": float(summary["highest_salary"] or 0),
            "lowest_salary": float(summary["lowest_salary"] or 0),
            "average_salary": float(summary["average_salary"] or 0),
            "records": records
        }), 200

    except Exception as e:
        print("Salary Report Error:", repr(e))
        return jsonify({
            "success": False,
            "message": "Unable to generate salary report"
        }), 500

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()
