from flask import Flask, request, jsonify, session
from flask_cors import CORS
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash

from opperation import get_users, register, auth_user, create_otp, verify_otp
from api.token import generate_token, session_token, verify_token, get_configured_secret
from api.utils import safe_print
from api.auth_middleware import require_auth
from api.security import (
    rate_limit,
    validate_password_strength,
    validate_reset_password,
    validate_email,
    validate_username,
    sanitize_string,
    add_security_headers,
    log_security_event,
    get_client_ip,
)
from api.rbac import require_role, require_admin, get_user_role, is_admin, ROLES, VALID_ROLES
from api.db import execute_query
from api.admin_db import init_admin_db
from api.admin import (
    get_admin_dashboard_stats,
    get_all_users_admin,
    admin_create_user,
    admin_update_user,
    admin_toggle_user_status,
    admin_delete_user,
    get_admin_all_sessions,
    admin_revoke_session,
    admin_revoke_all_user_sessions,
    get_admin_login_activity,
    get_audit_logs,
    get_admin_settings,
    get_runtime_security_settings,
    update_admin_settings,
    get_roles_overview,
    get_admin_connected_apps,
    admin_toggle_connected_app,
    admin_disconnect_connected_app,
    record_audit_log,
)
from api.dashboard import (
    get_dashboard_overview,
    get_recent_login_activity,
    get_active_sessions,
    get_active_sessions_endpoint_data,
    revoke_session,
    revoke_other_sessions,
    get_connected_applications,
    disconnect_application,
    reconnect_application,
    record_connected_app_signin,
    get_security_checklist,
    calculate_security_score,
    get_user_profile,
    update_security_settings,
    record_login_activity,
    create_user_session,
    ensure_default_user_dashboard_data,
)
from api.webauthn_service import (
    get_passkey_registration_options,
    verify_and_save_passkey_registration,
    get_passkey_authentication_options,
    verify_passkey_authentication,
    get_user_passkeys,
    delete_user_passkey,
    rename_user_passkey,
)
from api.password_reset import (
    request_password_reset,
    verify_reset_otp as verify_password_reset_otp,
    complete_password_reset,
)
from api.reset_db import init_reset_db
from flask import g

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")
load_dotenv()

app = Flask(__name__)
app.secret_key = get_configured_secret()
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # Enforce 1 MB request body limit

cors_origins_env = os.getenv("CORS_ORIGINS", "")
if cors_origins_env:
    allowed_origins = [o.strip() for o in cors_origins_env.split(",") if o.strip()]
else:
    allowed_origins = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5000",
        "http://127.0.0.1:5000",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
    ]

CORS(app, resources={r"/*": {"origins": allowed_origins}}, supports_credentials=True)


@app.after_request
def apply_security_headers(response):
    """Enforce defense-in-depth HTTP security headers on all responses."""
    return add_security_headers(response)


@app.route("/", methods=["GET"])
@app.route("/api", methods=["GET"])
@app.route("/api/health", methods=["GET"])
@app.route("/health", methods=["GET"])
def health_check():
    return jsonify({
        "status": "ok",
        "service": "Vault Auth Backend",
        "version": "1.0.0",
        "docs": "/docs",
        "openapi": "/openapi.json"
    }), 200


@app.route("/api/users", methods=["GET"])
@require_auth
@require_admin
def users():
    try:
        user_list = get_users(None)
        if user_list is not None:
            return jsonify(user_list)
        else:
            return jsonify({"message": "Error getting users"}), 500
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/users/<int:uid>", methods=["GET"])
@require_auth
def users_id(uid):
    try:
        caller_uid = g.user.get("uid")
        if caller_uid != uid and get_user_role(caller_uid) != "admin":
            return jsonify({"success": False, "message": "Access denied. Insufficient role permissions."}), 403
        user = get_users(uid)
        if user is not None:
            return jsonify(user)
        else:
            return jsonify({"message": "Error: User not found"}), 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/users/<string:id>", methods=["GET"])
@require_auth
def username(id):
    try:
        caller_uid = g.user.get("uid")
        caller_username = (g.user.get("username") or "").lower()
        caller_email = (g.user.get("email") or "").lower()
        target_clean = str(id).strip().lower()
        if target_clean not in (caller_username, caller_email) and get_user_role(caller_uid) != "admin":
            return jsonify({"success": False, "message": "Access denied. Insufficient role permissions."}), 403
        user = get_users(id)
        if user is not None:
            return jsonify(user)
        else:
            return jsonify({"message": "Error: User not found"}), 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


def _build_otp_challenge_response(identifier, intro_text, allow_delivery_recovery=False):
    """Generate an OTP challenge and build a standardized JSON response tuple."""
    if app.config.get("TESTING"):
        otp_exp = 300
        otp_info, otp_err = create_otp(identifier)
    else:
        otp_exp = get_runtime_security_settings().get("otp_expiry_seconds", 300)
        otp_info, otp_err = create_otp(identifier, expires_in_seconds=otp_exp)

    if isinstance(otp_info, dict) and otp_info.get("rate_limited"):
        return jsonify({"message": otp_err, "retry_after": otp_info.get("retry_after", 900)}), 429
    if isinstance(otp_info, dict) and otp_info.get("cooldown_remaining"):
        return jsonify({
            "message": otp_err,
            "retry_after": otp_info.get("cooldown_remaining"),
            "cooldown": otp_info.get("cooldown_remaining"),
        }), 429

    if otp_err or (isinstance(otp_info, dict) and otp_info.get("email_sent") is False):
        err_detail = (otp_info or {}).get("email_err") or otp_err or "Email could not be delivered"
        if not allow_delivery_recovery:
            return jsonify({"message": f"Two-factor OTP delivery failed: {err_detail}"}), 500
        masked = mask_email(identifier)
        return jsonify({
            "success": True,
            "otp_required": True,
            "requires_otp": True,
            "identifier": identifier,
            "email_masked": masked,
            "email_sent": False,
            "expires_in": otp_exp,
            "cooldown": 0,
            "message": f"Account created, but verification email could not be sent: {err_detail}. Please click Resend code to try again.",
        }), 200

    target_email = (otp_info or {}).get("email") or identifier
    masked = mask_email(target_email)
    return jsonify({
        "success": True,
        "otp_required": True,
        "requires_otp": True,
        "identifier": target_email,
        "email_masked": masked,
        "email_sent": True,
        "expires_in": (otp_info or {}).get("expires_in", otp_exp),
        "cooldown": (otp_info or {}).get("cooldown", 60),
        "message": f"{intro_text} {masked}.",
    }), 200


@app.route("/api/register", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60, key_prefix="register")
def create_user():
    data = request.get_json()
    if data is None:
        return jsonify({"message": "Data is null"}), 400

    username = data.get("username")
    password = data.get("password")
    email = data.get("email")

    if not username or not password or not email:
        return jsonify({"message": "Username, email, and password are required"}), 400

    # Password Policy: Minimum configured length (at least 8 chars), reject trivial passwords
    min_len = 8 if app.config.get("TESTING") else get_runtime_security_settings().get("password_min_length", 8)
    is_valid, pwd_strength, pwd_errors = validate_password_strength(password, min_length=min_len)
    if not is_valid:
        log_security_event("REGISTRATION_REJECTED", details=f"reason=weak_password username={username}")
        return jsonify({
            "message": "Password does not meet security requirements.",
            "errors": pwd_errors
        }), 400

    # Validate email
    try:
        data["email"] = validate_email(email)
    except ValueError as ve:
        return jsonify({"message": f"Invalid email: {ve}"}), 400

    # Validate username
    try:
        data["username"] = validate_username(username)
    except ValueError as ve:
        return jsonify({"message": f"Invalid username: {ve}"}), 400

    # Sanitize optional full_name / phone if provided
    raw_name = data.get("fullName") or data.get("full_name") or data.get("name")
    if raw_name:
        try:
            data["full_name"] = sanitize_string(raw_name, max_length=100)
        except ValueError as ve:
            return jsonify({"message": f"Invalid name: {ve}"}), 400

    phone = data.get("phone")
    if phone:
        try:
            data["phone"] = sanitize_string(phone, max_length=20)
        except ValueError as ve:
            return jsonify({"message": f"Invalid phone: {ve}"}), 400

    try:
        result = register(data)
        if result is False:
            log_security_event("REGISTRATION_FAILED", details=f"username={username}")
            return jsonify({"message": "Registration failed. Username or email may already be taken."}), 400
        log_security_event("REGISTRATION_SUCCESS", details=f"username={username}")

        explicit_otp = data.get("require_otp")
        if explicit_otp is not None:
            should_send_otp = bool(explicit_otp)
        elif app.config.get("TESTING"):
            should_send_otp = False
        else:
            # Verification is mandatory in production (PRD FR-05/FR-08).
            should_send_otp = True
        if should_send_otp:
            return _build_otp_challenge_response(
                data["email"],
                "Account created! Verification code sent to",
                allow_delivery_recovery=True,
            )

        return jsonify(result), 200
    except Exception as e:
        safe_print(f"Registration error: {e}")
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/login", methods=["POST"])
@rate_limit(max_requests=15, window_seconds=60, key_prefix="login")
def login():
    data = request.get_json()
    if data is None:
        return jsonify({"message": "Data is null"}), 400

    raw_login = data.get("login") or data.get("username") or data.get("email") or ""
    login_identifier = str(raw_login).strip()
    if "@" in login_identifier:
        login_identifier = login_identifier.lower()
    password = data.get("password")
    if not login_identifier or not password:
        return jsonify({"message": "User not found"}), 404

    try:
        result = auth_user(login_identifier, password)
        if not result or (isinstance(result, str) and result.startswith("Error")):
            user_rec = None
            try:
                user_rec = get_users(login_identifier)
                if user_rec and len(user_rec) > 0:
                    record_login_activity(user_rec[0]["uid"], request, status="Failed")
            except Exception:
                pass
            log_security_event("LOGIN_FAILED", details=f"identifier={login_identifier}")
            # Never reveal whether the email exists (FR-04 / SEC-04).
            if user_rec and len(user_rec) > 0 and user_rec[0].get("is_active") is False:
                return jsonify({"message": "Account is deactivated. Please contact your administrator."}), 403
            return jsonify({"message": "Invalid email or password. Passwords are case-sensitive."}), 401
    except Exception as e:
        safe_print(f"Login error: {e}")
        return jsonify({"message": f"Error: {e}"}), 500

    try:
        email_val = None
        full_name_val = None
        role_val = "user"
        if isinstance(result, dict):
            uid = result.get("uid") or result.get("id") or 0
            user = result.get("username") or result.get("user") or login_identifier
            email_val = result.get("email")
            full_name_val = result.get("full_name")
            role_val = result.get("role") or "user"
        else:
            user_record = get_users(login_identifier)
            if user_record and len(user_record) > 0 and isinstance(user_record[0], dict):
                uid = user_record[0].get("uid") or user_record[0].get("id") or 0
                user = user_record[0].get("username") or user_record[0].get("user") or login_identifier
                email_val = user_record[0].get("email")
                full_name_val = user_record[0].get("full_name")
                role_val = user_record[0].get("role") or "user"
            else:
                uid = 0
                user = login_identifier

        runtime_cfg = {} if app.config.get("TESTING") else get_runtime_security_settings()
        timeout_seconds = runtime_cfg.get("session_timeout") or int(os.getenv("TOKEN_EXPIRATION", "3600") or 3600)

        # A session is only created after password AND OTP (FR-05 / FR-08).
        # OTP is mandatory in production; TESTING keeps the direct-password
        # path available for unit tests, and require_otp can force the step.
        if app.config.get("TESTING"):
            require_otp = bool(data.get("require_otp"))
        else:
            require_otp = True
        if require_otp:
            return _build_otp_challenge_response(
                email_val or user or login_identifier,
                "Two-factor verification required. Code sent to",
                allow_delivery_recovery=False,
            )

        token_res = generate_token({"username": user, "uid": uid, "role": role_val})
        raw_token = token_res[0] if isinstance(token_res, tuple) else token_res
        s_token = session_token(raw_token, expiration_seconds=timeout_seconds)
        session["token"] = s_token

        # Record successful session, connected app usage & activity for dashboard
        try:
            if uid:
                user_ctx = {"username": user, "uid": uid, "email": email_val}
                record_login_activity(uid, request, status="Success")
                create_user_session(uid, s_token, request)
                ensure_default_user_dashboard_data(uid, user_ctx)
                record_connected_app_signin(
                    uid,
                    user_ctx,
                    req=request,
                    client_app=data.get("client_app") or data.get("app_key"),
                )
        except Exception as e:
            safe_print(f"Session tracking notice: {e}")

        log_security_event("LOGIN_SUCCESS", uid=uid, details=f"username={user}")
        response = jsonify({
            "message": "Login successful",
            "token": s_token,
            "user": {
                "uid": uid,
                "username": user,
                "email": email_val,
                "full_name": full_name_val,
                "role": role_val,
            },
        })
        response.set_cookie(
            "token",
            s_token,
            httponly=True,
            samesite="Lax",
            max_age=int(timeout_seconds)
        )
        return response, 200
    except Exception as e:
        safe_print(f"Login token error: {e}")
        return jsonify({"message": f"Error: {e}"}), 500


def mask_email(email):
    if not email or "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked_local}@{domain}"


@app.route("/api/otp/send", methods=["POST"])
@app.route("/api/login/otp/send", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60, key_prefix="otp_send")
def send_otp():
    data = request.get_json() if request.is_json else {}
    if not data:
        return jsonify({"message": "Request body cannot be empty"}), 400

    identifier = (
        data.get("identifier")
        or data.get("login")
        or data.get("username")
        or data.get("email")
    )

    if not identifier:
        return jsonify({"message": "Identifier (username or email) is required"}), 400

    if app.config.get("TESTING"):
        otp_info, err = create_otp(identifier)
    else:
        otp_exp = get_runtime_security_settings().get("otp_expiry_seconds", 300)
        otp_info, err = create_otp(identifier, expires_in_seconds=otp_exp)
    if err == "User not found":
        log_security_event("OTP_SEND_FAILED", details=f"identifier={identifier} reason=not_found")
        return jsonify({"message": "User not found"}), 404
    elif err == "Account is deactivated":
        log_security_event("OTP_SEND_BLOCKED", details=f"identifier={identifier} reason=deactivated")
        return jsonify({"message": "Account is deactivated. Please contact your administrator."}), 403
    elif isinstance(otp_info, dict) and otp_info.get("rate_limited"):
        return jsonify({
            "message": err,
            "retry_after": otp_info.get("retry_after", 900)
        }), 429
    elif isinstance(otp_info, dict) and otp_info.get("cooldown_remaining"):
        return jsonify({
            "message": err,
            "retry_after": otp_info.get("cooldown_remaining"),
            "cooldown": otp_info.get("cooldown_remaining")
        }), 429
    elif err:
        return jsonify({"message": f"Error: {err}"}), 500

    # If real email dispatch failed (e.g. Plunk API error)
    if otp_info.get("email_sent") is False:
        err_detail = otp_info.get("email_err") or "Email could not be delivered"
        log_security_event("OTP_DELIVERY_FAILED", details=f"identifier={identifier} err={err_detail}")
        return jsonify({
            "message": f"Email delivery failed: {err_detail}.",
            "error": err_detail,
            "email_sent": False
        }), 500

    user_email = otp_info["email"]
    masked = mask_email(user_email)

    response_data = {
        "message": f"OTP sent to {masked}",
        "identifier": identifier,
        "email_masked": masked,
        "expires_in": otp_info.get("expires_in", 300),
        "cooldown": otp_info.get("cooldown", 60),
        "email_sent": otp_info.get("email_sent", False)
    }

    log_security_event("OTP_SENT_SUCCESS", details=f"identifier={identifier} email={masked}")
    return jsonify(response_data), 200


@app.route("/api/forgot-password", methods=["POST"])
@app.route("/api/auth/forgot-password", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60, key_prefix="forgot_pw")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = data.get("email") or data.get("identifier") or data.get("login")
    if not email:
        return jsonify({"message": "Email address is required", "success": False}), 400

    client_ip = get_client_ip(request)
    payload, _, status = request_password_reset(email, client_ip=client_ip, enforce_cooldown=False)
    return jsonify(payload), status


@app.route("/api/auth/resend-reset-otp", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60, key_prefix="resend_reset_otp")
def resend_reset_otp():
    data = request.get_json(silent=True) or {}
    email = data.get("email") or data.get("identifier") or data.get("login")
    if not email:
        return jsonify({"message": "Email address is required", "success": False}), 400

    client_ip = get_client_ip(request)
    payload, _, status = request_password_reset(email, client_ip=client_ip, enforce_cooldown=True)
    return jsonify(payload), status


@app.route("/api/auth/verify-reset-otp", methods=["POST"])
@rate_limit(max_requests=15, window_seconds=60, key_prefix="verify_reset_otp")
def verify_reset_otp_endpoint():
    data = request.get_json(silent=True) or {}
    email = data.get("email") or data.get("identifier")
    otp_code = data.get("otp") or data.get("code") or data.get("otp_code")

    if not email or not otp_code:
        return jsonify({"message": "Email and verification code are required", "success": False}), 400

    client_ip = get_client_ip(request)
    payload, _, status = verify_password_reset_otp(email, otp_code, client_ip=client_ip)
    return jsonify(payload), status


@app.route("/api/reset-password", methods=["POST"])
@app.route("/api/auth/reset-password", methods=["POST"])
@rate_limit(max_requests=10, window_seconds=60, key_prefix="reset_pw")
def reset_password():
    data = request.get_json(silent=True) or {}
    reset_token = data.get("reset_token") or data.get("token")
    new_password = data.get("new_password") or data.get("password")
    confirm_password = data.get("confirm_password") or data.get("confirmPassword")

    if not reset_token or not new_password:
        return jsonify({
            "message": "Reset authorization token and new password are required",
            "success": False,
        }), 400

    client_ip = get_client_ip(request)
    payload, _, status = complete_password_reset(
        reset_token,
        new_password,
        confirm_password=confirm_password,
        client_ip=client_ip,
    )
    return jsonify(payload), status


@app.route("/api/auth/change-password", methods=["POST"])
@require_auth
@rate_limit(max_requests=10, window_seconds=60, key_prefix="change_pw")
def change_password():
    """Change password for an authenticated user and revoke other active sessions."""
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password") or data.get("currentPassword") or ""
    new_password = data.get("new_password") or data.get("newPassword") or ""
    confirm_password = data.get("confirm_password") or data.get("confirmPassword")

    if not current_password or not new_password:
        return jsonify({
            "success": False,
            "message": "Current password and new password are required.",
        }), 400

    if confirm_password is not None and new_password != confirm_password:
        return jsonify({
            "success": False,
            "message": "New password and confirmation do not match.",
        }), 400

    min_len = 8 if app.config.get("TESTING") else get_runtime_security_settings().get("password_min_length", 8)
    is_valid, strength, pwd_errors = validate_reset_password(new_password, min_length=min_len)
    if not is_valid:
        return jsonify({
            "success": False,
            "message": pwd_errors[0] if pwd_errors else "Password does not meet complexity requirements.",
            "errors": pwd_errors,
        }), 400

    uid = g.user["uid"]
    username_val = g.user.get("username")
    client_ip = get_client_ip(request)

    try:
        rows = execute_query("SELECT password, is_active FROM users WHERE uid = %s LIMIT 1", (uid,))
        if not isinstance(rows, list) or len(rows) == 0:
            return jsonify({"success": False, "message": "User account not found."}), 404

        user_row = rows[0]
        if user_row.get("is_active") is False:
            return jsonify({"success": False, "message": "Account is deactivated."}), 403

        stored_pwd = user_row.get("password") or ""
        try:
            current_matches = check_password_hash(stored_pwd, str(current_password))
        except Exception:
            current_matches = False

        if not current_matches:
            log_security_event("PASSWORD_CHANGE_FAILED", uid=uid, ip=client_ip, details="reason=wrong_current_password")
            return jsonify({"success": False, "message": "Current password is incorrect."}), 401

        if current_password == new_password:
            return jsonify({"success": False, "message": "New password must differ from current password."}), 400

        new_hash = generate_password_hash(str(new_password))
        res = execute_query("UPDATE users SET password = %s WHERE uid = %s", (new_hash, uid))
        if isinstance(res, str) and res.startswith("Error:"):
            return jsonify({"success": False, "message": "Unable to update password."}), 500

        try:
            execute_query(
                "UPDATE user_security_settings SET password_last_changed = NOW(), password_strength = %s WHERE uid = %s",
                (strength, uid),
            )
            execute_query(
                "UPDATE active_sessions SET is_active = FALSE, revoked_at = NOW() WHERE uid = %s AND session_token != %s AND is_active = TRUE",
                (uid, g.token),
            )
        except Exception:
            pass

        log_security_event("PASSWORD_CHANGED", uid=uid, ip=client_ip, details="other_sessions_revoked=true")
        record_audit_log(
            "PASSWORD_CHANGED",
            actor_uid=uid,
            actor_username=username_val,
            target_uid=uid,
            target_username=username_val,
            ip_address=client_ip,
            details="Authenticated password change; other sessions revoked",
        )
        return jsonify({
            "success": True,
            "message": "Password updated successfully. Other active sessions have been signed out.",
        }), 200
    except Exception as e:
        safe_print(f"[Change Password Error]: {e}")
        return jsonify({"success": False, "message": "Password update failed."}), 500



@app.route("/api/otp/verify", methods=["POST"])
@app.route("/api/login/otp/verify", methods=["POST"])
@app.route("/api/login/otp", methods=["POST"])
@rate_limit(max_requests=15, window_seconds=60, key_prefix="otp_verify")
def verify_otp_endpoint():
    data = request.get_json() if request.is_json else {}
    if not data:
        return jsonify({"message": "Request body cannot be empty"}), 400

    identifier = (
        data.get("identifier")
        or data.get("login")
        or data.get("username")
        or data.get("email")
    )
    otp_code = (
        data.get("otp")
        or data.get("code")
        or data.get("otp_code")
    )

    if not identifier or not otp_code:
        return jsonify({"message": "Both identifier and OTP code are required"}), 400
    if len(str(otp_code).strip()) != 6 or not str(otp_code).strip().isdigit():
        return jsonify({"message": "Invalid or expired OTP"}), 401

    if app.config.get("TESTING"):
        user, err = verify_otp(identifier, otp_code)
    else:
        max_att = get_runtime_security_settings().get("max_failed_attempts", 5)
        user, err = verify_otp(identifier, otp_code, max_attempts=max_att)
    if err == "User not found":
        log_security_event("OTP_VERIFY_FAILED", details=f"identifier={identifier} reason=not_found")
        return jsonify({"message": "User not found"}), 404
    elif err == "Account is deactivated":
        log_security_event("OTP_VERIFY_BLOCKED", details=f"identifier={identifier} reason=deactivated")
        return jsonify({"message": "Account is deactivated"}), 403
    elif err or not user:
        err_msg = err if (isinstance(err, str) and err) else "Invalid or expired OTP"
        log_security_event("OTP_VERIFY_FAILED", details=f"identifier={identifier} reason={err_msg}")
        return jsonify({"message": err_msg}), 401

    try:
        uid = user.get("uid") or 0
        username = user.get("username") or identifier
        role_val = user.get("role") or (get_user_role(uid) if uid else "user") or "user"
        runtime_cfg = {} if app.config.get("TESTING") else get_runtime_security_settings()
        timeout_seconds = runtime_cfg.get("session_timeout") or int(os.getenv("TOKEN_EXPIRATION", "3600") or 3600)

        token_res = generate_token({"username": username, "uid": uid, "role": role_val})
        raw_token = token_res[0] if isinstance(token_res, tuple) else token_res
        s_token = session_token(raw_token, expiration_seconds=timeout_seconds)
        session["token"] = s_token

        # Record verified OTP session, connected app usage & activity for dashboard
        try:
            if uid:
                record_login_activity(uid, request, status="Success")
                create_user_session(uid, s_token, request)
                ensure_default_user_dashboard_data(uid, user)
                record_connected_app_signin(
                    uid,
                    user,
                    req=request,
                    client_app=data.get("client_app") or data.get("app_key"),
                )
        except Exception as e:
            safe_print(f"OTP session tracking notice: {e}")

        log_security_event("OTP_VERIFY_SUCCESS", uid=uid, details=f"username={username}")
        response = jsonify({
            "message": "OTP login successful",
            "token": s_token,
            "user": {
                "uid": uid,
                "username": username,
                "email": user.get("email"),
                "full_name": user.get("full_name"),
                "role": role_val,
            }
        })
        response.set_cookie(
            "token",
            s_token,
            httponly=True,
            samesite="Lax",
            max_age=int(timeout_seconds)
        )
        return response, 200
    except Exception as e:
        safe_print(f"OTP token generation error: {e}")
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/verify", methods=["GET", "POST"])
def verify():
    auth_header = request.headers.get("Authorization")
    token = None
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
    elif request.is_json and request.get_json():
        token = request.get_json().get("token")
    elif request.args.get("token"):
        token = request.args.get("token")
    else:
        token = session.get("token") or request.cookies.get("token")

    if not token:
        return jsonify({"valid": False, "message": "Invalid or expired token"}), 401

    token = str(token).strip()
    if not verify_token(token):
        return jsonify({"valid": False, "message": "Invalid or expired token"}), 401

    # A valid signature is not enough: the token must correspond to a live
    # server-side session. Fail closed when the session is missing or the
    # lookup fails, otherwise forged/nonexistent tokens are reported as valid.
    try:
        sess_rows = execute_query(
            "SELECT id, is_active, expires_at FROM active_sessions WHERE session_token = %s ORDER BY id DESC LIMIT 1",
            (token,)
        )
        if not isinstance(sess_rows, list) or len(sess_rows) == 0:
            return jsonify({"valid": False, "message": "No active session found for this token"}), 401

        sess = sess_rows[0]
        if sess.get("is_active") is False:
            return jsonify({"valid": False, "message": "Session has been revoked or logged out"}), 401
        exp_dt = sess.get("expires_at")
        if isinstance(exp_dt, str):
            try:
                exp_dt = datetime.fromisoformat(exp_dt)
            except Exception:
                exp_dt = None
        utc_now = datetime.now(timezone.utc).replace(tzinfo=None)
        if isinstance(exp_dt, datetime) and exp_dt <= utc_now:
            return jsonify({"valid": False, "message": "Session has expired"}), 401
    except Exception as e:
        safe_print(f"[Verify Session Check]: {e}")
        return jsonify({"valid": False, "message": "Unable to validate session"}), 401

    return jsonify({"valid": True, "message": "Token is valid", "token": token}), 200


@app.route("/api/logout", methods=["POST"])
def logout():
    token = None
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
    elif request.is_json and request.get_json():
        token = request.get_json().get("token")
    elif request.args.get("token"):
        token = request.args.get("token")
    else:
        token = session.get("token") or request.cookies.get("token")

    if token:
        try:
            execute_query(
                "UPDATE active_sessions SET is_active = FALSE, revoked_at = NOW() WHERE session_token = %s",
                (token,)
            )
            log_security_event("LOGOUT_SESSION_INVALIDATED", details="Session explicitly deactivated in DB")
        except Exception as e:
            try:
                execute_query(
                    "UPDATE active_sessions SET is_active = FALSE WHERE session_token = %s",
                    (token,)
                )
            except Exception:
                pass
            safe_print(f"[Logout Session Invalidation]: {e}")

    session.pop("token", None)
    response = jsonify({"message": "Logout successful"})
    response.set_cookie("token", "", expires=0)
    return response, 200


# ==============================================================================
# Role-Based Access Control (RBAC) & Enterprise Admin Endpoints
# ==============================================================================

@app.route("/api/user/role", methods=["GET"])
@require_auth
def get_current_user_role():
    """Retrieve the authenticated user's assigned role."""
    try:
        role = get_user_role(g.user["uid"])
        return jsonify({
            "uid": g.user["uid"],
            "username": g.user.get("username"),
            "role": role,
            "role_title": ROLES.get(role, "End User")
        }), 200
    except Exception as e:
        safe_print(f"[RBAC] get role error: {e}")
        return jsonify({"message": "Error retrieving role"}), 500


@app.route("/api/admin/dashboard/stats", methods=["GET"])
@require_auth
@require_admin
def admin_dashboard_stats():
    """Admin: aggregate stats for dashboard overview cards."""
    try:
        stats = get_admin_dashboard_stats()
        record_audit_log("ADMIN_STATS_VIEW", actor_uid=g.user["uid"],
                         actor_username=g.user.get("username"), ip_address=request.remote_addr)
        return jsonify(stats), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/users", methods=["GET"])
@require_auth
@require_admin
def admin_list_users():
    """Enterprise Admin: retrieve employee user directory with roles and filters."""
    try:
        page_arg = request.args.get("page")
        search_arg = request.args.get("search")
        role_arg = request.args.get("role")
        status_arg = request.args.get("status")
        paginate_arg = request.args.get("paginate")

        # If pagination or filtering requested by Admin Dashboard
        if page_arg is not None or paginate_arg == "true" or search_arg or (role_arg and role_arg != "all") or (status_arg and status_arg != "all"):
            page = max(1, int(page_arg or 1))
            per_page = min(100, max(5, int(request.args.get("per_page", 20) or 20)))
            result = get_all_users_admin(search_arg, role_arg, status_arg, page, per_page)
            record_audit_log("ADMIN_DIRECTORY_ACCESSED", actor_uid=g.user["uid"],
                             actor_username=g.user.get("username"), ip_address=request.remote_addr)
            return jsonify(result), 200

        # Unpaginated list for backward compatibility with existing tests
        user_list = get_users(None)
        if user_list is None:
            return jsonify({"message": "Error getting users"}), 500

        sanitized_users = []
        for u in user_list:
            uid = u.get("uid")
            role = get_user_role(uid)
            sanitized_users.append({
                "uid": uid,
                "username": u.get("username"),
                "email": u.get("email"),
                "full_name": u.get("full_name") or u.get("username"),
                "is_active": u.get("is_active", True),
                "role": role,
                "role_title": ROLES.get(role, "End User")
            })
        log_security_event("ADMIN_DIRECTORY_ACCESSED", uid=g.user["uid"])
        return jsonify(sanitized_users), 200
    except Exception as e:
        safe_print(f"[Admin List Users]: {e}")
        return jsonify({"message": "Error retrieving users"}), 500


@app.route("/api/admin/users", methods=["POST"])
@require_auth
@require_admin
def admin_add_user():
    """Admin: create a new user."""
    try:
        data = request.get_json() or {}
        username = str(data.get("username", "")).strip()
        email = str(data.get("email", "")).strip()
        password = str(data.get("password", "")).strip()
        full_name = data.get("full_name") or data.get("fullName")
        phone = data.get("phone")
        role = data.get("role", "user")

        if not username or not email or not password:
            return jsonify({"success": False, "message": "username, email, and password are required"}), 400

        success, result = admin_create_user(username, email, password, full_name, phone, role)
        if success:
            record_audit_log("ADMIN_USER_CREATED", actor_uid=g.user["uid"],
                             actor_username=g.user.get("username"),
                             target_username=username, ip_address=request.remote_addr)
            log_security_event("ADMIN_USER_CREATED", uid=g.user["uid"], details=f"new_user={username}")
            return jsonify({"success": True, "message": "User created", "user": result}), 201
        return jsonify({"success": False, "message": result}), 400
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/users/<int:target_uid>", methods=["PUT"])
@require_auth
@require_admin
def admin_edit_user(target_uid):
    """Admin: update user fields."""
    try:
        data = request.get_json() or {}
        success, msg = admin_update_user(target_uid, data, g.user["uid"])
        if success:
            record_audit_log("ADMIN_USER_UPDATED", actor_uid=g.user["uid"],
                             actor_username=g.user.get("username"), target_uid=target_uid,
                             ip_address=request.remote_addr)
            log_security_event("ADMIN_USER_UPDATED", uid=g.user["uid"], details=f"target_uid={target_uid}")
        return jsonify({"success": success, "message": msg}), 200 if success else 400 if success else 400
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/users/<int:target_uid>/status", methods=["PUT"])
@require_auth
@require_admin
def admin_toggle_status(target_uid):
    """Admin: activate or deactivate a user."""
    try:
        data = request.get_json() or {}
        is_active = bool(data.get("is_active", True))

        # Prevent admin from deactivating themselves
        if target_uid == g.user["uid"] and not is_active:
            return jsonify({"success": False, "message": "Cannot deactivate your own account"}), 400

        success, msg = admin_toggle_user_status(target_uid, is_active, g.user["uid"])
        if success:
            action = "ADMIN_USER_ACTIVATED" if is_active else "ADMIN_USER_DEACTIVATED"
            record_audit_log(action, actor_uid=g.user["uid"], actor_username=g.user.get("username"),
                             target_uid=target_uid, ip_address=request.remote_addr)
            log_security_event(action, uid=g.user["uid"], details=f"target_uid={target_uid}")
        return jsonify({"success": success, "message": msg}), 200 if success else 400 if success else 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/users/<int:target_uid>", methods=["DELETE"])
@require_auth
@require_admin
def admin_remove_user(target_uid):
    """Admin: permanently delete a user."""
    try:
        # Prevent self-deletion
        if target_uid == g.user["uid"]:
            return jsonify({"success": False, "message": "Cannot delete your own account"}), 400

        success, msg = admin_delete_user(target_uid, g.user["uid"])
        if success:
            record_audit_log("ADMIN_USER_DELETED", actor_uid=g.user["uid"],
                             actor_username=g.user.get("username"), target_uid=target_uid,
                             ip_address=request.remote_addr, details=msg)
            log_security_event("ADMIN_USER_DELETED", uid=g.user["uid"], details=f"target_uid={target_uid}")
        return jsonify({"success": success, "message": msg}), 200 if success else 400 if success else 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/roles", methods=["GET"])
@require_auth
@require_admin
def admin_get_roles():
    """Admin: get roles and permissions overview."""
    try:
        result = get_roles_overview()
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/sessions", methods=["GET"])
@require_auth
@require_admin
def admin_get_sessions():
    """Admin: list all sessions across all users."""
    try:
        search = request.args.get("search", "").strip() or None
        status_filter = request.args.get("status", "all")
        page = max(1, int(request.args.get("page", 1) or 1))
        per_page = min(100, max(5, int(request.args.get("per_page", 20) or 20)))
        result = get_admin_all_sessions(search, status_filter, page, per_page, current_token=g.token)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/sessions/<string:session_id>/revoke", methods=["POST"])
@require_auth
@require_admin
def admin_revoke_one_session(session_id):
    """Admin: revoke a specific session."""
    try:
        success, msg = admin_revoke_session(session_id, g.user["uid"])
        if success:
            record_audit_log("ADMIN_SESSION_REVOKED", actor_uid=g.user["uid"],
                             actor_username=g.user.get("username"),
                             details=f"session_id={session_id}", ip_address=request.remote_addr)
        return jsonify({"success": success, "message": msg}), 200 if success else 400 if success else 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/users/<int:target_uid>/sessions/revoke-all", methods=["POST"])
@require_auth
@require_admin
def admin_revoke_user_sessions(target_uid):
    """Admin: revoke all sessions for a specific user."""
    try:
        success, msg = admin_revoke_all_user_sessions(target_uid, g.user["uid"])
        record_audit_log("ADMIN_ALL_SESSIONS_REVOKED", actor_uid=g.user["uid"],
                         actor_username=g.user.get("username"), target_uid=target_uid,
                         ip_address=request.remote_addr)
        return jsonify({"success": success, "message": msg}), 200 if success else 400
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/connected-apps", methods=["GET"])
@require_auth
@require_admin
def admin_list_connected_apps():
    """Admin: live workspace connected applications with user counts, emails, and activity."""
    try:
        data = get_admin_connected_apps()
        return jsonify(data), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/connected-apps/<string:app_key>/toggle", methods=["POST"])
@require_auth
@require_admin
def admin_toggle_app(app_key):
    """Admin: toggle a connected application active/inactive across workspace."""
    try:
        payload = request.get_json(silent=True) or {}
        desired = payload.get("is_active") if "is_active" in payload else None
        target_uid = payload.get("uid")
        success, msg, new_state = admin_toggle_connected_app(app_key, is_active=desired, target_uid=target_uid)
        if success:
            action = "ADMIN_APP_ENABLED" if new_state else "ADMIN_APP_DISABLED"
            record_audit_log(
                action,
                actor_uid=g.user["uid"],
                actor_username=g.user.get("username"),
                details=f"app_key={app_key} is_active={new_state}",
                ip_address=get_client_ip(request),
            )
        return jsonify({"success": success, "message": msg, "is_active": new_state}), 200 if success else 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/connected-apps/<string:app_key>", methods=["DELETE"])
@require_auth
@require_admin
def admin_remove_connected_app(app_key):
    """Admin: disconnect/disable all active user grants for a connected application."""
    try:
        success, msg, new_state = admin_disconnect_connected_app(app_key)
        if success:
            record_audit_log(
                "ADMIN_APP_DISCONNECTED",
                actor_uid=g.user["uid"],
                actor_username=g.user.get("username"),
                details=f"app_key={app_key}",
                ip_address=get_client_ip(request),
            )
        return jsonify({"success": success, "message": msg, "is_active": new_state}), 200 if success else 404
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/login-activity", methods=["GET"])
@require_auth
@require_admin
def admin_get_login_activity():
    """Admin: list login activity across all users."""
    try:
        search = request.args.get("search", "").strip() or None
        status_filter = request.args.get("status", "all")
        date_from = request.args.get("date_from")
        date_to = request.args.get("date_to")
        page = max(1, int(request.args.get("page", 1) or 1))
        per_page = min(100, max(5, int(request.args.get("per_page", 25) or 25)))
        result = get_admin_login_activity(search, status_filter, date_from, date_to, page, per_page)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/audit-logs", methods=["GET"])
@require_auth
@require_admin
def admin_get_audit_logs():
    """Admin: list security audit logs."""
    try:
        search = request.args.get("search", "").strip() or None
        event_filter = request.args.get("event", "all")
        page = max(1, int(request.args.get("page", 1) or 1))
        per_page = min(100, max(5, int(request.args.get("per_page", 25) or 25)))
        result = get_audit_logs(search, event_filter, page, per_page)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/settings", methods=["GET"])
@require_auth
@require_admin
def admin_get_settings():
    """Admin: retrieve non-secret system settings."""
    try:
        settings = get_admin_settings()
        return jsonify(settings), 200
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/settings", methods=["PUT"])
@require_auth
@require_admin
def admin_update_settings():
    """Admin: update allowed system settings."""
    try:
        data = request.get_json() or {}
        success, msg = update_admin_settings(data, g.user["uid"])
        if success:
            record_audit_log("ADMIN_SETTINGS_UPDATED", actor_uid=g.user["uid"],
                             actor_username=g.user.get("username"), ip_address=request.remote_addr,
                             details=f"keys={list(data.keys())}")
        return jsonify({"success": success, "message": msg}), 200 if success else 400
    except Exception as e:
        return jsonify({"message": f"Error: {e}"}), 500


@app.route("/api/admin/users/<int:target_uid>/role", methods=["PUT"])
@require_auth
@require_admin
def admin_update_user_role(target_uid):
    """Enterprise Admin: update a target employee's role."""
    try:
        data = request.get_json() or {}
        new_role = str(data.get("role", "")).lower().strip()
        if new_role not in VALID_ROLES:
            return jsonify({
                "success": False,
                "message": f"Invalid role. Allowed roles are: {list(VALID_ROLES)}"
            }), 400

        target_user = get_users(target_uid)
        if not target_user:
            return jsonify({"success": False, "message": "Target user not found"}), 404

        # Prevent lockout: Cannot demote the last remaining admin
        if target_uid == g.user["uid"] and new_role != "admin":
            admin_count_res = execute_query("SELECT COUNT(*) as count FROM users WHERE role = 'admin'")
            admin_count = admin_count_res[0].get("count", 0) if (isinstance(admin_count_res, list) and len(admin_count_res) > 0 and isinstance(admin_count_res[0], dict)) else 1
            if admin_count <= 1:
                return jsonify({
                    "success": False,
                    "message": "Cannot demote the last remaining administrator."
                }), 400

        res = execute_query("UPDATE users SET role = %s WHERE uid = %s", (new_role, target_uid))
        if isinstance(res, str) and res.startswith("Error:"):
            return jsonify({"message": f"Database error: {res}"}), 500

        # Synchronize role in user_security_settings as well
        execute_query("UPDATE user_security_settings SET role = %s WHERE uid = %s", (ROLES.get(new_role, "End user"), target_uid))
        log_security_event(
            "ADMIN_ROLE_CHANGE",
            uid=g.user["uid"],
            details=f"target_uid={target_uid} new_role={new_role}"
        )
        return jsonify({
            "success": True,
            "message": f"User role successfully updated to '{new_role}'",
            "uid": target_uid,
            "role": new_role
        }), 200
    except Exception as e:
        safe_print(f"[Admin Set Role]: {e}")
        return jsonify({"message": "Error updating user role"}), 500


@app.route("/openapi.json", methods=["GET"])
@app.route("/api/openapi.json", methods=["GET"])
def openapi_spec():
    spec_path = Path(__file__).resolve().parent / "openapi.json"
    if spec_path.exists():
        with open(spec_path, "r", encoding="utf-8") as f:
            return jsonify(json.load(f))
    return jsonify({"message": "OpenAPI specification not found"}), 404


@app.route("/docs", methods=["GET"])
@app.route("/api/docs", methods=["GET"])
def swagger_ui():
    html_content = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Vault Auth API Documentation</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.onload = () => {
      window.ui = SwaggerUIBundle({
        url: '/openapi.json',
        dom_id: '#swagger-ui',
      });
    };
  </script>
</body>
</html>"""
    return html_content, 200, {"Content-Type": "text/html"}


# ==============================================================================
# Dashboard API Endpoints (Protected by @require_auth)
# ==============================================================================

@app.route("/api/dashboard/overview", methods=["GET"])
@require_auth
def dashboard_overview():
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        data = get_dashboard_overview(g.user["uid"], g.token)
        return jsonify(data), 200
    except Exception as e:
        safe_print(f"Overview error: {e}")
        return jsonify({"message": f"Error retrieving overview: {e}"}), 500


@app.route("/api/dashboard/login-activity", methods=["GET"])
@require_auth
def dashboard_login_activity():
    try:
        limit = int(request.args.get("limit", 10))
        status_filter = request.args.get("status")
        activities = get_recent_login_activity(g.user["uid"], limit=limit, filter_status=status_filter)
        return jsonify(activities), 200
    except Exception as e:
        safe_print(f"Login activity error: {e}")
        return jsonify({"message": f"Error retrieving login activity: {e}"}), 500


@app.route("/api/sessions", methods=["GET"])
@require_auth
def list_sessions():
    try:
        sessions = get_active_sessions(g.user["uid"], g.token)
        return jsonify(sessions), 200
    except Exception as e:
        safe_print(f"Sessions error: {e}")
        return jsonify({"message": f"Error retrieving sessions: {e}"}), 500


@app.route("/api/sessions/active", methods=["GET"])
@require_auth
def active_sessions_summary():
    """Return strictly verified active and valid device sessions for the authenticated user."""
    try:
        data = get_active_sessions_endpoint_data(g.user["uid"], g.token)
        return jsonify(data), 200
    except Exception as e:
        safe_print(f"Active sessions error: {e}")
        return jsonify({"success": False, "message": f"Error retrieving active sessions: {e}"}), 500


@app.route("/api/sessions/<string:session_id>", methods=["DELETE"])
@require_auth
def delete_session(session_id):
    try:
        success, msg = revoke_session(g.user["uid"], session_id)
        if success:
            return jsonify({"success": True, "message": msg}), 200
        return jsonify({"success": False, "message": msg}), 404
    except Exception as e:
        safe_print(f"Revoke session error: {e}")
        return jsonify({"message": f"Error revoking session: {e}"}), 500


@app.route("/api/sessions/revoke-others", methods=["POST"])
@require_auth
def revoke_others():
    try:
        success, msg = revoke_other_sessions(g.user["uid"], g.token)
        return jsonify({"success": True, "message": msg}), 200
    except Exception as e:
        safe_print(f"Revoke others error: {e}")
        return jsonify({"message": f"Error revoking sessions: {e}"}), 500


@app.route("/api/connected-apps", methods=["GET"])
@require_auth
def list_connected_apps():
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        include_inactive = request.args.get("include_inactive", "").lower() in ("true", "1", "yes")
        if include_inactive:
            apps = get_connected_applications(g.user["uid"], include_inactive=True)
        else:
            apps = get_connected_applications(g.user["uid"])
        return jsonify(apps), 200
    except Exception as e:
        safe_print(f"Connected apps error: {e}")
        return jsonify({"message": f"Error retrieving connected apps: {e}"}), 500


@app.route("/api/connected-apps/<int:app_id>", methods=["DELETE"])
@require_auth
def delete_connected_app(app_id):
    try:
        success, msg = disconnect_application(g.user["uid"], app_id)
        if success:
            return jsonify({"success": True, "message": msg}), 200
        return jsonify({"success": False, "message": msg}), 404
    except Exception as e:
        safe_print(f"Disconnect app error: {e}")
        return jsonify({"message": f"Error disconnecting app: {e}"}), 500


@app.route("/api/connected-apps/<int:app_id>/reconnect", methods=["POST"])
@require_auth
def reconnect_connected_app(app_id):
    try:
        success, msg = reconnect_application(g.user["uid"], app_id)
        if success:
            return jsonify({"success": True, "message": msg}), 200
        return jsonify({"success": False, "message": msg}), 404
    except Exception as e:
        safe_print(f"Reconnect app error: {e}")
        return jsonify({"message": f"Error reconnecting app: {e}"}), 500


@app.route("/api/security/checklist", methods=["GET"])
@require_auth
def security_checklist():
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        checklist = get_security_checklist(g.user["uid"])
        return jsonify(checklist), 200
    except Exception as e:
        safe_print(f"Security checklist error: {e}")
        return jsonify({"message": f"Error retrieving security checklist: {e}"}), 500


@app.route("/api/security/score", methods=["GET"])
@require_auth
def security_score():
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        score_data = calculate_security_score(g.user["uid"])
        return jsonify(score_data), 200
    except Exception as e:
        safe_print(f"Security score error: {e}")
        return jsonify({"message": f"Error calculating security score: {e}"}), 500


@app.route("/api/security/settings", methods=["PUT"])
@require_auth
def modify_security_settings():
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        data = request.get_json() if request.is_json else {}
        success, msg = update_security_settings(g.user["uid"], data)
        return jsonify({"success": success, "message": msg}), 200 if success else 400
    except Exception as e:
        safe_print(f"Update security error: {e}")
        return jsonify({"message": f"Error updating security settings: {e}"}), 500


@app.route("/api/user/profile", methods=["GET"])
@require_auth
def user_profile():
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        profile = get_user_profile(g.user["uid"])
        if profile:
            return jsonify(profile), 200
        return jsonify({"message": "Profile not found"}), 404
    except Exception as e:
        safe_print(f"User profile error: {e}")
        return jsonify({"message": f"Error retrieving profile: {e}"}), 500


# ─── WebAuthn / FIDO2 Passkey Endpoints ──────────────────────────────────────

@app.route("/api/webauthn/register/options", methods=["POST"])
@app.route("/api/passkeys/register/options", methods=["POST"])
@require_auth
def webauthn_register_options():
    """Generate registration challenge and credential creation options for authenticated user."""
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        options = get_passkey_registration_options(g.user)
        return jsonify(options), 200
    except Exception as e:
        safe_print(f"WebAuthn register options error: {e}")
        return jsonify({"message": f"Failed to generate passkey options: {e}"}), 500


@app.route("/api/webauthn/register/verify", methods=["POST"])
@app.route("/api/passkeys/register/verify", methods=["POST"])
@require_auth
def webauthn_register_verify():
    """Verify and persist newly registered passkey credential."""
    try:
        ensure_default_user_dashboard_data(g.user["uid"], g.user)
        data = request.get_json() if request.is_json else {}
        if not data:
            return jsonify({"message": "Invalid or missing WebAuthn registration payload"}), 400

        # Support both wrapped { credential: {...}, deviceName: ... } and direct credential object
        if "credential" in data and isinstance(data["credential"], dict):
            credential_payload = data["credential"]
            device_name = data.get("deviceName") or data.get("device_name")
        else:
            credential_payload = data
            device_name = data.get("deviceName") or data.get("device_name")

        client_ip = get_client_ip(request)
        success, msg, cred_info = verify_and_save_passkey_registration(
            user=g.user,
            credential_payload=credential_payload,
            device_name=device_name,
            client_ip=client_ip
        )

        if not success:
            return jsonify({"success": False, "message": msg}), 400

        return jsonify({
            "success": True,
            "message": msg,
            "credential": cred_info
        }), 200
    except Exception as e:
        safe_print(f"WebAuthn register verify error: {e}")
        return jsonify({"success": False, "message": f"Server error verifying passkey: {e}"}), 500


@app.route("/api/webauthn/login/options", methods=["POST"])
@app.route("/api/passkeys/login/options", methods=["POST"])
@rate_limit(max_requests=30, window_seconds=60, key_prefix="webauthn_login_options")
def webauthn_login_options():
    """Generate authentication options for Passkey login."""
    try:
        data = request.get_json(silent=True) or {}
        identifier = (
            data.get("identifier")
            or data.get("username")
            or data.get("email")
            or request.args.get("identifier")
            or request.args.get("username")
        )
        options = get_passkey_authentication_options(identifier=identifier)
        return jsonify(options), 200
    except Exception as e:
        safe_print(f"WebAuthn login options error: {e}")
        return jsonify({"message": f"Failed to generate login options: {e}"}), 500


@app.route("/api/webauthn/login/verify", methods=["POST"])
@app.route("/api/passkeys/login/verify", methods=["POST"])
@rate_limit(max_requests=15, window_seconds=60, key_prefix="webauthn_login_verify")
def webauthn_login_verify():
    """Verify passkey assertion response and issue authenticated session."""
    try:
        data = request.get_json() if request.is_json else {}
        if not data:
            return jsonify({"message": "Invalid or missing WebAuthn login payload"}), 400

        credential_payload = data.get("credential") if ("credential" in data and isinstance(data["credential"], dict)) else data
        client_ip = get_client_ip(request)

        success, msg, user = verify_passkey_authentication(
            credential_payload=credential_payload,
            client_ip=client_ip
        )

        if not success or not user:
            return jsonify({"success": False, "message": msg}), 401

        uid = user.get("uid")
        username = user.get("username")
        user_role = get_user_role(uid)

        runtime_cfg = {} if app.config.get("TESTING") else get_runtime_security_settings()
        timeout_seconds = runtime_cfg.get("session_timeout") or int(os.getenv("TOKEN_EXPIRATION", "3600") or 3600)

        token_res = generate_token({"username": username, "uid": uid, "role": user_role})
        raw_token = token_res[0] if isinstance(token_res, tuple) else token_res
        s_token = session_token(raw_token, expiration_seconds=timeout_seconds)
        session["token"] = s_token

        # Create session tracking, connected app usage, and login activity records
        try:
            record_login_activity(uid, request, status="Success")
            create_user_session(uid, s_token, request)
            ensure_default_user_dashboard_data(uid, user)
            record_connected_app_signin(
                uid,
                user,
                req=request,
                client_app=data.get("client_app") or data.get("app_key"),
            )
        except Exception as e:
            safe_print(f"WebAuthn session tracking warning: {e}")

        response = jsonify({
            "success": True,
            "message": "Passkey authentication successful",
            "token": s_token,
            "user": {
                "uid": uid,
                "username": username,
                "email": user.get("email"),
                "role": user_role,
                "fullName": user.get("full_name") or username,
            }
        })
        response.set_cookie(
            "token",
            s_token,
            httponly=True,
            samesite="Lax",
            max_age=int(timeout_seconds)
        )
        return response, 200

    except Exception as e:
        safe_print(f"WebAuthn login verify error: {e}")
        return jsonify({"success": False, "message": f"Authentication failed: {e}"}), 500


@app.route("/api/webauthn/credentials", methods=["GET"])
@app.route("/api/passkeys", methods=["GET"])
@require_auth
def webauthn_get_credentials():
    """Retrieve all registered passkeys for the authenticated user."""
    try:
        credentials = get_user_passkeys(g.user["uid"])
        return jsonify({"credentials": credentials}), 200
    except Exception as e:
        safe_print(f"WebAuthn get credentials error: {e}")
        return jsonify({"message": f"Error retrieving passkeys: {e}"}), 500


@app.route("/api/webauthn/credentials/<int:cred_id>", methods=["DELETE"])
@app.route("/api/passkeys/<int:cred_id>", methods=["DELETE"])
@require_auth
def webauthn_delete_credential(cred_id):
    """Delete a registered passkey credential belonging to the authenticated user."""
    try:
        client_ip = get_client_ip(request)
        success, msg = delete_user_passkey(g.user["uid"], cred_id, client_ip)
        if not success:
            return jsonify({"success": False, "message": msg}), 400
        return jsonify({"success": True, "message": msg}), 200
    except Exception as e:
        safe_print(f"WebAuthn delete credential error: {e}")
        return jsonify({"success": False, "message": f"Error deleting passkey: {e}"}), 500


@app.route("/api/webauthn/credentials/<int:cred_id>", methods=["PATCH"])
@app.route("/api/passkeys/<int:cred_id>", methods=["PATCH"])
@require_auth
def webauthn_rename_credential(cred_id):
    """Rename a registered passkey credential belonging to the authenticated user."""
    try:
        data = request.get_json(silent=True) or {}
        new_name = (data.get("deviceName") or data.get("device_name") or data.get("name") or "").strip()
        if not new_name:
            return jsonify({"success": False, "message": "New passkey name is required."}), 400
        client_ip = get_client_ip(request)
        success, msg = rename_user_passkey(g.user["uid"], cred_id, new_name, client_ip)
        if not success:
            return jsonify({"success": False, "message": msg}), 400
        return jsonify({"success": True, "message": msg}), 200
    except Exception as e:
        safe_print(f"WebAuthn rename credential error: {e}")
        return jsonify({"success": False, "message": f"Error renaming passkey: {e}"}), 500


def init_app_database():
    """Ensure database tables and columns are initialized across standalone and WSGI runtimes."""
    try:
        from api.init import db_init
        from api.dashboard_db import init_dashboard_db
        from api.admin_db import init_admin_db
        from api.webauthn_db import init_webauthn_db
        db_init()
        init_dashboard_db()
        init_admin_db()
        init_webauthn_db()
        init_reset_db()
    except Exception as e:
        safe_print(f"Database init warning: {e}")


# Automatically initialize schema on non-testing startup (Gunicorn / WSGI / Standalone)
if not os.getenv("TESTING") and not app.config.get("TESTING"):
    init_app_database()


def get_server_run_config():
    """Resolve standalone server settings, refusing an unsafe debugger setup."""
    debug_mode = os.getenv("SERVER_DEBUG", "False").strip().lower() in ("true", "1", "yes")
    host_addr = os.getenv("SERVER_HOST", "0.0.0.0").strip() or "0.0.0.0"
    port_env = os.getenv("SERVER_PORT", "5000")
    port_num = int(port_env) if port_env and port_env.isdigit() else 5000

    # The Werkzeug debugger allows arbitrary code execution and must never be
    # exposed on a non-loopback interface.
    if debug_mode and host_addr not in ("127.0.0.1", "localhost", "::1"):
        raise RuntimeError(
            "Refusing to start with SERVER_DEBUG enabled on a public interface. "
            "Use a loopback SERVER_HOST or disable SERVER_DEBUG."
        )
    return debug_mode, host_addr, port_num


if __name__ == "__main__":
    debug_mode, host_addr, port_num = get_server_run_config()
    app.run(debug=debug_mode, host=host_addr, port=port_num)
