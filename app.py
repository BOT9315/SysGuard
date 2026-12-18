"""Linux Server Doctor - Main Flask Web Application & REST API."""
import logging
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

import config
from modules import (
    alert_manager,
    backup_monitor,
    db,
    diagnosis_engine,
    log_analyzer,
    network_monitor,
    repair_assistant,
    security_monitor,
    service_monitor,
    ssl_monitor,
    system_monitor,
)


def configure_logging() -> None:
    """Configure application file + stream logging."""
    Path(config.LOG_FILE).parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.FileHandler(config.LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def create_app(test_config: Dict[str, Any] = None) -> Flask:
    """Application factory for Flask web dashboard and API."""
    configure_logging()
    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    if test_config:
        app.config.update(test_config)

    db_path = Path(app.config.get("DATABASE_PATH", config.DATABASE_PATH))
    db.init_db(db_path=db_path)

    def current_user() -> Dict[str, Any]:
        return {
            "username": session.get("username"),
            "role": session.get("role"),
            "authenticated": bool(session.get("username")),
        }

    def login_required(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("username"):
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Authentication required"}), 401
                return redirect(url_for("login"))
            return fn(*args, **kwargs)

        return wrapper

    def admin_required(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("username"):
                return jsonify({"error": "Authentication required"}), 401
            if session.get("role") != "admin":
                return jsonify({"error": "Administrator role required"}), 403
            return fn(*args, **kwargs)

        return wrapper

    @app.context_processor
    def inject_globals():
        return {"user": current_user(), "app_version": config.APP_VERSION}

    # --- Public Health Check & Auth ---
    @app.route("/api/health", methods=["GET"])
    def api_health():
        return jsonify({"status": "ok", "version": config.APP_VERSION})

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            with db.db_session(db_path) as conn:
                row = conn.execute(
                    "SELECT username, password_hash, role FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
            if row and check_password_hash(row["password_hash"], password):
                session["username"] = row["username"]
                session["role"] = row["role"]
                logging.info("User '%s' logged in with role '%s'.", row["username"], row["role"])
                return redirect(url_for("dashboard"))
            error = "Invalid username or password."
        return render_template("login.html", error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # --- Web Dashboard Pages ---
    @app.route("/")
    @login_required
    def dashboard():
        sys_data = system_monitor.collect_system_metrics()
        db.record_metrics(sys_data, db_path=db_path)
        diag = diagnosis_engine.run_diagnosis(persist=False, check_external_network=False, db_path=db_path)
        alerts = alert_manager.list_alerts(limit=6, db_path=db_path)
        server_counts = {
            "total": 1,
            "healthy": 1 if diag["overall_health"] == "healthy" else 0,
            "warnings": 1 if diag["overall_health"] == "warning" else 0,
            "critical": 1 if diag["overall_health"] == "critical" else 0,
        }
        return render_template(
            "dashboard.html",
            sys_data=sys_data,
            diag=diag,
            alerts=alerts,
            server_counts=server_counts,
        )

    @app.route("/monitoring")
    @login_required
    def monitoring():
        sys_data = system_monitor.collect_system_metrics()
        db.record_metrics(sys_data, db_path=db_path)
        history = db.get_recent_metrics(limit=25, db_path=db_path)
        net_data = network_monitor.collect_network_status(check_external=False)
        return render_template("monitoring.html", sys_data=sys_data, history=history, net_data=net_data)

    @app.route("/services")
    @login_required
    def services():
        svc_data = service_monitor.check_all_services(record_history=True, db_path=db_path)
        history = service_monitor.get_service_history(limit=25, db_path=db_path)
        return render_template("services.html", svc_data=svc_data, history=history)

    @app.route("/security")
    @login_required
    def security():
        sec_data = security_monitor.collect_security_status()
        logs_data = log_analyzer.analyze_logs(max_lines=150)
        alerts = [a for a in alert_manager.list_alerts(limit=20, db_path=db_path) if a["category"] == "security"]
        return render_template("security.html", sec_data=sec_data, logs_data=logs_data, alerts=alerts)

    @app.route("/diagnosis")
    @login_required
    def diagnosis():
        diag = diagnosis_engine.run_diagnosis(persist=False, check_external_network=False, db_path=db_path)
        repairs = repair_assistant.list_allowed_repairs()
        repair_history = repair_assistant.get_repair_history(limit=20, db_path=db_path)
        return render_template(
            "diagnosis.html",
            diag=diag,
            repairs=repairs,
            repair_history=repair_history,
        )

    @app.route("/reports")
    @login_required
    def reports():
        sys_data = system_monitor.collect_system_metrics()
        history = db.get_recent_metrics(limit=50, db_path=db_path)
        sec_data = security_monitor.collect_security_status()
        ssl_data = ssl_monitor.check_all_certificates()
        bkp_data = backup_monitor.collect_backup_status(db_path=db_path)
        alerts = alert_manager.list_alerts(limit=30, db_path=db_path)
        return render_template(
            "reports.html",
            sys_data=sys_data,
            history=history,
            sec_data=sec_data,
            ssl_data=ssl_data,
            bkp_data=bkp_data,
            alerts=alerts,
        )

    # --- REST API Endpoints ---
    @app.route("/api/system", methods=["GET"])
    @login_required
    def api_system():
        sys_data = system_monitor.collect_system_metrics()
        db.record_metrics(sys_data, db_path=db_path)
        return jsonify({"current": sys_data, "history": db.get_recent_metrics(limit=30, db_path=db_path)})

    @app.route("/api/services", methods=["GET"])
    @login_required
    def api_services():
        return jsonify(service_monitor.check_all_services(record_history=True, db_path=db_path))

    @app.route("/api/logs", methods=["GET"])
    @login_required
    def api_logs():
        return jsonify(log_analyzer.analyze_logs())

    @app.route("/api/network", methods=["GET"])
    @login_required
    def api_network():
        return jsonify(network_monitor.collect_network_status(check_external=True))

    @app.route("/api/security", methods=["GET"])
    @login_required
    def api_security():
        return jsonify(security_monitor.collect_security_status())

    @app.route("/api/ssl", methods=["GET"])
    @login_required
    def api_ssl():
        return jsonify(ssl_monitor.check_all_certificates())

    @app.route("/api/backups", methods=["GET"])
    @login_required
    def api_backups():
        return jsonify(backup_monitor.collect_backup_status(db_path=db_path))

    @app.route("/api/backups/create", methods=["POST"])
    @admin_required
    def api_create_backup():
        record = backup_monitor.create_config_backup(db_path=db_path)
        logging.info("Admin '%s' created backup '%s'.", session["username"], record["backup_name"])
        return jsonify(record), 201

    @app.route("/api/diagnose", methods=["POST"])
    @admin_required
    def api_diagnose():
        result = diagnosis_engine.run_diagnosis(persist=True, check_external_network=True, db_path=db_path)
        created_alerts = alert_manager.generate_alerts_from_findings(result["findings"], db_path=db_path)
        return jsonify({
            "overall_health": result["overall_health"],
            "critical_count": result["critical_count"],
            "warning_count": result["warning_count"],
            "findings": result["findings"],
            "alerts_created": len(created_alerts),
        })

    @app.route("/api/repair", methods=["POST"])
    @admin_required
    def api_repair():
        payload = request.get_json(silent=True) or {}
        action_id = payload.get("action_id", "")
        target = payload.get("target")
        approved = bool(payload.get("approved", False))
        try:
            result = repair_assistant.execute_repair(
                action_id=action_id,
                executed_by=session["username"],
                approved=approved,
                target=target,
                db_path=db_path,
            )
            logging.info("Repair '%s' (target=%s) run by '%s': success=%s", action_id, target, session["username"], result["success"])
            return jsonify(result)
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/alerts", methods=["GET"])
    @login_required
    def api_alerts():
        return jsonify({"alerts": alert_manager.list_alerts(db_path=db_path)})

    @app.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
    @admin_required
    def api_ack_alert(alert_id: int):
        ok = alert_manager.acknowledge_alert(alert_id, db_path=db_path)
        if not ok:
            return jsonify({"error": "Alert not found"}), 404
        return jsonify({"acknowledged": True, "id": alert_id})

    @app.route("/api/report", methods=["GET"])
    @login_required
    def api_report():
        diag = diagnosis_engine.run_diagnosis(persist=False, check_external_network=False, db_path=db_path)
        return jsonify({
            "version": config.APP_VERSION,
            "overall_health": diag["overall_health"],
            "critical_count": diag["critical_count"],
            "warning_count": diag["warning_count"],
            "findings": diag["findings"],
            "snapshot": diag["snapshot"],
            "recent_alerts": alert_manager.list_alerts(limit=20, db_path=db_path),
        })

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=False)
