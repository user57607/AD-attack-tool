import uuid
import traceback
from datetime import datetime
from threading import Lock
from concurrent.futures import ThreadPoolExecutor

from flask import Flask, jsonify, render_template, request, send_file

from donpwner import (
    CURRENT_VERSION,
    run_attack_task,
    run_dcsync_task,
    run_extract_task,
)
from ad_mapper import scan_ad_structure
from ad_vuln_scanner import run_ad_vulnerability_scan


def _now():
    return datetime.utcnow().isoformat() + "Z"


class JobManager:
    """In-memory job tracker for long-running operations."""

    def __init__(self, max_workers=3):
        self.jobs = {}
        self.lock = Lock()
        self.executor = ThreadPoolExecutor(max_workers=max_workers)

    def create_job(self, job_type, runner, params):
        job_id = str(uuid.uuid4())
        job = {
            "id": job_id,
            "type": job_type,
            "params": params,
            "status": "queued",
            "created_at": _now(),
            "started_at": None,
            "finished_at": None,
            "log": "",
            "result": None,
            "error": None,
        }
        with self.lock:
            self.jobs[job_id] = job

        def _run():
            self._update(job_id, status="running", started_at=_now())
            try:
                result = runner()
                log = result.get("log", "") if isinstance(result, dict) else ""
                success = result.get("success", True) if isinstance(result, dict) else True
                self._update(
                    job_id,
                    status="completed" if success else "completed",
                    finished_at=_now(),
                    log=log,
                    result=result,
                )
            except Exception as exc:
                err = f"{exc}\n{traceback.format_exc()}"
                self._update(job_id, status="failed", finished_at=_now(), error=err)

        self.executor.submit(_run)
        return job_id

    def _update(self, job_id, **fields):
        with self.lock:
            if job_id in self.jobs:
                self.jobs[job_id].update(fields)

    def get_job(self, job_id):
        with self.lock:
            return self.jobs.get(job_id)

    def list_jobs(self):
        with self.lock:
            return list(self.jobs.values())


def create_app():
    app = Flask(__name__)
    jobs = JobManager()

    @app.route("/")
    def index():
        return render_template("index.html", version=CURRENT_VERSION)

    @app.route("/health")
    def health():
        return {"status": "ok", "version": CURRENT_VERSION}

    @app.route("/api/wordlists", methods=["GET"])
    def list_wordlists():
        """Получить список доступных wordlists"""
        from pathlib import Path
        import os
        wordlist_dir = Path("wordlists")
        if not wordlist_dir.exists():
            return jsonify({"files": []})
        
        files = []
        for file in wordlist_dir.iterdir():
            if file.is_file():
                stat = file.stat()
                files.append({
                    "name": file.name,
                    "size": stat.st_size,
                    "path": str(file)
                })
        return jsonify({"files": files})

    @app.route("/api/wordlists/<filename>", methods=["GET"])
    def download_wordlist(filename):
        """Скачать wordlist файл"""
        from pathlib import Path
        import os
        
        # Безопасность: проверяем что путь только внутри wordlists
        wordlist_dir = Path("wordlists").resolve()
        file_path = (wordlist_dir / filename).resolve()
        
        if not str(file_path).startswith(str(wordlist_dir)):
            return jsonify({"error": "недопустимый путь"}), 403
        
        if not file_path.exists():
            return jsonify({"error": "файл не найден"}), 404
        
        return send_file(file_path, as_attachment=True, download_name=filename)

    @app.route("/api/ad-map", methods=["POST"])
    def scan_ad_map():
        """Сканировать структуру Active Directory"""
        data = request.get_json(force=True, silent=True) or {}
        
        dc_ip = data.get("dc_ip")
        domain = data.get("domain")
        username = data.get("username")
        password = data.get("password")
        use_ssl = data.get("use_ssl", False)
        
        if not all([dc_ip, domain, username, password]):
            return jsonify({"error": "dc_ip, domain, username и password обязательны"}), 400
        
        def _run():
            return scan_ad_structure(dc_ip, domain, username, password, use_ssl)
        
        job_id = jobs.create_job("ad_map", _run, {
            "dc_ip": dc_ip,
            "domain": domain,
            "username": username,
            "use_ssl": use_ssl
        })
        
        return jsonify({"job_id": job_id})

    @app.route("/map")
    def ad_map_page():
        """Страница визуализации карты AD"""
        return render_template("ad_map.html", version=CURRENT_VERSION)

    @app.route("/api/ad-vuln-scan", methods=["POST"])
    def scan_ad_vulnerabilities():
        """Сканирование уязвимостей Active Directory"""
        data = request.get_json(force=True, silent=True) or {}
        
        dc_ip = data.get("dc_ip")
        domain = data.get("domain")
        username = data.get("username")
        password = data.get("password")
        use_ssl = data.get("use_ssl", False)
        
        if not all([dc_ip, domain, username, password]):
            return jsonify({"error": "dc_ip, domain, username и password обязательны"}), 400
        
        def _run():
            return run_ad_vulnerability_scan(dc_ip, domain, username, password, use_ssl)
        
        job_id = jobs.create_job("ad_vuln_scan", _run, {
            "dc_ip": dc_ip,
            "domain": domain,
            "username": username,
            "use_ssl": use_ssl
        })
        
        return jsonify({"job_id": job_id})

    @app.route("/vulnerabilities")
    def vulnerabilities_page():
        """Страница проверки уязвимостей AD"""
        return render_template("ad_vulnerabilities.html", version=CURRENT_VERSION)

    @app.route("/api/jobs", methods=["GET"])
    def list_jobs_api():
        return jsonify({"jobs": jobs.list_jobs()})

    @app.route("/api/jobs/<job_id>", methods=["GET"])
    def get_job_api(job_id):
        job = jobs.get_job(job_id)
        if not job:
            return jsonify({"error": "задача не найдена"}), 404
        return jsonify(job)

    @app.route("/api/jobs", methods=["POST"])
    def create_job_api():
        data = request.get_json(force=True, silent=True) or {}
        job_type = data.get("type")
        if job_type not in {"extract", "attack", "dcsync"}:
            return jsonify({"error": "неизвестный тип задачи"}), 400

        if job_type == "extract":
            db_path = data.get("load_donpapi_db") or "~/.donpapi/donpapi.db"
            runner = lambda: run_extract_task(load_donpapi_db=db_path)
            params = {"load_donpapi_db": db_path}
        elif job_type == "attack":
            target = data.get("target")
            if not target:
                return jsonify({"error": "цель обязательна"}), 400
            runner = lambda: run_attack_task(
                target=target,
                protocol=data.get("protocol", "smb"),
                user_file=data.get("user_file") or None,
                pass_file=data.get("pass_file") or None,
                delay=int(data.get("delay", 0) or 0),
                jitter=int(data.get("jitter", 0) or 0),
                extra_args=data.get("extra_args", ""),
                output_file=data.get("output_file", "success.txt"),
                proxychains=bool(data.get("proxychains", False)),
            )
            params = {
                "target": target,
                "protocol": data.get("protocol", "smb"),
                "user_file": data.get("user_file"),
                "pass_file": data.get("pass_file"),
                "delay": data.get("delay", 0),
                "jitter": data.get("jitter", 0),
                "extra_args": data.get("extra_args", ""),
                "output_file": data.get("output_file", "success.txt"),
                "proxychains": bool(data.get("proxychains", False)),
            }
        else:  # dcsync
            secretsdump = data.get("load_secretsdump")
            if not secretsdump:
                return jsonify({"error": "load_secretsdump обязателен"}), 400
            db_path = data.get("load_donpapi_db") or "~/.donpapi/donpapi.db"
            runner = lambda: run_dcsync_task(load_secretsdump=secretsdump, load_donpapi_db=db_path)
            params = {"load_secretsdump": secretsdump, "load_donpapi_db": db_path}

        job_id = jobs.create_job(job_type, runner, params)
        return jsonify({"job_id": job_id})

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
